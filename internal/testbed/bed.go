package testbed

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"polo/internal/netcfg"
	"polo/internal/sysx"
	"polo/internal/world"
)

// Bed is the prepared sandbox.
type Bed struct {
	Dir       string // tmpfs that holds all state of this run
	BinDir    string // built binaries
	RootfsDir string // directory with the pinned base image tarball
	// MicroVMDir is set when the daemons of this run use microVM mode: the
	// directory with the pinned hypervisor and guest kernel.
	MicroVMDir string

	// The outside, started by StartOutside.
	DNS  *DNS
	CA   *OutsideCA
	Web  *Service // fakeweb at WebIP: web.example.test and docs.example.test
	Evil *Service // fakeweb at OtherIP: evil.example.test, a host no policy allows

	mu      sync.Mutex
	seq     int
	outside sync.Once
	outErr  error
}

// Names of the outside, as the fake resolver knows them.
const (
	WebHost  = "web.example.test"  // fakeweb; policy decides what is allowed
	DocsHost = "docs.example.test" // the same fakeweb under a name policies mark as trusted
	MailHost = "mail.example.test" // fakemail
	EvilHost = "evil.example.test" // a second fakeweb that nobody should reach
)

// StartOutside brings up the sandbox's outside once: the fake resolver, the
// certificate authority of the fake services, and two fakeweb instances.
func (b *Bed) StartOutside() error {
	b.outside.Do(func() {
		var err error
		fail := func(e error) { b.outErr = e }
		if b.DNS, err = StartDNS(DNSIP + ":53"); err != nil {
			fail(err)
			return
		}
		if err = b.useResolver(DNSIP); err != nil {
			fail(err)
			return
		}
		b.DNS.Set(WebHost, WebIP)
		b.DNS.Set(DocsHost, WebIP)
		b.DNS.Set(MailHost, MailIP)
		b.DNS.Set(EvilHost, OtherIP)
		if b.CA, err = NewCA(filepath.Join(b.Dir, "outside-ca"), "Outside Test CA"); err != nil {
			fail(err)
			return
		}
		if b.Web, err = b.StartFakeWeb(b.CA, WebIP, WebHost, DocsHost); err != nil {
			fail(err)
			return
		}
		if b.Evil, err = b.StartFakeWeb(b.CA, OtherIP, EvilHost); err != nil {
			fail(err)
			return
		}
	})
	return b.outErr
}

// Bin returns the path of a built binary.
func (b *Bed) Bin(name string) string { return filepath.Join(b.BinDir, name) }

// NewDir creates a fresh directory on the bed's tmpfs.
func (b *Bed) NewDir(prefix string) (string, error) {
	b.mu.Lock()
	b.seq++
	n := b.seq
	b.mu.Unlock()
	dir := filepath.Join(b.Dir, fmt.Sprintf("%s%d", prefix, n))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// Daemon is one polod instance with its own state directory and owner socket.
type Daemon struct {
	Bed      *Bed
	Dir      string
	StateDir string
	Socket   string
	LogPath  string
	// Env is added to polod's environment (KEY=value).
	Env []string
	// SessionKey and SessionSecret are a key polod is started with: it gets
	// a session keyring of its own, as a login session would give it, that
	// holds one key of type "user" with this name and this content. Nothing
	// inside a world may be able to find that key. Both are empty on a
	// kernel without keyrings.
	SessionKey, SessionSecret string

	cmd  *exec.Cmd
	done chan struct{}
	logf *os.File
}

// NewDaemon allocates directories for a polod instance. It is not started.
func (b *Bed) NewDaemon() (*Daemon, error) {
	dir, err := b.NewDir("d")
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		Bed:      b,
		Dir:      dir,
		StateDir: filepath.Join(dir, "state"),
		Socket:   filepath.Join(dir, "run", "owner.sock"),
		LogPath:  filepath.Join(dir, "polod.log"),
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	d.SessionKey = "polo-testbed-key-" + hex.EncodeToString(random[:8])
	d.SessionSecret = "host-key-" + hex.EncodeToString(random[8:])
	return d, nil
}

func (d *Daemon) environ() []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + d.Dir,
		"POLO_STATE_DIR=" + d.StateDir,
		"POLO_SOCKET=" + d.Socket,
		"POLO_BASE_CACHE=" + filepath.Join(d.Bed.Dir, "base-cache"),
		"POLO_CGROUP=" + CgroupPrefix(d.Bed.Dir) + filepath.Base(d.Dir),
	}
	if d.Bed.RootfsDir != "" {
		env = append(env, "POLO_ROOTFS_DIR="+d.Bed.RootfsDir)
	}
	if d.Bed.MicroVMDir != "" {
		env = append(env, "POLO_ISOLATION=microvm", "POLO_MICROVM_DIR="+d.Bed.MicroVMDir)
	}
	if d.Bed.CA != nil {
		// polod trusts the fake services' authority the way a host trusts
		// the public web's: through its trust store.
		env = append(env, "SSL_CERT_FILE="+d.Bed.CA.Bundle)
	}
	return append(env, d.Env...)
}

// Start launches polod and waits until the owner socket answers.
func (d *Daemon) Start() error {
	if d.cmd != nil {
		return errors.New("daemon already started")
	}
	logf, err := os.OpenFile(d.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(d.Bed.Bin("polod"))
	cmd.Env = d.environ()
	cmd.Stdout, cmd.Stderr = logf, logf
	// polod is started from a thread that has a new session keyring with
	// one key in it, so polod has that keyring. The thread ends here; the
	// keyring lives as long as polod and what polod starts keep it.
	sysx.OnOwnThread(func() {
		switch err = sysx.NewSessionKeyring(); {
		case errors.Is(err, syscall.ENOSYS):
			// No keyrings in this kernel: nothing to be started with.
			d.SessionKey, d.SessionSecret = "", ""
		case err != nil:
			err = fmt.Errorf("a session keyring for polod: %w", err)
			return
		default:
			if _, err = sysx.AddSessionKey(d.SessionKey, []byte(d.SessionSecret)); err != nil {
				err = fmt.Errorf("a key for polod's session keyring: %w", err)
				return
			}
		}
		err = cmd.Start()
	})
	if err != nil {
		logf.Close()
		return err
	}
	d.cmd, d.logf, d.done = cmd, logf, make(chan struct{})
	go func(done chan struct{}) {
		cmd.Wait()
		close(done)
	}(d.done)

	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case <-d.done:
			d.cleanup()
			return fmt.Errorf("polod exited during start; log:\n%s", d.Log())
		default:
		}
		if res := d.Owner("status"); res.Code == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			d.Kill()
			return fmt.Errorf("polod did not become ready; log:\n%s", d.Log())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (d *Daemon) cleanup() {
	if d.logf != nil {
		d.logf.Close()
	}
	d.cmd, d.logf, d.done = nil, nil, nil
}

// Running reports whether the polod process is alive.
func (d *Daemon) Running() bool {
	if d.cmd == nil {
		return false
	}
	select {
	case <-d.done:
		return false
	default:
		return true
	}
}

// Pid returns the process id of polod, or 0.
func (d *Daemon) Pid() int {
	if d.cmd == nil || d.cmd.Process == nil {
		return 0
	}
	return d.cmd.Process.Pid
}

// Stop asks polod to shut down cleanly and waits for it.
func (d *Daemon) Stop() error {
	if d.cmd == nil {
		return nil
	}
	d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.done:
	case <-time.After(30 * time.Second):
		d.cmd.Process.Kill()
		<-d.done
		d.cleanup()
		return errors.New("polod did not stop within 30s and was killed")
	}
	d.cleanup()
	return nil
}

// Kill ends polod abruptly, as a crash would.
func (d *Daemon) Kill() error {
	if d.cmd == nil {
		return nil
	}
	d.cmd.Process.Kill()
	<-d.done
	d.cleanup()
	return nil
}

// Log returns what polod has written to its log so far.
func (d *Daemon) Log() string {
	data, _ := os.ReadFile(d.LogPath)
	return string(data)
}

// Result is the outcome of one polo command.
type Result struct {
	Args   []string
	Stdout string
	Stderr string
	Code   int
}

func (r Result) String() string {
	return fmt.Sprintf("polo %s -> exit %d\nstdout:\n%s\nstderr:\n%s", strings.Join(r.Args, " "), r.Code, r.Stdout, r.Stderr)
}

// Owner runs the owner's tool against this daemon.
func (d *Daemon) Owner(args ...string) Result {
	return d.OwnerInput("", args...)
}

// OwnerInput runs the owner's tool with the given standard input.
func (d *Daemon) OwnerInput(stdin string, args ...string) Result {
	cmd := exec.Command(d.Bed.Bin("polo"), args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + d.Dir,
		"POLO_STATE_DIR=" + d.StateDir,
		"POLO_SOCKET=" + d.Socket,
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	res := Result{Args: args}
	err := cmd.Run()
	res.Stdout, res.Stderr = stdout.String(), stderr.String()
	if err != nil {
		res.Code = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.Code = ee.ExitCode()
		} else {
			res.Stderr += "\n" + err.Error()
		}
	}
	return res
}

// Addresses of the sandbox's "outside". They are in the documentation ranges
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which the gatekeeper does
// not treat as private, so the tests need no exemption from its checks.
const (
	WebIP    = "192.0.2.10"    // fakeweb
	MailIP   = "192.0.2.20"    // fakemail
	DNSIP    = "192.0.2.53"    // the fake resolver
	OtherIP  = "198.51.100.10" // a host nobody allowed
	SpareIP  = "203.0.113.10"
	SpareIP2 = "203.0.113.20"
)

// Addresses the gatekeeper must never connect to. The sandbox has them, with
// listeners behind them, so that a test can tell "the gatekeeper refused"
// from "nothing was there".
const (
	PrivateIP   = "10.0.0.5"
	LinkLocalIP = "169.254.10.10"
	MetadataIP  = "169.254.169.254"
)

// setupNetwork gives the sandbox its "outside": the loopback interface of
// the sandbox's own network namespace carries the addresses above.
func (b *Bed) setupNetwork() error {
	if err := netcfg.LinkUp("lo"); err != nil {
		return err
	}
	for _, ip := range []string{WebIP, MailIP, DNSIP, OtherIP, SpareIP, SpareIP2, PrivateIP, LinkLocalIP, MetadataIP} {
		if err := netcfg.AddAddr("lo", net.ParseIP(ip), 32); err != nil {
			return err
		}
	}
	return nil
}

// CgroupPrefix is the start of the cgroup names used by the daemons of one
// sandbox, so that they can be found and removed afterwards.
func CgroupPrefix(bedDir string) string {
	id := strings.TrimPrefix(filepath.Base(bedDir), "polo-testbed-")
	return "polod-tb" + id + "-"
}

// removeCgroups removes the cgroups that daemons of a finished sandbox left
// behind. Their processes are gone with the sandbox's PID namespace.
func removeCgroups(prefix string) {
	mount, err := world.Cgroup2Mount()
	if err != nil {
		return
	}
	tops, _ := filepath.Glob(filepath.Join(mount, prefix+"*"))
	for _, top := range tops {
		for attempt := 0; attempt < 100; attempt++ {
			subs, _ := os.ReadDir(top)
			for _, sub := range subs {
				if sub.IsDir() {
					syscall.Rmdir(filepath.Join(top, sub.Name()))
				}
			}
			if err := syscall.Rmdir(top); err == nil || errors.Is(err, syscall.ENOENT) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}
