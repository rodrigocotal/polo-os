package world

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"polo/internal/sysx"
	"polo/internal/worldinit"
)

// A world that is a VM has two processes on the host, and both do what the
// guest tells them. These tests put a program in the place of each that
// behaves as if the guest had taken it over (cmd/breakout): it is started
// by the real launcher, with the real namespaces and ids, and then tries to
// leave what it was given. It has no system call filter, so it can try more
// than the real programs could.
//
// They need root, as polod does, and no KVM: no VM is started.

// breakoutReport is the report of cmd/breakout.
type breakoutReport struct {
	SharedDir  string                  `json:"shared_dir"`
	StartErr   string                  `json:"start_err"`
	Ways       map[string]*breakoutWay `json:"ways"`
	Status     map[string]string       `json:"status"`
	UIDMap     string                  `json:"uid_map"`
	Pids       []string                `json:"pids"`
	FDs        map[string]string       `json:"fds"`
	Namespaces map[string]string       `json:"namespaces"`
	MountErr   string                  `json:"mount_err"`
	UnmountErr string                  `json:"unmount_err"`
	RaiseErr   string                  `json:"raise_err"`
	AgainErr   string                  `json:"again_err"`
	GivenErr   string                  `json:"given_err"`
	Interfaces []string                `json:"interfaces"`
	Sockets    map[string][]string     `json:"sockets"`
	KeyRing    int                     `json:"key_ring"`
	KeyFound   string                  `json:"key_found"`
	KeyErr     string                  `json:"key_err"`
	PlantErr   string                  `json:"plant_err"`
}

type breakoutWay struct {
	Err       string   `json:"err"`
	Root      []string `json:"root"`
	Tree      []string `json:"tree"`
	Canary    string   `json:"canary"`
	CanaryErr string   `json:"canary_err"`
	Wrote     bool     `json:"wrote"`
	WroteErr  string   `json:"wrote_err"`
	TopErr    string   `json:"top_err"`
}

// The names of the key this test process is started with, and of what it
// holds, in the environment.
const (
	keyEnv       = "POLO_HOSTJAIL_TEST_KEY"
	keySecretEnv = "POLO_HOSTJAIL_TEST_KEY_HOLDS"
)

// TestMain runs the tests of this package in a second copy of this process,
// one that was started with a session keyring of its own that holds one
// key: what polod may be started with in a login session. The tests below
// start a world's host processes from that process and ask what they have.
//
// A Go program cannot give itself such a keyring once it runs: a keyring
// belongs to a thread, and threads come and go. It can only be started
// with one.
func TestMain(m *testing.M) {
	if os.Getenv(keyEnv) != "" {
		os.Exit(m.Run())
	}
	random := make([]byte, 16)
	rand.Read(random)
	name, holds := "polo-hostjail-key-"+hex.EncodeToString(random[:8]), "host-key-"+hex.EncodeToString(random[8:])
	code := 1
	var err error
	sysx.OnOwnThread(func() {
		if err = sysx.NewSessionKeyring(); err != nil {
			return
		}
		if _, err = sysx.AddSessionKey(name, []byte(holds)); err != nil {
			return
		}
		// Started from this thread, so with this thread's keyring.
		cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
		cmd.Env = append(os.Environ(), keyEnv+"="+name, keySecretEnv+"="+holds)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		runErr := cmd.Run()
		var exit *exec.ExitError
		switch {
		case runErr == nil:
			code = 0
		case errors.As(runErr, &exit):
			code = exit.ExitCode()
		default:
			err = runErr
		}
	})
	if errors.Is(err, syscall.ENOSYS) {
		// A kernel without keyrings: there is nothing to be started with.
		os.Exit(m.Run())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "the tests could not be started with a session keyring of their own:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// hostFixture is a piece of "host" for one test: a canary that anyone on
// the host may read, a directory anyone may write to, and polod's state
// directory, which only root may enter.
type hostFixture struct {
	dir      string // everything is below this; anyone may enter it
	polod    string
	breakout string
	canary   string // the file
	content  string // what it holds
	writable string
	given    string // a file anyone on the host may write to
	// key is a key in this test process's session keyring, which stands
	// for polod's here; plant is the name of a key the stand-in adds to
	// whatever keyring it has. ring is this process's session keyring.
	key, keySecret, plant string
	ring                  int
	state                 string
	cgroup                string
	cgroupFD              *os.File
}

func newHostFixture(t *testing.T) *hostFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: it starts processes in namespaces of their own, as polod does (make check runs it)")
	}
	dir, err := os.MkdirTemp("", "polo-hostjail-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	fx := &hostFixture{
		dir:      dir,
		polod:    filepath.Join(dir, "bin", "polod"),
		breakout: filepath.Join(dir, "bin", "breakout"),
		canary:   filepath.Join(dir, "canary"),
		writable: filepath.Join(dir, "writable"),
		given:    filepath.Join(dir, "given"),
		state:    filepath.Join(dir, "state"),
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(dir, 0o755))
	must(os.Mkdir(filepath.Dir(fx.polod), 0o755))
	// Static binaries, as "make build" makes them.
	for out, pkg := range map[string]string{fx.polod: "polo/cmd/polod", fx.breakout: "polo/cmd/breakout"} {
		build := exec.Command("go", "build", "-o", out, pkg)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if msg, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", pkg, err, msg)
		}
	}
	random := make([]byte, 16)
	rand.Read(random)
	fx.content = "host-canary-" + hex.EncodeToString(random)
	must(os.WriteFile(fx.canary, []byte(fx.content), 0o644))
	must(os.Chmod(fx.canary, 0o644))
	must(os.Mkdir(fx.writable, 0o777))
	must(os.Chmod(fx.writable, 0o777))
	must(os.WriteFile(fx.given, []byte("as it was\n"), 0o666))
	must(os.Chmod(fx.given, 0o666))
	must(os.MkdirAll(filepath.Join(fx.state, "worlds"), 0o700))
	must(os.Chmod(fx.state, 0o700))
	// The key this test process was started with (TestMain), as polod might
	// have been started with one.
	if fx.key = os.Getenv(keyEnv); fx.key != "" {
		fx.keySecret = os.Getenv(keySecretEnv)
		fx.plant = "polo-hostjail-planted-" + hex.EncodeToString(random[:8])
		fx.ring, err = sysx.SessionKeyring()
		must(err)
		// Control: every thread of this process has that keyring, so the
		// one that starts the stand-in has it too, whichever it is.
		if id, err := sysx.FindSessionKey(fx.key); err != nil {
			t.Fatalf("control: this process does not have the key it was started with: %v", err)
		} else if data, err := sysx.ReadKey(id); err != nil || string(data) != fx.keySecret {
			t.Fatalf("control: the key this process was started with reads as %q (%v)", data, err)
		}
		t.Cleanup(func() {
			if left, err := sysx.FindSessionKey(fx.plant); err == nil {
				sysx.RemoveSessionKey(left)
			}
		})
	}

	mount, err := Cgroup2Mount()
	must(err)
	fx.cgroup = filepath.Join(mount, "polo-hostjail-"+filepath.Base(dir))
	must(os.Mkdir(fx.cgroup, 0o755))
	t.Cleanup(func() {
		killCgroup(fx.cgroup)
		for i := 0; i < 100; i++ {
			if removeCgroup(fx.cgroup); !exists(fx.cgroup) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	fx.cgroupFD, err = os.Open(fx.cgroup)
	must(err)
	t.Cleanup(func() { fx.cgroupFD.Close() })
	return fx
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// world returns a World of a manager that knows only what the launchers
// need.
func (fx *hostFixture) world(vm *MicroVM) *World {
	m := &Manager{opts: Options{Exe: fx.polod, Dir: filepath.Join(fx.state, "worlds"), VM: vm}}
	return &World{m: m, meta: Meta{Name: "w"}}
}

// report waits for the report of the stand-in and returns it.
func (fx *hostFixture) report(t *testing.T, p *hostProc, out *tailBuffer) breakoutReport {
	t.Helper()
	const marker = "BREAKOUT-REPORT "
	deadline := time.Now().Add(30 * time.Second)
	for {
		data := out.bytes()
		if i := bytes.Index(data, []byte(marker)); i >= 0 {
			if j := bytes.IndexByte(data[i:], '\n'); j >= 0 {
				var rep breakoutReport
				if err := json.Unmarshal(data[i+len(marker):i+j], &rep); err != nil {
					t.Fatalf("the report cannot be read: %v\n%s", err, data)
				}
				return rep
			}
		}
		select {
		case <-p.done:
			time.Sleep(200 * time.Millisecond)
			t.Fatalf("the stand-in ended without a report; it said:\n%s", out.text(4000))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no report after 30 seconds; the stand-in said:\n%s", out.text(4000))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// status returns the fields of /proc/<pid>/status, as the host sees them.
func hostStatus(t *testing.T, pid int) map[string]string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok {
			out[key] = strings.Join(strings.Fields(value), " ")
		}
	}
	return out
}

// nothingReached checks, for every way the stand-in tried, that it neither
// read the host's canary nor wrote to the host's directory, and that the
// host agrees.
func (fx *hostFixture) nothingReached(t *testing.T, rep breakoutReport) {
	t.Helper()
	if got, err := os.ReadFile(fx.canary); err != nil || string(got) != fx.content {
		t.Fatalf("control: the host cannot read its own canary: %v", err)
	}
	if st, err := os.Stat(fx.writable); err != nil || st.Mode().Perm() != 0o777 {
		t.Fatalf("control: the host's directory is not open to all: %v", err)
	}
	for _, name := range []string{"plain", "descriptor", "chroot"} {
		w := rep.Ways[name]
		if w == nil {
			t.Fatalf("the report has no way %q", name)
		}
		if w.Canary != "" || strings.Contains(fmt.Sprint(w), fx.content) {
			t.Errorf("way %q: the host's canary was read: %q", name, w.Canary)
		}
		if w.Wrote {
			t.Errorf("way %q: a file was created in the host's directory", name)
		}
	}
	if left, err := os.ReadDir(fx.writable); err != nil || len(left) != 0 {
		t.Errorf("the host's directory now holds %d files (%v)", len(left), err)
	}
	for kind, err := range rep.Namespaces {
		if err == "" {
			t.Errorf("a new %s namespace could be created", kind)
		}
	}
	if len(rep.Namespaces) != 7 {
		t.Errorf("the report covers %d kinds of namespace, want 7", len(rep.Namespaces))
	}
	if rep.RaiseErr == "" || rep.AgainErr == "" {
		t.Errorf("raising the limit on user namespaces (%q) or creating one after that (%q) worked", rep.RaiseErr, rep.AgainErr)
	}
	if rep.MountErr == "" || rep.UnmountErr == "" {
		t.Errorf("mounting (%q) or unmounting (%q) worked", rep.MountErr, rep.UnmountErr)
	}
	if !reflect.DeepEqual(rep.Interfaces, []string{"lo"}) {
		t.Errorf("network interfaces: %v, want lo alone", rep.Interfaces)
	}
	// A socket it was handed belongs to the network it was made in: none
	// may be of the host's network, whose interfaces could be named
	// through it.
	for fd, names := range rep.Sockets {
		for _, name := range names {
			if name != "lo" {
				t.Errorf("through the socket it was started with as descriptor %s it can name the network interfaces %v: that socket was made in the host's network", fd, names)
				break
			}
		}
	}
	// The session keyring of the process that started it, with that
	// process's keys in it, is not its session keyring.
	if fx.key != "" {
		if rep.KeyFound != "" || strings.Contains(fmt.Sprint(rep), fx.keySecret) {
			t.Errorf("it found and read a key in the session keyring of the process that started it: %q", rep.KeyFound)
		}
		if rep.KeyRing == fx.ring {
			t.Errorf("its session keyring is %d, the one of the process that started it", rep.KeyRing)
		}
		if left, err := sysx.FindSessionKey(fx.plant); err == nil {
			t.Errorf("a key it added is now in the session keyring of the process that started it (key %d)", left)
		}
		if rep.PlantErr != "" {
			t.Errorf("control: it could not add a key to its own session keyring (%s), so that shows nothing", rep.PlantErr)
		}
	}
}

// pathChain returns a path and every directory above it, the root excluded:
// what a file system holds that was made for that one path.
func pathChain(path string) []string {
	var out []string
	for p := path; p != "/" && p != "."; p = filepath.Dir(p) {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func TestHostSandbox_ATakenOverFileServerReachesOnlyTheWorldsFiles(t *testing.T) {
	fx := newHostFixture(t)
	w := fx.world(nil)

	// The world's files, where polod keeps them: below a directory only
	// root may enter, owned by the world's ids.
	root := w.rootDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("tmpfs", root, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Unmount(root, syscall.MNT_DETACH) })
	if err := os.Chown(root, IDBase, IDBase); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a-file-of-the-world"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Another world's files, next to it.
	other := filepath.Join(fx.state, "worlds", "other", "root")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "secret"), []byte(fx.content), 0o644); err != nil {
		t.Fatal(err)
	}

	// The socket the real file server listens on, made the way polod makes
	// it: descriptor 4.
	listener, err := listenUnix(filepath.Join(fx.dir, "fs.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	out := &tailBuffer{max: 256 << 10}
	p, err := w.startHost(worldinit.FSArg, worldinit.HostConfig{
		Dir:     root,
		Program: fx.breakout,
		// The stand-in is one static file: it needs nothing else to start.
		// The second file stands for a library: a file of the host that
		// the program is given, here one that anyone on the host may
		// write to.
		Files: []string{fx.breakout, fx.given},
		Args: []string{"--fd=4", "--sandbox=chroot", "-canary=" + fx.canary, "-writable=" + fx.writable, "-given=" + fx.given,
			"-key=" + fx.key, "-plant=" + fx.plant},
	}, []syscall.SysProcIDMap{{ContainerID: 0, HostID: IDBase, Size: IDCount}}, []*os.File{listener}, fx.cgroupFD, out, out, setNoFile)
	if err != nil {
		t.Fatalf("start the stand-in as a file server: %v\n%s", err, out.text(4000))
	}
	rep := fx.report(t, p, out)

	// Control: it started the way the real file server does, with the
	// world's files as its root, as the world's root user and nothing more.
	if rep.StartErr != "" {
		t.Fatalf("control: the stand-in could not start like the file server: %s", rep.StartErr)
	}
	if rep.SharedDir != "/world" {
		t.Errorf("the world's files are shared from %q, want /world", rep.SharedDir)
	}
	plain := rep.Ways["plain"]
	if plain == nil || !reflect.DeepEqual(plain.Root, []string{"a-file-of-the-world"}) {
		t.Fatalf("control: the file server's root is not the world's files: %+v", plain)
	}
	if rep.UIDMap != fmt.Sprintf("0 %d %d", IDBase, IDCount) {
		t.Errorf("uid map %q, want the world's ids", rep.UIDMap)
	}
	var mask uint64
	for _, c := range worldinit.FSCaps {
		mask |= 1 << c
	}
	want := fmt.Sprintf("%016x", mask)
	const none = "0000000000000000"
	st := rep.Status
	if st["CapPrm"] != want || st["CapEff"] != want || st["CapBnd"] != want || st["CapInh"] != none || st["CapAmb"] != none {
		t.Errorf("capabilities: permitted %s effective %s bounding %s inheritable %s ambient %s; want %s, %s, %s and none twice",
			st["CapPrm"], st["CapEff"], st["CapBnd"], st["CapInh"], st["CapAmb"], want, want, want)
	}
	if st["NoNewPrivs"] != "1" || st["Uid"] != "0 0 0 0" || st["Gid"] != "0 0 0 0" || st["Groups"] != "" {
		t.Errorf("no_new_privs %q, uid %q, gid %q, groups %q", st["NoNewPrivs"], st["Uid"], st["Gid"], st["Groups"])
	}
	outside := hostStatus(t, p.pid)
	if id := fmt.Sprintf("%d %d %d %d", IDBase, IDBase, IDBase, IDBase); outside["Uid"] != id || outside["Gid"] != id {
		t.Errorf("on the host it runs as uid %q gid %q, want %d", outside["Uid"], outside["Gid"], IDBase)
	}
	// It is alone: its /proc shows no process of the host.
	if !reflect.DeepEqual(rep.Pids, []string{"1"}) {
		t.Errorf("its /proc shows the processes %v, want itself alone", rep.Pids)
	}
	// It was handed nothing but its output and the socket to listen on.
	allowed := regexp.MustCompile(`^(/dev/null|pipe:\[\d+\]|socket:\[\d+\]|anon_inode:\[(eventpoll|eventfd)\]|/proc/1/fd)$`)
	for fd, target := range rep.FDs {
		if !allowed.MatchString(target) {
			t.Errorf("it holds descriptor %s -> %s", fd, target)
		}
	}
	if !strings.HasPrefix(rep.FDs["4"], "socket:") || len(rep.FDs) < 4 {
		t.Errorf("control: its descriptors are %v, want the socket as 4", rep.FDs)
	}
	if _, probed := rep.Sockets["4"]; !probed || len(rep.Sockets) != 1 {
		t.Errorf("control: the sockets it was started with are %v, want descriptor 4 alone", rep.Sockets)
	}

	// Now the point: it left the directory it had confined itself to, both
	// ways, and what it found above is a file system made for it, holding
	// the world's files, a /proc of its own and the one file it needs to
	// run. Nothing of the host.
	fx.nothingReached(t, rep)
	top := strings.Split(fx.breakout, "/")[1]
	wantRoot := []string{"proc", top, "world"}
	sort.Strings(wantRoot)
	for _, name := range []string{"descriptor", "chroot"} {
		w := rep.Ways[name]
		if w.Err != "" {
			t.Errorf("control: way %q could not be taken (%s), so it shows nothing", name, w.Err)
			continue
		}
		if !reflect.DeepEqual(w.Root, wantRoot) {
			t.Errorf("way %q: above the world's files it found %v, want %v", name, w.Root, wantRoot)
		}
	}
	wantTree := append(pathChain(fx.breakout), fx.given)
	sort.Strings(wantTree)
	if tree := rep.Ways["chroot"].Tree; !reflect.DeepEqual(tree, wantTree) {
		t.Errorf("apart from the world's files and /proc, its file system holds %v, want %v", tree, wantTree)
	}
	// The files it was given are the host's own files, and it cannot change
	// them, though anyone on the host could change this one.
	if !strings.Contains(rep.GivenErr, "read-only file system") {
		t.Errorf("writing to a file it was given: %q, want it refused as read-only", rep.GivenErr)
	}
	if got, err := os.ReadFile(fx.given); err != nil || string(got) != "as it was\n" {
		t.Errorf("the file it was given now holds %q (%v)", got, err)
	}
	// That file system cannot be added to.
	if got := rep.Ways["chroot"].TopErr; !strings.Contains(got, "read-only file system") {
		t.Errorf("creating a file at the top of its file system: %q, want it refused as read-only", got)
	}
	t.Logf("evidence: a program in the file server's place left the directory it serves by two ways and found %v; it could not read %s, write to %s, create a namespace, mount or unmount; it holds %s over the world's ids and sees %d process and the interface %v",
		wantRoot, fx.canary, fx.writable, want, len(rep.Pids), rep.Interfaces)
}

func TestHostSandbox_ATakenOverVMMonitorReachesOnlyItsJail(t *testing.T) {
	fx := newHostFixture(t)
	// The real jail, with the stand-in in the hypervisor's place.
	kernel := filepath.Join(fx.dir, "kernel")
	if err := os.WriteFile(kernel, []byte("not a kernel"), 0o444); err != nil {
		t.Fatal(err)
	}
	w := fx.world(&MicroVM{Hypervisor: fx.breakout, Kernel: kernel, Initramfs: kernel})
	if err := os.MkdirAll(w.dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// 10, 232 is the device number of /dev/kvm. Whether this machine has
	// KVM does not matter: the node is never opened.
	runDir, fsListener, err := w.buildJail(10<<8 | 232)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unmountTree(w.vmDir()) })
	defer runDir.Close()
	defer fsListener.Close()
	// In the tap's place: descriptor 4.
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()

	out := &tailBuffer{max: 256 << 10}
	p, err := w.startHost(worldinit.VMMArg, worldinit.HostConfig{
		Dir:     w.vmDir(),
		Program: jailProgram,
		Args:    []string{"--kernel", jailKernel, "-canary=" + fx.canary, "-writable=" + fx.writable, "-key=" + fx.key, "-plant=" + fx.plant},
	}, []syscall.SysProcIDMap{{ContainerID: 0, HostID: VMMID, Size: 1}}, []*os.File{null}, fx.cgroupFD, out, out, nil)
	if err != nil {
		t.Fatalf("start the stand-in as a VM monitor: %v\n%s", err, out.text(4000))
	}
	rep := fx.report(t, p, out)

	fx.nothingReached(t, rep)
	plain := rep.Ways["plain"]
	if want := []string{"dev", "fs", "initramfs", "kernel", "run", "vmm"}; !reflect.DeepEqual(plain.Root, want) {
		t.Errorf("its whole file system holds %v, want %v", plain.Root, want)
	}
	wantTree := []string{"/dev", "/dev/kvm", "/dev/urandom", "/fs", "/fs/fs.sock", "/initramfs", "/kernel", "/run", "/vmm"}
	if !reflect.DeepEqual(plain.Tree, wantTree) {
		t.Errorf("its whole file system holds %v, want %v", plain.Tree, wantTree)
	}
	if plain.TopErr == "" {
		t.Errorf("it created a file at the top of its file system")
	}
	// It has no /proc, and may not change its root.
	if rep.Ways["descriptor"].Err == "" {
		t.Errorf("it has a /proc: %+v", rep.Ways["descriptor"])
	}
	if got := rep.Ways["chroot"].Err; !strings.Contains(got, "operation not permitted") {
		t.Errorf("changing its root: %q, want it refused", got)
	}
	const none = "0000000000000000"
	st := hostStatus(t, p.pid)
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if st[set] != none {
			t.Errorf("it has %s %s, want none", set, st[set])
		}
	}
	if id := fmt.Sprintf("%d %d %d %d", VMMID, VMMID, VMMID, VMMID); st["Uid"] != id || st["Gid"] != id || st["Groups"] != "" || st["NoNewPrivs"] != "1" {
		t.Errorf("on the host it runs as uid %q gid %q groups %q no_new_privs %q, want %d, no groups, 1", st["Uid"], st["Gid"], st["Groups"], st["NoNewPrivs"], VMMID)
	}
	t.Logf("evidence: a program in the VM monitor's place found %v and nothing else; it could not read %s, write to %s, change its root, create a namespace, mount or unmount; it runs as %d with no capability",
		plain.Tree, fx.canary, fx.writable, VMMID)
}
