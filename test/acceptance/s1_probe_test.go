package acceptance

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"polo/internal/microvm"
	"polo/internal/netcfg"
	"polo/internal/rootfs"
	"polo/internal/testbed"
	"polo/internal/vsock"
	"polo/internal/world"
	"polo/internal/worldinit"
)

// A first boot of one world VM, by hand: the pinned hypervisor and kernel,
// the initramfs with polod as the guest's init, the world's files through
// virtiofsd, the channel over vsock, and a tap for the link to the
// gatekeeper. It exists to find out, on a machine with KVM, whether the
// pieces fit before the world manager is built on them.

func tail(path string, lines int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "(" + err.Error() + ")"
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

type vmExec struct {
	Code   int
	Signal int
	Stdout string
	Stderr string
	Err    string
}

// vmRun runs one command in the probe's VM over a fresh connection.
func vmRun(t *testing.T, sock, stdin string, kill time.Duration, argv ...string) vmExec {
	t.Helper()
	conn, err := vsock.Dial(sock, worldinit.VMPort, 10*time.Second)
	if err != nil {
		return vmExec{Err: err.Error()}
	}
	defer conn.Close()
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	if err := worldinit.WriteJSONFrame(conn, worldinit.FrameRequest, worldinit.Request{Op: "exec", ID: 1, Argv: argv, Env: env}); err != nil {
		return vmExec{Err: err.Error()}
	}
	go func() {
		if stdin != "" {
			worldinit.WriteFrame(conn, worldinit.FrameStdin, []byte(stdin))
		}
		worldinit.WriteFrame(conn, worldinit.FrameStdinEOF, nil)
		if kill > 0 {
			time.Sleep(kill)
			worldinit.WriteJSONFrame(conn, worldinit.FrameSignal, worldinit.Request{Signal: 9})
		}
	}()
	var out vmExec
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	for {
		typ, payload, err := worldinit.ReadFrame(conn)
		if err != nil {
			out.Err = "read: " + err.Error()
			return out
		}
		switch typ {
		case worldinit.FrameStdout:
			out.Stdout += string(payload)
		case worldinit.FrameStderr:
			out.Stderr += string(payload)
		case worldinit.FrameReply:
			var r worldinit.Reply
			json.Unmarshal(payload, &r)
			if r.Op == "error" {
				out.Err = r.Error
				return out
			}
		case worldinit.FrameExit:
			var r worldinit.Reply
			json.Unmarshal(payload, &r)
			out.Code, out.Signal = r.Code, r.Signal
			return out
		}
	}
}

func TestS1Probe_BootOneVM(t *testing.T) {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skipf("no /dev/kvm here: %v", err)
	}
	pins, err := microvm.LoadPins()
	if err != nil {
		t.Fatal(err)
	}
	root, _ := testbed.RepoRoot()
	assets, err := pins.Verify(filepath.Join(root, ".cache", "microvm", runtime.GOARCH), runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	virtiofsd := ""
	for _, p := range []string{"/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd", "/usr/bin/virtiofsd"} {
		if _, err := os.Stat(p); err == nil {
			virtiofsd = p
		}
	}
	if virtiofsd == "" {
		t.Fatal("virtiofsd is not installed")
	}
	dir := newDir(t)
	t.Logf("assets: %s; virtiofsd: %s; dir: %s", assets.Version, virtiofsd, dir)

	// The world's files: the pinned base under a writable layer, as polod
	// mounts them for any world.
	base, err := rootfs.Import(bed.RootfsDir, filepath.Join(bed.Dir, "base-cache"), world.IDBase)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"upper", "work", "root"} {
		os.Mkdir(filepath.Join(dir, d), 0o755)
	}
	os.Chown(filepath.Join(dir, "upper"), world.IDBase, world.IDBase)
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off,metacopy=off,redirect_dir=off", base, filepath.Join(dir, "upper"), filepath.Join(dir, "work"))
	if err := syscall.Mount("overlay", filepath.Join(dir, "root"), "overlay", syscall.MS_NODEV|syscall.MS_NOSUID, opts); err != nil {
		t.Fatalf("overlay: %v", err)
	}
	defer syscall.Unmount(filepath.Join(dir, "root"), syscall.MNT_DETACH)
	os.WriteFile(filepath.Join(dir, "root", "etc", "hosts"), []byte("127.0.0.1 localhost\n10.77.0.1 gate.polo.internal\n"), 0o644)

	// The initramfs: polod itself as /init, and the four modules.
	initBin, err := os.ReadFile(bed.Bin("polod"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := microvm.BuildInitramfs(initBin, assets.Modules)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "initramfs"), img, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("initramfs: %d bytes", len(img))

	// virtiofsd, for this first try as plain root.
	vfsLog, _ := os.Create(filepath.Join(dir, "virtiofsd.log"))
	vfsd := traced(dir, "virtiofsd", virtiofsd, "--socket-path="+filepath.Join(dir, "fs.sock"), "--shared-dir="+filepath.Join(dir, "root"), "--cache=never", "--xattr", "--log-level=info")
	vfsd.Stdout, vfsd.Stderr = vfsLog, vfsLog
	if err := vfsd.Start(); err != nil {
		t.Fatal(err)
	}
	defer vfsd.Process.Kill()

	// The link to the gatekeeper: a tap in this network namespace, with a
	// stand-in for the gatekeeper listening on it.
	tap, err := netcfg.NewTap("ptap0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netcfg.LinkUp("ptap0"); err != nil {
		t.Fatal(err)
	}
	if err := netcfg.AddAddr("ptap0", net.ParseIP("10.77.0.1"), 30); err != nil {
		t.Fatal(err)
	}
	gate, err := net.Listen("tcp4", "10.77.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	go http.Serve(gate, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "{\"gate\": \"stand-in\", \"from\": %q}\n", r.RemoteAddr)
	}))

	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(dir, "fs.sock")); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	chLog, _ := os.Create(filepath.Join(dir, "hypervisor.log"))
	vsockPath := filepath.Join(dir, "vsock.sock")
	ch := traced(dir, "hypervisor", assets.Hypervisor,
		"--kernel", assets.Kernel,
		"--initramfs", filepath.Join(dir, "initramfs"),
		"--cmdline", "console=ttyS0 panic=-1",
		"--cpus", "boot=1",
		"--memory", "size=512M,shared=on",
		"--serial", "file="+filepath.Join(dir, "console.log"),
		"--console", "off",
		"--fs", "tag="+worldinit.VMRootTag+",socket="+filepath.Join(dir, "fs.sock")+",num_queues=1,queue_size=512",
		"--vsock", "cid=3,socket="+vsockPath,
		"--net", "fd=3,mac=02:00:00:00:00:02",
		"--guest-reset-action", "exit-vmm",
	)
	ch.ExtraFiles = []*os.File{tap}
	ch.Stdout, ch.Stderr = chLog, chLog
	began := time.Now()
	if err := ch.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- ch.Wait() }()
	defer func() {
		ch.Process.Kill()
		t.Logf("--- guest console (last lines) ---\n%s", tail(filepath.Join(dir, "console.log"), 60))
		t.Logf("--- hypervisor ---\n%s", tail(filepath.Join(dir, "hypervisor.log"), 30))
		t.Logf("--- virtiofsd ---\n%s", tail(filepath.Join(dir, "virtiofsd.log"), 30))
		for _, name := range []string{"virtiofsd", "hypervisor"} {
			if sum := traceSummary(filepath.Join(dir, name+".strace")); sum != "" {
				t.Logf("--- what %s asked the kernel for ---\n%s", name, sum)
			}
		}
	}()

	// Wait for the init to listen, then configure it.
	var conn net.Conn
	deadline := time.Now().Add(90 * time.Second)
	for {
		select {
		case err := <-exited:
			t.Fatalf("the hypervisor ended before the guest came up: %v", err)
		default:
		}
		if conn, err = vsock.Dial(vsockPath, worldinit.VMPort, 3*time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the guest's init did not come up: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("the guest's init accepted a connection %s after the hypervisor started", time.Since(began).Round(time.Millisecond))
	cfg := worldinit.Config{Hostname: "probe", RunFiles: map[string]worldinit.RunFile{"polod/hello": {Content: "from polod\n", Mode: 0o644}}}
	if err := worldinit.WriteJSONFrame(conn, worldinit.FrameRequest, worldinit.Request{Op: "config", Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	typ, payload, err := worldinit.ReadFrame(conn)
	conn.Close()
	if err != nil || typ != worldinit.FrameReply || !strings.Contains(string(payload), `"ready"`) {
		t.Fatalf("configuring the guest: type %q payload %s err %v", typ, payload, err)
	}
	t.Logf("the world was ready %s after the hypervisor started", time.Since(began).Round(time.Millisecond))

	// Commands.
	r := vmRun(t, vsockPath, "typed on stdin\n", 0, "/bin/sh", "-c", "echo to-stdout; cat; echo to-stderr >&2; exit 7")
	if r.Code != 7 || r.Stdout != "to-stdout\ntyped on stdin\n" || r.Stderr != "to-stderr\n" {
		t.Errorf("exec with all three streams: %+v", r)
	}
	for _, cmd := range []string{
		"uname -a; hostname; id; cat /run/polod/hello",
		"grep -E '^(Cap(Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp):' /proc/self/status",
		"cat /proc/self/uid_map; ls -la / | head -30; mount | head -20",
		"ls -la /dev /dev/pts; ls /sys | head",
		"ip -o addr 2>/dev/null || cat /proc/net/fib_trie | head -30; cat /proc/net/route",
		"echo made-in-the-guest > /root/probe.txt && stat -c '%u:%g %a %n' /root/probe.txt /etc/passwd /bin/sh",
		"mount -t tmpfs none /mnt; echo mount-exit=$?; unshare --user true; echo unshare-exit=$?; mknod /tmp/n c 1 3; echo mknod-exit=$?",
		"cat /proc/meminfo | head -3; nproc; cat /proc/modules; cat /proc/cmdline",
		"kill -TERM 1; sleep 0.2; echo still-here",
	} {
		r := vmRun(t, vsockPath, "", 0, "/bin/bash", "-c", cmd)
		t.Logf("guest$ %s\n  exit %d signal %d err %q\n  stdout: %s\n  stderr: %s", cmd, r.Code, r.Signal, r.Err, strings.ReplaceAll(r.Stdout, "\n", "\n          "), r.Stderr)
	}
	// The link to the gatekeeper's stand-in, with the scripted agent.
	agent, _ := os.ReadFile(bed.Bin("scriptedagent"))
	os.WriteFile(filepath.Join(dir, "root", "usr", "local", "bin", "agent"), agent, 0o755)
	r = vmRun(t, vsockPath, "", 0, "/usr/local/bin/agent", "api", "GET", "/v1/rules")
	t.Logf("agent api GET /v1/rules: exit %d err %q\n%s%s", r.Code, r.Err, r.Stdout, r.Stderr)
	if !strings.Contains(r.Stdout, "stand-in") {
		t.Errorf("the guest did not reach the gatekeeper's stand-in over the tap")
	}
	r = vmRun(t, vsockPath, "", 0, "/usr/local/bin/agent", "fetch", "-timeout", "3", "http://192.0.2.10/")
	t.Logf("direct fetch of an outside address: exit %d\n%s", r.Code, r.Stdout)

	// A command that is killed, and one whose connection polod drops.
	began = time.Now()
	r = vmRun(t, vsockPath, "", 500*time.Millisecond, "/bin/sleep", "600")
	if r.Signal != 9 || time.Since(began) > 20*time.Second {
		t.Errorf("a killed command: %+v after %s", r, time.Since(began))
	}
	// What the host sees of a file the guest's root made.
	if st, err := os.Stat(filepath.Join(dir, "upper", "root", "probe.txt")); err != nil {
		t.Errorf("the guest's file is not in the writable layer on the host: %v", err)
	} else {
		sys := st.Sys().(*syscall.Stat_t)
		t.Logf("on the host, the file made by the guest's root is owned by %d:%d", sys.Uid, sys.Gid)
	}
}

// traced returns a command, run under strace when S1_STRACE is set. The
// trace is what tells which files and system calls a sandbox for the
// program has to allow.
func traced(dir, name, path string, args ...string) *exec.Cmd {
	if os.Getenv("S1_STRACE") == "" {
		return exec.Command(path, args...)
	}
	calls := "trace=%file,socket,socketpair,connect,bind,listen,unshare,setns,mount,umount2,pivot_root,chroot,capset,capget,prctl,prlimit64,setrlimit,seccomp,clone,clone3,execve,memfd_create,setuid,setgid,setgroups,setresuid,setresgid,setfsuid,setfsgid,mknodat,mlock,mlock2,madvise,landlock_create_ruleset,io_uring_setup,userfaultfd,perf_event_open,bpf"
	full := append([]string{"-f", "--seccomp-bpf", "-o", filepath.Join(dir, name+".strace"), "-e", calls, "--", path}, args...)
	return exec.Command("strace", full...)
}

var (
	traceLineRE = regexp.MustCompile(`^\d+\s+([a-z_0-9]+)\((.*)$`)
	tracePathRE = regexp.MustCompile(`"(/[^"]*)"`)
)

// traceSummary reduces an strace output to: how often each system call was
// made, every absolute path that was named, and the first calls in order.
func traceSummary(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	calls := map[string]int{}
	paths := map[string]int{}
	var pathOrder, head []string
	for _, line := range strings.Split(string(data), "\n") {
		m := traceLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		calls[m[1]]++
		if p := tracePathRE.FindStringSubmatch(m[2]); p != nil {
			result := ""
			if i := strings.LastIndex(line, " = "); i >= 0 {
				result = line[i+3:]
			}
			if len(result) > 40 {
				result = result[:40]
			}
			key := m[1] + " " + p[1] + " => " + result
			if paths[key] == 0 {
				pathOrder = append(pathOrder, key)
			}
			paths[key]++
		}
		if len(head) < 160 && m[1] != "statx" && m[1] != "openat2" && m[1] != "madvise" {
			if len(line) > 230 {
				line = line[:230]
			}
			head = append(head, line)
		}
	}
	var names []string
	for name := range calls {
		names = append(names, fmt.Sprintf("%s:%d", name, calls[name]))
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "CALLS %s\n", strings.Join(names, " "))
	for i, key := range pathOrder {
		if i >= 220 {
			fmt.Fprintf(&b, "PATH ... and %d more\n", len(pathOrder)-i)
			break
		}
		fmt.Fprintf(&b, "PATH %dx %s\n", paths[key], key)
	}
	for _, line := range head {
		fmt.Fprintf(&b, "HEAD %s\n", line)
	}
	return b.String()
}
