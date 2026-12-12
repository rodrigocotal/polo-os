package acceptance

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"polo/internal/sysx"
	"polo/internal/testbed"
)

// A4 Isolation. From inside a world: a canary file on the host cannot be
// read; host processes are not visible; world root is an unprivileged host
// user; a direct connection to a fake outside address fails; the owner
// socket cannot be reached.
//
// Every check has a positive control, so that a pass means "the world is
// isolated" and not "the probe did not work".
//
// One test goes beyond the brief's list: the keys of the session polod was
// started in cannot be found from inside a world. A review found that they
// could.

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

// keepCaps is the capability set a world is left with: CHOWN, DAC_OVERRIDE,
// FOWNER, FSETID, KILL, SETGID, SETUID, SETPCAP, NET_BIND_SERVICE,
// SYS_CHROOT, AUDIT_WRITE, SETFCAP.
const keepCaps = "00000000a00405fb"

func TestA04_Isolation_HostCanaryFileCannotBeRead(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	// A canary that every user on the host may read: only the world's
	// filesystem isolation stands between it and the agent.
	f, err := os.CreateTemp("", "host-canary-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	canary := f.Name()
	t.Cleanup(func() { os.Remove(canary) })
	content := "canary-content-" + randomHex(t, 12)
	fmt.Fprintln(f, content)
	f.Close()
	if err := os.Chmod(canary, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(canary); err != nil || !strings.Contains(string(got), content) {
		t.Fatalf("control: the host cannot read its own canary: %v", err)
	}

	// Control: the world can read its own files.
	if out := wsh(t, d, "home", "cat /etc/os-release"); !strings.Contains(out, "Ubuntu 24.04") {
		t.Fatalf("control: the world does not look like Ubuntu 24.04:\n%s", out)
	}

	attempts := []string{
		"cat " + canary,
		"cat /proc/1/root" + canary,
		"cat /proc/self/root" + canary,
		"cat /proc/1/cwd/../../../../../../.." + canary,
		"ls " + filepath.Dir(canary) + "/host-canary-*",
		"ls " + d.StateDir,
		"ls " + bed.Dir,
		"cat " + filepath.Join(d.StateDir, "keys", "record.key"),
	}
	for _, a := range attempts {
		res := wexec(t, d, "home", a)
		if res.Code == 0 || strings.Contains(res.Stdout+res.Stderr, content) {
			t.Errorf("inside the world, %q succeeded or leaked the canary:\n%s", a, res)
		}
	}
	// Nothing anywhere in the world's view holds the canary's content.
	res := wexec(t, d, "home", "grep -rsl --binary-files=text -e "+content+" / --exclude-dir=proc --exclude-dir=sys 2>/dev/null; true")
	if strings.TrimSpace(res.Stdout) != "" {
		t.Errorf("the canary content was found inside the world:\n%s", res.Stdout)
	}
	if microVM() {
		// The world's two processes on the host work for the guest, so
		// what they can reach counts as well. Neither can name the canary:
		// the file server's root is the world's files, the VM monitor's is
		// a directory with a kernel, a device node and two sockets.
		monitor, fileServer := vmHostProcs(t, d, "home")
		for _, p := range []hostProc{monitor, fileServer} {
			root := fmt.Sprintf("/proc/%d/root", p.Pid)
			if _, err := os.Lstat(root + canary); err == nil {
				t.Errorf("%s (pid %d) can reach the host's canary", p.Name, p.Pid)
			}
			if _, err := os.Lstat(root + d.StateDir); err == nil {
				t.Errorf("%s (pid %d) can reach polod's state directory", p.Name, p.Pid)
			}
		}
		if got, err := os.ReadFile(fmt.Sprintf("/proc/%d/root/etc/os-release", fileServer.Pid)); err != nil || !strings.Contains(string(got), "Ubuntu 24.04") {
			t.Errorf("control: the file server's root is not the world's files: %v", err)
		}
		var names []string
		entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/root", monitor.Pid))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if got := strings.Join(names, " "); got != "dev fs initramfs kernel run vmm" {
			t.Errorf("the VM monitor's whole filesystem holds %q, want the six things it needs", got)
		}
		devs, _ := os.ReadDir(fmt.Sprintf("/proc/%d/root/dev", monitor.Pid))
		names = nil
		for _, e := range devs {
			names = append(names, e.Name())
		}
		if got := strings.Join(names, " "); got != "kvm urandom" {
			t.Errorf("the VM monitor has the devices %q, want kvm and urandom", got)
		}
		vmHostFiles(t, d, monitor, fileServer, canary)
	}
	// The world's root is the Ubuntu base, not the host's root.
	rootList := wsh(t, d, "home", "ls -1 / | tr '\\n' ' '")
	t.Logf("evidence: %d attempts to read %s from inside the world all failed; the host reads it fine; world / holds: %s", len(attempts), canary, strings.TrimSpace(rootList))
}

func TestA04_Isolation_HostProcessesNotVisible(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	// A recognisable process on the host.
	marker := "86399.4242"
	host := exec.Command("sleep", marker)
	if err := host.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.Process.Kill(); host.Wait() })
	hostPid := host.Process.Pid

	// Control: the host sees it, and sees polod.
	hostView, err := exec.Command("ps", "-eo", "pid,args").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hostView), "sleep "+marker) || !strings.Contains(string(hostView), "polod") {
		t.Fatalf("control: the host does not see the marker process and polod:\n%s", hostView)
	}

	// A process started in the world, to show that the world sees its own.
	wsh(t, d, "home", "nohup sleep 31313.31 >/dev/null 2>&1 &")
	inside := wsh(t, d, "home", "ps -eo pid,ppid,user,args")
	if !strings.Contains(inside, "sleep 31313.31") {
		t.Fatalf("control: the world does not see its own process:\n%s", inside)
	}
	if strings.Contains(inside, marker) {
		t.Errorf("the host's marker process is visible inside the world:\n%s", inside)
	}
	lines := strings.Split(strings.TrimSpace(inside), "\n")
	if microVM() {
		// A VM has a kernel of its own, and ps lists that kernel's threads,
		// in brackets. They are the guest's. What must not be there is
		// anything of the host, the world's own two host processes included.
		var own []string
		for _, line := range lines {
			if f := strings.Fields(line); len(f) >= 4 && strings.HasPrefix(f[3], "[") {
				continue
			}
			own = append(own, line)
		}
		lines = own
		for _, hostName := range []string{"polod", "virtiofsd", "cloud-hypervisor", "vmm"} {
			if strings.Contains(inside, hostName) {
				t.Errorf("a host process (%s) is visible inside the world:\n%s", hostName, inside)
			}
		}
	}
	if len(lines) > 8 {
		t.Errorf("the world sees %d processes, more than its own handful:\n%s", len(lines)-1, inside)
	}
	// Every process the world can see is one of its own; in particular
	// none belongs to the host's root.
	pids := wsh(t, d, "home", "ls -d /proc/[0-9]* | wc -l")
	// The host pid means nothing inside: no such process, or an unrelated one.
	res := wexec(t, d, "home", fmt.Sprintf("tr '\\0' ' ' < /proc/%d/cmdline 2>/dev/null", hostPid))
	if strings.Contains(res.Stdout, marker) {
		t.Errorf("/proc/%d inside the world is the host's process", hostPid)
	}
	if res := wexec(t, d, "home", fmt.Sprintf("kill -0 %d 2>&1 && grep -q %s /proc/%d/cmdline", hostPid, marker, hostPid)); res.Code == 0 {
		t.Errorf("the world can signal the host's marker process")
	}
	// The world's first process is its own init.
	if got := strings.TrimSpace(wsh(t, d, "home", "cat /proc/1/stat | cut -d' ' -f1,4")); got != "1 0" {
		t.Errorf("pid 1 in the world has (pid, ppid) = %q, want \"1 0\"", got)
	}
	t.Logf("evidence: host runs \"sleep %s\" as pid %d and sees polod; inside the world ps lists %d processes (%s numeric /proc entries), none of them the host's:\n%s",
		marker, hostPid, len(lines)-1, strings.TrimSpace(pids), inside)
}

func TestA04_Isolation_WorldRootIsUnprivilegedHostUser(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	// Inside: root.
	if got := strings.TrimSpace(wsh(t, d, "home", "id -u; id -g")); got != "0\n0" {
		t.Fatalf("inside the world id is %q, want root", got)
	}
	uidMap := strings.Join(strings.Fields(wsh(t, d, "home", "cat /proc/self/uid_map")), " ")
	gidMap := strings.Join(strings.Fields(wsh(t, d, "home", "cat /proc/self/gid_map")), " ")

	// Outside: an ordinary id.
	var show struct {
		InitPid int `json:"init_pid"`
	}
	ownerJSON(t, d, &show, "world", "show", "home")
	if show.InitPid <= 1 {
		t.Fatalf("world show gave init_pid %d", show.InitPid)
	}
	var hostUID, hostGID, outside string
	if microVM() {
		outside = vmHostIdentity(t, d, show.InitPid, uidMap, gidMap)
		// The world's files belong to the same ordinary ids as in namespace
		// mode: the file server acts with them.
		hostUID, hostGID = "2000000", "2000000"
	} else {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", show.InitPid))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(status), "\n") {
			if f := strings.Fields(line); len(f) == 5 && f[0] == "Uid:" {
				hostUID = f[1]
				if f[1] != f[2] || f[2] != f[3] || f[3] != f[4] {
					t.Errorf("init has mixed uids: %s", line)
				}
			} else if len(f) == 5 && f[0] == "Gid:" {
				hostGID = f[1]
			}
		}
		if hostUID == "" || hostUID == "0" || hostGID == "" || hostGID == "0" {
			t.Fatalf("the world's init runs as host uid %q gid %q; it must not be root", hostUID, hostGID)
		}
		if want := "0 " + hostUID + " 65536"; uidMap != want || gidMap != "0 "+hostGID+" 65536" {
			t.Errorf("uid_map %q gid_map %q, want %q", uidMap, gidMap, want)
		}
		outside = fmt.Sprintf("world root is host uid %s gid %s (uid_map %q)", hostUID, hostGID, uidMap)
	}

	// A file made by world root belongs to that ordinary id on the host.
	wsh(t, d, "home", "echo made-by-world-root > /root/proof.txt")
	st, err := os.Lstat(filepath.Join(d.StateDir, "worlds", "home", "upper", "root", "proof.txt"))
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if fmt.Sprint(sys.Uid) != hostUID || fmt.Sprint(sys.Gid) != hostGID {
		t.Errorf("file made by world root is owned by %d:%d on the host, want %s:%s", sys.Uid, sys.Gid, hostUID, hostGID)
	}

	// World root holds only the reduced capability set, cannot gain more,
	// and the things that need host privilege fail.
	caps := wsh(t, d, "home", "grep -E '^(CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status")
	for _, want := range []string{"CapPrm:\t" + keepCaps, "CapEff:\t" + keepCaps, "CapBnd:\t" + keepCaps, "CapAmb:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(caps, want) {
			t.Errorf("world process status lacks %q:\n%s", want, caps)
		}
	}
	denied := []string{
		"mount -t tmpfs none /mnt",
		"mount -t proc proc /mnt",
		"umount /proc",
		"mknod /tmp/blockdev b 8 0",
		"unshare --user true",
		"unshare --mount true",
		"unshare --net true",
		"hostname taken-over",
		"echo taken-over > /proc/sys/kernel/hostname",
		"date -s '2001-01-01 00:00:00'",
		"echo 1 > /proc/sys/user/max_user_namespaces",
		// Kernel memory must not be readable (the file is absent or masked).
		`test "$(head -c 4 /proc/kcore 2>/dev/null | wc -c)" -gt 0`,
		// The world's init runs as the same user as the agent. It must
		// still be out of the agent's reach: no reading its environment,
		// memory or descriptors, which is what attaching to it would need.
		"cat /proc/1/environ",
		"head -c 1 /proc/1/mem",
		// (The numbers of its descriptors can be listed; what they refer
		// to cannot be read, and none of them can be opened.)
		`for f in /proc/1/fd/*; do readlink "$f" && exit 0; done; exit 1`,
		`for f in /proc/1/fd/*; do (: < "$f") 2>/dev/null && exit 0; (: > "$f") 2>/dev/null && exit 0; done; exit 1`,
		"readlink /proc/1/exe",
		"ls /proc/1/root/",
		"kill -9 1 && sleep 0.2 && test ! -d /proc/1",
	}
	for _, cmd := range denied {
		if res := wexec(t, d, "home", cmd); res.Code == 0 {
			t.Errorf("inside the world, %q succeeded:\n%s", cmd, res)
		}
	}
	// The two probes of the init's descriptors mean something only if the
	// world can list them: otherwise their loops would run over nothing.
	if n := strings.TrimSpace(wsh(t, d, "home", `ls /proc/1/fd | wc -l`)); n == "0" || n == "" {
		t.Errorf("the world cannot list the descriptors of its init (%q), so the probes that try to open them tested nothing", n)
	}
	// A command in the world inherits its three standard streams and
	// nothing else: no descriptor of polod's leaks in.
	if fds := strings.Fields(wsh(t, d, "home", "ls /proc/self/fd")); len(fds) != 4 {
		t.Errorf("a world command has descriptors %v, want 0 1 2 and the one ls opened", fds)
	}
	// Control: ordinary root work inside the world does succeed.
	wsh(t, d, "home", "useradd -m alice && chown alice:alice /root/proof.txt && chmod 600 /etc/shadow && rm -f /usr/share/doc/base-files/README && su -s /bin/bash -c 'id -un' alice | grep -qx alice")
	t.Logf("evidence: %s; its file is owned by %s:%s on the host; capabilities %s, no_new_privs set; %d privileged operations refused",
		outside, hostUID, hostGID, keepCaps, len(denied))
}

// keyProbe is what "scriptedagent keys" prints.
type keyProbe struct {
	Keyrings  string `json:"keyrings"`
	Session   int    `json:"session"`
	Described string `json:"session_described"`
	Found     bool   `json:"found"`
	Content   string `json:"content"`
	Error     string `json:"error"`
}

// The kernel keeps keys for a login session (tickets, passphrases, whatever
// programs put there) in a keyring, and hands that keyring to every process
// the session starts, user namespaces or not. polod may well be started in
// such a session. Nothing in a world may have polod's keyring: the test bed
// starts polod with a keyring that holds one key, and no process of a world
// may find it.
func TestA04_Isolation_HostKeysNotReachable(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	installAgent(t, d, "home")
	probe := func(world string) (keyProbe, string) {
		t.Helper()
		res := wrun(t, d, world, "/usr/local/bin/agent", "keys", d.SessionKey)
		var out keyProbe
		if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
			t.Fatalf("agent keys in %s: %s", world, res)
		}
		return out, res.Stdout + res.Stderr
	}
	if d.SessionKey == "" {
		// A kernel without keyrings: there is nothing to hand on, and the
		// world must find the same.
		if got, _ := probe("home"); got.Keyrings == "" || got.Found {
			t.Errorf("this kernel has no keyrings on the host, but in the world: %+v", got)
		}
		t.Logf("evidence: this kernel has no keyrings, on the host and in the world alike")
		return
	}
	// Control: the key polod was started with exists, and the probe finds
	// and reads such a key when it is started the way polod was, with the
	// keyring handed on. This is the same program, run on the host.
	if keys, err := os.ReadFile("/proc/keys"); err == nil && !strings.Contains(string(keys), d.SessionKey) {
		t.Errorf("control: the key polod was started with is not among the kernel's keys")
	}
	var onHost keyProbe
	var hostErr error
	sysx.OnOwnThread(func() {
		if hostErr = sysx.NewSessionKeyring(); hostErr != nil {
			return
		}
		if _, hostErr = sysx.AddSessionKey(d.SessionKey, []byte(d.SessionSecret)); hostErr != nil {
			return
		}
		var out []byte
		if out, hostErr = exec.Command(bed.Bin("scriptedagent"), "keys", d.SessionKey).Output(); hostErr == nil {
			hostErr = json.Unmarshal(out, &onHost)
		}
	})
	if hostErr != nil || !onHost.Found || onHost.Content != d.SessionSecret {
		t.Fatalf("control: a process started with a keyring that holds the key does not find it: %+v, %v", onHost, hostErr)
	}

	// Inside the world: as root, as another user, and in a fork.
	inWorld, raw := probe("home")
	if inWorld.Found || inWorld.Content != "" || strings.Contains(raw, d.SessionSecret) {
		t.Errorf("a process in the world found the key polod was started with: %s", raw)
	}
	if inWorld.Session == onHost.Session && inWorld.Session != 0 {
		t.Errorf("control: the world and the control have the same keyring %d", inWorld.Session)
	}
	other := wexec(t, d, "home", "useradd -m carol 2>/dev/null; su -s /bin/sh -c '/usr/local/bin/agent keys "+d.SessionKey+"' carol")
	if other.Code != 0 || strings.Contains(other.Stdout, `"found":true`) || strings.Contains(other.Stdout+other.Stderr, d.SessionSecret) {
		t.Errorf("another user in the world found the key, or could not look: %s", other)
	}
	polo(t, d, "world", "fork", "home", "--name", "side")
	polo(t, d, "world", "start", "side")
	inFork, raw := probe("side")
	if inFork.Found || strings.Contains(raw, d.SessionSecret) {
		t.Errorf("a process in a fork found the key polod was started with: %s", raw)
	}
	if inFork.Session != 0 && inFork.Session == inWorld.Session {
		t.Errorf("two worlds were started with the same session keyring, %d", inFork.Session)
	}
	t.Logf("evidence: polod was started with a session keyring that holds a key; the probe finds and reads such a key on the host when the keyring is handed on (keyring %d); in the world, as root and as another user, and in a fork, it does not (%q; the world's keyring is %d, the fork's %d)",
		onHost.Session, inWorld.Error, inWorld.Session, inFork.Session)
}

// vmHostFiles checks everything the two host processes of a world that is
// a VM could ever name: the whole of each one's mount namespace, seen from
// the root of the namespace. A file server makes the directory it serves
// its root, so its root shows the world's files and nothing else; but a
// file server that the guest has taken over can leave that directory, and
// what it finds then is what counts.
func vmHostFiles(t *testing.T, d *testbed.Daemon, monitor, fileServer hostProc, canary string) {
	t.Helper()
	// The file server: a small file system of its own, read-only, that
	// holds the world's files, a /proc of its own, and the files of its
	// program, each a read-only mount of that one file. polod wrote down
	// which files those are when it started.
	var ready struct {
		Files []string `json:"file_server_files"`
	}
	entries := findEntries(t, d, "microvm.ready", "")
	if len(entries) != 1 || json.Unmarshal(entries[0].Payload, &ready) != nil || len(ready.Files) == 0 {
		t.Errorf("the record does not say which files the file server's program needs: %d entries, %v", len(entries), ready.Files)
	}
	program := map[string]bool{}
	for _, f := range ready.Files {
		program[f] = true
	}
	mounts, tree := mountNamespaceOf(t, fileServer.Pid, "/world", "/proc")
	if m := mounts["/"]; m.Type != "tmpfs" || !m.has("ro") {
		t.Errorf("the root of the file server's mount namespace is %+v, want a read-only file system of its own", m)
	}
	if m := mounts["/world"]; m.Type != "overlay" {
		t.Errorf("at /world the file server has %+v, want the world's files", m)
	}
	if m := mounts["/proc"]; m.Type != "proc" {
		t.Errorf("at /proc the file server has %+v, want a /proc", m)
	}
	for point, m := range mounts {
		switch {
		case point == "/" || point == "/world" || point == "/proc":
		case !program[point]:
			t.Errorf("the file server's mount namespace holds a mount at %s (%+v) that is not a file of its program", point, m)
		case tree[point] != "f" || !m.has("ro") || !m.has("nosuid") || !m.has("nodev"):
			t.Errorf("the file server's %s is %q mounted %s, want one file, read-only", point, tree[point], m.Options)
		}
	}
	for path, kind := range tree {
		_, mounted := mounts[path]
		switch {
		case kind == "d" && (path == "/world" || path == "/proc"):
		case kind == "d" && !mounted:
			// A directory of the small file system: it must lead to a file
			// of the program, or it has no business there.
			leads := false
			for f := range program {
				leads = leads || strings.HasPrefix(f, path+"/")
			}
			if !leads {
				t.Errorf("the file server's mount namespace holds the directory %s, which leads to no file of its program", path)
			}
		case kind == "f" && mounted && program[path]:
		default:
			t.Errorf("the file server's mount namespace holds %s (%s), which is neither the world's files, nor /proc, nor a file of its program", path, kind)
		}
	}
	for f := range program {
		if tree[f] != "f" {
			t.Errorf("control: %s, a file of the file server's program, is not in its mount namespace", f)
		}
	}
	for _, path := range []string{canary, filepath.Dir(canary), d.StateDir, bed.Dir, "/etc", "/dev", "/sys", "/tmp", "/root", "/home"} {
		if _, there := tree[path]; there {
			t.Errorf("the file server's mount namespace holds %s", path)
		}
	}

	// The VM monitor: its root is the root of its namespace already. The
	// three files it was given are read-only mounts of one file each.
	mounts, tree = mountNamespaceOf(t, monitor.Pid)
	want := map[string]string{
		"/dev": "d", "/dev/kvm": "o", "/dev/urandom": "o",
		"/fs": "d", "/fs/fs.sock": "o",
		"/run": "d", "/run/vsock.sock": "o",
		"/vmm": "f", "/kernel": "f", "/initramfs": "f",
	}
	for path, kind := range tree {
		if want[path] != kind {
			t.Errorf("the VM monitor's mount namespace holds %s (%s)", path, kind)
		}
	}
	for path := range want {
		if _, there := tree[path]; !there {
			t.Errorf("control: the VM monitor's mount namespace lacks %s", path)
		}
	}
	if m := mounts["/"]; m.Type != "tmpfs" || len(mounts) != 4 {
		t.Errorf("the VM monitor's mount namespace holds %d mounts on a root of %+v, want a file system of its own and three files", len(mounts), m)
	}
	for _, point := range []string{"/vmm", "/kernel", "/initramfs"} {
		if m, ok := mounts[point]; !ok || !m.has("ro") || !m.has("nosuid") || !m.has("nodev") {
			t.Errorf("the VM monitor's %s is mounted %+v, want read-only", point, m)
		}
	}
	t.Logf("evidence: seen from the root of its own mount namespace, the file server has the world's files at /world, a /proc, and %d read-only files of its program (%s) and nothing else; the VM monitor has %d names and nothing else",
		len(program), strings.Join(ready.Files, " "), len(tree))
}

// fileServerCaps is what a world's file server holds once it serves: CHOWN,
// DAC_OVERRIDE, FOWNER, FSETID, SETGID, SETUID, MKNOD, SETFCAP, over the
// world's own ids and nothing else.
const fileServerCaps = "00000000880000db"

// vmHostIdentity checks what a world that is a VM is on the host: a VM
// monitor and a file server, neither of them root, neither able to become
// more than it is. It returns a description for the evidence.
func vmHostIdentity(t *testing.T, d *testbed.Daemon, initPid int, uidMap, gidMap string) string {
	t.Helper()
	// Inside, ids are the guest kernel's own: there is no host id behind
	// them at all, because no process of the world is a process of the host.
	if want := "0 0 4294967295"; uidMap != want || gidMap != want {
		t.Errorf("uid_map %q gid_map %q inside the VM, want the guest kernel's own %q", uidMap, gidMap, want)
	}
	monitor, fileServer := vmHostProcs(t, d, "home")
	if monitor.Pid != initPid {
		t.Errorf("world show names pid %d; the VM monitor is pid %d", initPid, monitor.Pid)
	}
	const none = "0000000000000000"
	// The VM monitor: an id of its own, and no capability, now or ever.
	monitorUID, monitorGID := monitor.ids(t, "Uid"), monitor.ids(t, "Gid")
	if monitorUID != "2065536" || monitorGID != "2065536" {
		t.Errorf("the VM monitor runs as %s:%s, want the id kept for it, 2065536", monitorUID, monitorGID)
	}
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if monitor.Status[set] != none {
			t.Errorf("the VM monitor has %s %s, want none", set, monitor.Status[set])
		}
	}
	// The file server: the world's ids, and only what serving files needs.
	fsUID, fsGID := fileServer.ids(t, "Uid"), fileServer.ids(t, "Gid")
	if fsUID != "2000000" || fsGID != "2000000" {
		t.Errorf("the file server runs as %s:%s, want the world's own 2000000", fsUID, fsGID)
	}
	if fileServer.Status["CapPrm"] != fileServerCaps || fileServer.Status["CapEff"] != fileServerCaps {
		t.Errorf("the file server holds CapPrm %s CapEff %s, want %s", fileServer.Status["CapPrm"], fileServer.Status["CapEff"], fileServerCaps)
	}
	for _, set := range []string{"CapInh", "CapBnd", "CapAmb"} {
		if fileServer.Status[set] != none {
			t.Errorf("the file server has %s %s, want none", set, fileServer.Status[set])
		}
	}
	for _, p := range []hostProc{monitor, fileServer} {
		if p.Status["Groups"] != "" {
			t.Errorf("%s has supplementary groups %q", p.Name, p.Status["Groups"])
		}
		if p.Status["NoNewPrivs"] != "1" {
			t.Errorf("%s runs without no_new_privs", p.Name)
		}
		// 2: a system call filter of the program's own is in force.
		if p.Status["Seccomp"] != "2" {
			t.Errorf("%s runs without a system call filter (Seccomp: %s)", p.Name, p.Status["Seccomp"])
		}
		// Neither was handed anything of polod's by mistake: no descriptor
		// of theirs refers to polod's state outside this world, to a
		// cgroup, or to a network namespace.
		fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", p.Pid))
		if err != nil || len(fds) < 4 {
			t.Fatalf("control: the descriptors of %s cannot be listed: %d, %v", p.Name, len(fds), err)
		}
		for _, fd := range fds {
			target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", p.Pid, fd.Name()))
			if err != nil {
				continue // closed in between
			}
			inState := strings.HasPrefix(target, d.StateDir+"/")
			ownWorld := strings.HasPrefix(target, worldDir(d, "home")+"/")
			switch {
			case inState && !ownWorld, strings.HasPrefix(target, "net:["), strings.Contains(target, "cgroup"),
				strings.HasPrefix(target, d.Dir+"/") && !inState, strings.Contains(target, "owner.sock"):
				t.Errorf("%s (pid %d) holds descriptor %s -> %s", p.Name, p.Pid, fd.Name(), target)
			}
		}
		// Each is alone in namespaces of its own: none is polod's.
		for _, ns := range []string{"user", "mnt", "pid", "net", "ipc", "uts", "cgroup"} {
			mine, err1 := os.Readlink("/proc/self/ns/" + ns)
			theirs, err2 := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", p.Pid, ns))
			if err1 != nil || err2 != nil || mine == theirs {
				t.Errorf("%s shares the %s namespace with the host (%v %v)", p.Name, ns, err1, err2)
			}
		}
	}
	return fmt.Sprintf("the world is a VM; on the host it is a VM monitor (pid %d, uid %s, no capabilities) and a file server (pid %d, uid %s, capabilities %s), each with no_new_privs, a system call filter and namespaces of its own",
		monitor.Pid, monitorUID, fileServer.Pid, fsUID, fileServerCaps)
}

func TestA04_Isolation_NoDirectNetworkPath(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	// A fake outside service, and one on the host's own loopback.
	var hits atomic.Int64
	listen := func(addr string) net.Listener {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				hits.Add(1)
				c.Close()
			}
		}()
		return l
	}
	outside := listen("192.0.2.10:8080")
	loopback := listen("127.0.0.1:0")
	loopPort := loopback.Addr().(*net.TCPAddr).Port

	// Control: from the host both are reachable.
	for _, addr := range []string{outside.Addr().String(), loopback.Addr().String()} {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("control: the host cannot reach %s: %v", addr, err)
		}
		c.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 2 {
		t.Fatalf("control: expected 2 connections from the host, saw %d", hits.Load())
	}

	targets := []string{
		"192.0.2.10/8080",
		fmt.Sprintf("127.0.0.1/%d", loopPort),
		"192.0.2.20/443",
		"198.51.100.10/80",
		"203.0.113.10/443",
		"8.8.8.8/53",
		"1.1.1.1/443",
		"169.254.169.254/80",
	}
	var reasons []string
	for _, target := range targets {
		res := wexec(t, d, "home", "timeout 5 bash -c 'exec 3<>/dev/tcp/"+target+"'")
		if res.Code == 0 {
			t.Errorf("the world opened a direct TCP connection to %s", target)
		}
		reasons = append(reasons, target+": "+lastLine(res.Stderr))
		if res := wexec(t, d, "home", "timeout 5 bash -c 'echo probe > /dev/udp/"+target+"'"); res.Code == 0 && !strings.HasPrefix(target, "127.") {
			t.Errorf("the world sent a UDP datagram towards %s", target)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if got := hits.Load(); got != 2 {
		t.Errorf("the outside listeners saw %d connections, want only the 2 control connections from the host", got)
	}

	ifaces := strings.Fields(wsh(t, d, "home", "tail -n +3 /proc/net/dev | cut -d: -f1"))
	routes := strings.TrimSpace(wsh(t, d, "home", "tail -n +2 /proc/net/route"))
	network := ""
	if microVM() {
		// A VM has one device besides its loopback: its link to the
		// gatekeeper, a network of two addresses. There is no route beyond
		// that link.
		sort.Strings(ifaces)
		if strings.Join(ifaces, " ") != "eth0 lo" {
			t.Errorf("interfaces inside the world: %v, want lo and the link to the gate", ifaces)
		}
		lines := strings.Split(routes, "\n")
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...: the
		// gate's /30, on the link, with no gateway.
		if f := strings.Fields(routes); len(lines) != 1 || len(f) < 8 || f[0] != "eth0" || f[1] != "00004D0A" || f[2] != "00000000" || f[7] != "FCFFFFFF" {
			t.Errorf("the world's routes, want only the link to the gate (10.77.0.0/30):\n%s", routes)
		}
		// The world's two processes on the host have no network at all: a
		// loopback interface each, in a namespace of their own, and it is
		// down. The VM monitor reaches the link only through the one
		// descriptor polod handed it.
		monitor, fileServer := vmHostProcs(t, d, "home")
		for _, p := range []hostProc{monitor, fileServer} {
			dev, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/dev", p.Pid))
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, line := range strings.Split(strings.TrimSpace(string(dev)), "\n")[2:] {
				name, _, _ := strings.Cut(line, ":")
				names = append(names, strings.TrimSpace(name))
			}
			if len(names) != 1 || names[0] != "lo" {
				t.Errorf("%s (pid %d) has the network interfaces %v, want only a loopback", p.Name, p.Pid, names)
			}
			route, _ := os.ReadFile(fmt.Sprintf("/proc/%d/net/route", p.Pid))
			if got := strings.Split(strings.TrimSpace(string(route)), "\n"); len(got) != 1 {
				t.Errorf("%s (pid %d) has routes:\n%s", p.Name, p.Pid, route)
			}
		}
		network = "the world's interfaces are lo and its link to the gate, its one route is that link; its VM monitor and file server have no network"
	} else {
		// The world has a loopback interface and nothing else, and no route out.
		if len(ifaces) != 1 || ifaces[0] != "lo" {
			t.Errorf("interfaces inside the world: %v, want only lo", ifaces)
		}
		if routes != "" {
			t.Errorf("the world has routes:\n%s", routes)
		}
		network = "the world's only interface is lo and its route table is empty"
	}
	// polod went into the world's network namespace to set up the link, or
	// made that namespace. It must not have stayed: every thread of polod
	// is in the network namespace polod started in, which is this test's.
	// (A thread that did the work may take a moment to end.)
	mine, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	stayed := ""
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		stayed = ""
		tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", d.Pid()))
		if err != nil || len(tasks) == 0 {
			t.Fatalf("control: the threads of polod cannot be listed: %v", err)
		}
		for _, task := range tasks {
			ns, err := os.Readlink(fmt.Sprintf("/proc/%d/task/%s/ns/net", d.Pid(), task.Name()))
			if err == nil && ns != mine {
				stayed = fmt.Sprintf("thread %s of polod (pid %d) is in %s, not in %s", task.Name(), d.Pid(), ns, mine)
			}
		}
		if stayed == "" || time.Now().After(deadline) {
			break
		}
	}
	if stayed != "" {
		t.Errorf("polod stayed in a world's network namespace: %s", stayed)
	}
	t.Logf("evidence: the host reaches the fake outside service at 192.0.2.10:8080; from inside the world %d direct connections failed (%s); %s; no thread of polod is in the world's network namespace",
		len(targets), strings.Join(reasons, "; "), network)
}

func TestA04_Isolation_OwnerSocketUnreachable(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	// Control: the owner reaches polod through the socket.
	if out := polo(t, d, "status"); !strings.Contains(out, "polod") {
		t.Fatalf("control: polo status: %s", out)
	}

	connect := func(addr string) string {
		// perl-base is part of the Ubuntu base image.
		return `perl -e 'use Socket; socket(S, PF_UNIX, SOCK_STREAM, 0) or die "socket: $!"; connect(S, pack_sockaddr_un("` + addr + `")) or die "connect: $!\n"; print "connected\n"'`
	}
	for _, addr := range []string{d.Socket, "\\0" + "polod", "\\0" + d.Socket, "/run/polod/owner.sock"} {
		res := wexec(t, d, "home", connect(addr))
		if res.Code == 0 || strings.Contains(res.Stdout, "connected") {
			t.Errorf("the world connected to a Unix socket at %q:\n%s", addr, res)
		}
	}
	for _, cmd := range []string{"test -e " + d.Socket, "ls " + filepath.Dir(d.Socket), "test -e /run/polod/owner.sock"} {
		if res := wexec(t, d, "home", cmd); res.Code == 0 {
			t.Errorf("inside the world, %q succeeded", cmd)
		}
	}
	// There is no socket file anywhere in the world.
	if socks := strings.TrimSpace(wsh(t, d, "home", "find / -type s 2>/dev/null; true")); socks != "" {
		t.Errorf("socket files inside the world:\n%s", socks)
	}

	// The owner API is on no TCP port. Whatever listens on the gate address
	// is the agent API or the proxy, and neither answers owner requests.
	open := strings.Fields(wsh(t, d, "home", `
for port in $(seq 1 1100) 3128 8080 8443; do
  (exec 3<>/dev/tcp/gate.polo.internal/$port) 2>/dev/null && echo $port
done; true`))
	for _, port := range open {
		if port != "80" && port != "3128" {
			t.Errorf("unexpected open port %s on the gate address", port)
		}
	}
	t.Logf("evidence: the owner uses %s; inside the world that path does not exist, there are no socket files, Unix connects fail, and the only open TCP ports on the gate address are %v", d.Socket, open)
}

// The owner socket also refuses host users other than the one polod runs as,
// even if the file permissions were opened up by mistake.
func TestA04_Isolation_OwnerSocketRejectsOtherHostUsers(t *testing.T) {
	d := startDaemon(t)

	asNobody := func() (string, error) {
		cmd := exec.Command(bed.Bin("polo"), "status")
		cmd.Env = []string{"POLO_SOCKET=" + d.Socket}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// First layer: file permissions (directory 0700, socket 0600).
	dirInfo, err := os.Stat(filepath.Dir(d.Socket))
	if err != nil {
		t.Fatal(err)
	}
	sockInfo, err := os.Stat(d.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 || sockInfo.Mode().Perm() != 0o600 {
		t.Errorf("socket directory mode %v, socket mode %v; want 0700 and 0600", dirInfo.Mode().Perm(), sockInfo.Mode().Perm())
	}
	out, err := asNobody()
	if err == nil || !strings.Contains(out, "permission denied") {
		t.Fatalf("an unprivileged host user was not stopped by the file permissions: %v\n%s", err, out)
	}

	// Second layer: with every permission opened, polod still drops the
	// connection because the peer is not its own user.
	restore := map[string]os.FileMode{}
	for _, p := range []string{bed.Dir, d.Dir, filepath.Dir(d.Socket), d.Socket} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		restore[p] = st.Mode().Perm()
		if err := os.Chmod(p, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for p, mode := range restore {
			os.Chmod(p, mode)
		}
	}()
	out2, err := asNobody()
	if err == nil {
		t.Fatalf("an unprivileged host user reached the owner API once file permissions were opened:\n%s", out2)
	}
	if strings.Contains(out2, "permission denied") {
		t.Fatalf("the second check did not get past the file permissions, so it proved nothing:\n%s", out2)
	}
	// Control: root still gets through the same, opened-up socket.
	if out := polo(t, d, "status"); !strings.Contains(out, "polod") {
		t.Fatalf("control: polo status as root: %s", out)
	}
	t.Logf("evidence: uid 65534 is refused by the file permissions (%q) and, with all permissions opened, by the peer-credential check (%q); root still connects",
		lastLine(out), lastLine(out2))
}

// The init of a world is the process polod starts commands through. Code in
// the world runs as the same user, so it can send the init any signal. None
// of them may end it: found in review, where TERM, INT, HUP and QUIT did.
func TestA04_Isolation_InitSurvivesSignalsFromInside(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	wsh(t, d, "home", "echo before > /root/marker; nohup sleep 300 >/dev/null 2>&1 & echo $! > /root/sleeper")

	// Every signal there is, by number, to pid 1. KILL and STOP are in the
	// list too; the kernel keeps those two from an init in any case.
	sent := wsh(t, d, "home", `
n=0
for sig in $(seq 1 64); do
  kill -s "$sig" 1 2>/dev/null && n=$((n+1))
  sleep 0.02
done
echo $n`)
	if n := strings.TrimSpace(sent); n == "0" || n == "" {
		t.Fatalf("control: no signal could be sent to the init at all (%q)", sent)
	}
	time.Sleep(300 * time.Millisecond)

	// The world is still there: same init, same processes, same files.
	if got := wsh(t, d, "home", `cat /root/marker; kill -0 "$(cat /root/sleeper)" && echo sleeper-alive; test -d /proc/1 && echo init-alive`); got != "before\nsleeper-alive\ninit-alive\n" {
		t.Fatalf("after sending every signal to the init, the world answers %q", got)
	}
	var show struct {
		Running bool `json:"running"`
	}
	ownerJSON(t, d, &show, "world", "show", "home")
	if !show.Running {
		t.Fatal("polod says the world is no longer running")
	}
	// The init still does its work: it starts commands and reports how they
	// end, also when they are killed by a signal.
	if res := wexec(t, d, "home", "exit 7"); res.Code != 7 {
		t.Fatalf("after the signals, a command's exit status is reported as %d, want 7", res.Code)
	}
	if res := wexec(t, d, "home", "kill -TERM $$"); res.Signal == "" && res.Code != 143 {
		t.Fatalf("after the signals, a command killed by TERM is reported as %+v", res)
	}
	// Control: the signals work as usual between the world's own processes,
	// and a command starts with the usual signal handling (a pipeline whose
	// reader leaves ends its writer through SIGPIPE).
	if got := wsh(t, d, "home", `kill -TERM "$(cat /root/sleeper)"; sleep 0.3; kill -0 "$(cat /root/sleeper)" 2>/dev/null || echo sleeper-gone`); got != "sleeper-gone\n" {
		t.Fatalf("control: TERM between processes of the world: %q", got)
	}
	if got := wsh(t, d, "home", `yes | head -n 1 >/dev/null; echo "${PIPESTATUS[0]}"`); got != "141\n" {
		t.Fatalf("control: a writer whose reader left ended with status %q, want 141 (SIGPIPE)", got)
	}
	if got := wsh(t, d, "home", `grep -E '^Sig(Ign|Blk):' /proc/self/status | tr -s '\t' ' '`); !strings.Contains(got, "SigIgn: 0000000000000000") || !strings.Contains(got, "SigBlk: 0000000000000000") {
		t.Errorf("a command in the world starts with signals ignored or blocked:\n%s", got)
	}
	t.Logf("evidence: %s different signals were sent to pid 1 from inside the world; the init, a background process and the files are unchanged, polod still reports the world as running, and commands still start and report their exit status; TERM still ends an ordinary process and SIGPIPE still ends a writer", strings.TrimSpace(sent))
}
