package worldinit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// Main is "polod world-init". It never returns.
func Main() {
	// Commands started later must not inherit what polod handed to us.
	syscall.CloseOnExec(ControlFD)
	syscall.Umask(0o022)
	dropSignals()

	conn, err := controlConn()
	if err != nil {
		os.Exit(111)
	}
	in := &initProc{conn: conn, procs: map[int]uint64{}}

	req, _, err := in.read()
	if err != nil || req.Op != "config" || req.Config == nil {
		in.send(Reply{Op: "fatal", Error: "world init: expected a config message first"})
		os.Exit(112)
	}
	if err := setup(*req.Config); err != nil {
		in.send(Reply{Op: "fatal", Error: "world init: " + err.Error()})
		os.Exit(113)
	}
	in.send(Reply{Op: "ready"})
	in.serve()
	// polod is gone. A world without its gatekeeper has no purpose; when
	// pid 1 exits the kernel ends every process in the namespace.
	os.Exit(0)
}

// dropSignals makes this init deaf to signals. The world's processes run as
// the same user and may send it any signal they like; none is a reason to
// stop. polod ends a world from outside, with a signal that cannot be caught
// or dropped.
//
// The kernel keeps signals from an init that has no handler for them, but
// the Go runtime installs handlers of its own, and its answer to TERM, INT,
// HUP or QUIT is to exit. So the signals are taken here and dropped. They
// are not set to "ignore", because that would be inherited by every command
// the init starts.
func dropSignals() {
	var all []os.Signal
	for n := 1; n <= 64; n++ {
		switch sig := syscall.Signal(n); {
		case sig == syscall.SIGKILL, sig == syscall.SIGSTOP:
			// Cannot be caught; the kernel keeps them from an init.
		case sig == syscall.SIGCHLD:
			// Wanted: see reap.
		case sig == syscall.SIGURG, n == 32, n == 33:
			// The runtime's own; harmless when sent by someone else.
		default:
			all = append(all, sig)
		}
	}
	c := make(chan os.Signal, 8)
	signal.Notify(c, all...)
	go func() {
		for range c {
		}
	}()
}

func controlConn() (*net.UnixConn, error) {
	f := os.NewFile(ControlFD, "control")
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, errors.New("control descriptor is not a Unix socket")
	}
	return uc, nil
}

// --- building the world's filesystem view -------------------------------

// Flags and numbers of the mount system calls that package syscall lacks.
const (
	sysOpenTree  = 428
	sysMoveMount = 429

	openTreeClone       = 0x1
	openTreeCloexec     = 0x80000
	atEmptyPath         = 0x1000
	atRecursive         = 0x8000
	moveMountFEmptyPath = 0x4
	moveMountTEmptyPath = 0x40
)

var emptyPath = [1]byte{0}

func setup(cfg Config) error {
	// The init starts with the user id polod has (host root) but, being in
	// a new user namespace, with no capability over anything outside. That
	// id is used for exactly one thing: to walk the root-only directories
	// that lead to the world's root and open it.
	rootFD, err := syscall.Open(cfg.Root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the world root: %w", err)
	}
	// Now become root inside the namespace, which is an ordinary
	// unprivileged id outside, and drop host root's groups. These calls
	// apply to every thread.
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(0); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(0); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	// Changing the user id clears the parent-death signal polod asked for.
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0); errno != 0 {
		return fmt.Errorf("parent-death signal: %w", errno)
	}

	// Nothing mounted here may propagate back to the host.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}

	// The overlay mount was made by polod and inherited across the user
	// namespace boundary, which locks it: it cannot be the target of
	// pivot_root. A clone of it, made here, can. The clone is attached on
	// top of the original and entered through its descriptor.
	tree, _, errno := syscall.Syscall(sysOpenTree, uintptr(rootFD), uintptr(unsafe.Pointer(&emptyPath[0])),
		openTreeClone|openTreeCloexec|atEmptyPath|atRecursive)
	if errno != 0 {
		return fmt.Errorf("open_tree: %w", errno)
	}
	if _, _, errno := syscall.Syscall6(sysMoveMount, tree, uintptr(unsafe.Pointer(&emptyPath[0])),
		uintptr(rootFD), uintptr(unsafe.Pointer(&emptyPath[0])), moveMountFEmptyPath|moveMountTEmptyPath, 0); errno != 0 {
		return fmt.Errorf("move_mount: %w", errno)
	}
	if err := syscall.Fchdir(int(tree)); err != nil {
		return fmt.Errorf("enter the world root: %w", err)
	}
	syscall.Close(int(tree))
	syscall.Close(rootFD)

	// From here on every path is relative to the world root. The names
	// below are the only ones looked up in the world's own files before
	// pivot_root, and each is checked to be a real directory first. No
	// world process runs yet, so nothing can change them in between.
	for _, dir := range []string{"proc", "dev", "run", "sys"} {
		if err := realDir(dir); err != nil {
			return err
		}
	}
	if err := syscall.Mount("proc", "proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	if err := setupDev(); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "run", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755,size=64m"); err != nil {
		return fmt.Errorf("mount /run: %w", err)
	}
	for name, file := range cfg.RunFiles {
		clean := filepath.Clean("/" + name)[1:]
		if clean == "" {
			continue
		}
		path := filepath.Join("run", clean)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(file.Content), os.FileMode(file.Mode&0o777)); err != nil {
			return err
		}
	}

	// Swap roots and drop the host's tree. After this no path leads out.
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("detach the old root: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return err
	}

	if cfg.Hostname != "" {
		if err := syscall.Sethostname([]byte(cfg.Hostname)); err != nil {
			return fmt.Errorf("sethostname: %w", err)
		}
	}
	if err := forbidNamespaces(); err != nil {
		return err
	}
	maskProc()
	return dropPrivileges()
}

// realDir makes sure name is a directory and not, say, a symlink that the
// world left behind to redirect a mount.
func realDir(name string) error {
	st, err := os.Lstat(name)
	if err == nil && st.IsDir() {
		return nil
	}
	if err == nil {
		if err := os.Remove(name); err != nil {
			return fmt.Errorf("/%s is not a directory and cannot be removed: %w", name, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Mkdir(name, 0o755)
}

// setupDev builds a minimal /dev: a tmpfs with the harmless devices bound
// from the host, a private devpts and /dev/shm. A world cannot create device
// nodes, and its root filesystem is mounted nodev.
func setupDev() error {
	if err := syscall.Mount("tmpfs", "dev", "tmpfs", syscall.MS_NOSUID|syscall.MS_STRICTATIME, "mode=0755,size=4m"); err != nil {
		return fmt.Errorf("mount /dev: %w", err)
	}
	for _, name := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		target := filepath.Join("dev", name)
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666)
		if err != nil {
			return err
		}
		f.Close()
		if err := syscall.Mount("/dev/"+name, target, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind /dev/%s: %w", name, err)
		}
	}
	for link, to := range map[string]string{
		"fd":     "/proc/self/fd",
		"stdin":  "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2",
		"ptmx":   "pts/ptmx",
	} {
		if err := os.Symlink(to, filepath.Join("dev", link)); err != nil {
			return err
		}
	}
	if err := os.Mkdir("dev/pts", 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("devpts", "dev/pts", "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620,gid=5"); err != nil {
		return fmt.Errorf("mount /dev/pts: %w", err)
	}
	if err := os.Mkdir("dev/shm", 0o1777); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "dev/shm", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=1777,size=256m"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}
	return nil
}

// forbidNamespaces sets the per-user-namespace limits on new namespaces to
// zero. Together with the missing CAP_SYS_ADMIN this keeps a world from
// building nested namespaces, which is how most kernel attack surface is
// reached from inside a container. Lowering the limit needs
// CAP_SYS_RESOURCE, which is dropped right after.
func forbidNamespaces() error {
	matches, err := filepath.Glob("/proc/sys/user/max_*_namespaces")
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		return errors.New("no namespace limits under /proc/sys/user")
	}
	for _, path := range matches {
		if err := os.WriteFile(path, []byte("0"), 0); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

// maskProc hides the few entries of /proc that expose host internals and
// makes /proc/sys read-only. These are conveniences on top of the real
// limits (the user namespace and the dropped capabilities); a failure here
// is not fatal.
func maskProc() {
	for _, file := range []string{"/proc/kcore", "/proc/keys", "/proc/kmsg", "/proc/timer_list", "/proc/sysrq-trigger", "/proc/latency_stats"} {
		if st, err := os.Lstat(file); err == nil && st.Mode().IsRegular() {
			syscall.Mount("/dev/null", file, "", syscall.MS_BIND, "")
		}
	}
	for _, dir := range []string{"/proc/acpi", "/proc/scsi"} {
		if st, err := os.Lstat(dir); err == nil && st.IsDir() {
			syscall.Mount("tmpfs", dir, "tmpfs", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "size=0")
		}
	}
	const flags = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	if syscall.Mount("/proc/sys", "/proc/sys", "", syscall.MS_BIND|syscall.MS_REC, "") == nil {
		syscall.Mount("", "/proc/sys", "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|flags, "")
	}
}

// --- giving up privilege --------------------------------------------------

const (
	prCapbsetDrop        = 24
	prSetNoNewPrivs      = 38
	prCapAmbient         = 47
	prCapAmbientClearAll = 4
	prSetDumpable        = 4
	capabilityVersion3   = 0x20080522
)

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

// dropPrivileges reduces the init, on every thread, to the capability set a
// world may have. Every later process of the world is a descendant and can
// only have less.
func dropPrivileges() error {
	keep := KeepMask()

	lastCap := 63
	if data, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && n > 0 && n < 64 {
			lastCap = n
		}
	}
	for c := 0; c <= lastCap; c++ {
		if keep&(1<<uint(c)) != 0 {
			continue
		}
		if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0); errno != 0 && errno != syscall.EINVAL {
			return fmt.Errorf("drop capability %d from the bounding set: %w", c, errno)
		}
	}
	if _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("clear ambient capabilities: %w", errno)
	}

	hdr := capHeader{version: capabilityVersion3}
	data := [2]capData{
		{effective: uint32(keep), permitted: uint32(keep)},
		{effective: uint32(keep >> 32), permitted: uint32(keep >> 32)},
	}
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}
	if _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: %w", errno)
	}
	// Not dumpable: the world's processes run as the same user as the
	// init, and this is what keeps them from attaching to it or reading
	// its memory and descriptors through /proc.
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("clear dumpable: %w", errno)
	}
	return nil
}

// --- serving exec requests ------------------------------------------------

type initProc struct {
	conn *net.UnixConn

	sendMu sync.Mutex

	mu    sync.Mutex
	procs map[int]uint64 // pid -> request id
	pids  map[uint64]int // request id -> pid
}

func (in *initProc) send(r Reply) {
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	in.sendMu.Lock()
	defer in.sendMu.Unlock()
	in.conn.Write(data)
}

// read returns the next request and the descriptors that came with it.
func (in *initProc) read() (Request, []*os.File, error) {
	buf := make([]byte, MaxMessage)
	oob := make([]byte, syscall.CmsgSpace(4*8))
	n, oobn, flags, _, err := in.conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return Request{}, nil, err
	}
	var files []*os.File
	if oobn > 0 {
		if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range msgs {
				if fds, err := syscall.ParseUnixRights(&m); err == nil {
					for _, fd := range fds {
						syscall.CloseOnExec(fd)
						files = append(files, os.NewFile(uintptr(fd), "passed"))
					}
				}
			}
		}
	}
	if n == 0 {
		closeAll(files)
		return Request{}, nil, errors.New("control socket closed")
	}
	if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		closeAll(files)
		return Request{}, nil, errors.New("control message truncated")
	}
	var req Request
	if err := json.Unmarshal(buf[:n], &req); err != nil {
		closeAll(files)
		return Request{}, nil, err
	}
	return req, files, nil
}

func closeAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

func (in *initProc) serve() {
	in.pids = map[uint64]int{}
	go in.reap()
	for {
		req, files, err := in.read()
		if err != nil {
			return
		}
		switch req.Op {
		case "exec":
			in.exec(req, files)
		case "signal":
			in.mu.Lock()
			pid, ok := in.pids[req.ID]
			in.mu.Unlock()
			if ok && req.Signal > 0 {
				// The command leads its own session and process group.
				syscall.Kill(-pid, syscall.Signal(req.Signal))
			}
			closeAll(files)
		default:
			closeAll(files)
		}
	}
}

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

func (in *initProc) exec(req Request, files []*os.File) {
	defer closeAll(files)
	fail := func(err error) {
		in.send(Reply{Op: "error", ID: req.ID, Error: err.Error()})
	}
	if len(files) != 3 {
		fail(fmt.Errorf("exec needs three descriptors, got %d", len(files)))
		return
	}
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		fail(errors.New("exec needs a command"))
		return
	}
	path, err := lookPath(req.Argv[0], req.Env)
	if err != nil {
		fail(err)
		return
	}
	dir := req.Dir
	if dir == "" {
		dir = "/"
	}

	// The reaper looks the pid up under this lock, so a command that exits
	// at once is still matched to its request.
	in.mu.Lock()
	proc, err := os.StartProcess(path, req.Argv, &os.ProcAttr{
		Dir:   dir,
		Env:   req.Env,
		Files: files,
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		in.mu.Unlock()
		fail(err)
		return
	}
	pid := proc.Pid
	in.procs[pid] = req.ID
	in.pids[req.ID] = pid
	in.mu.Unlock()
	// The reaper collects the exit status; the os.Process is not waited on.
	proc.Release()
	in.send(Reply{Op: "started", ID: req.ID, Pid: pid})
}

func lookPath(name string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	search := defaultPath
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			search = v
		}
	}
	for _, dir := range filepath.SplitList(search) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		if st, err := os.Stat(candidate); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s: command not found", name)
}

// reap collects every child of pid 1: the commands started here and the
// orphans the kernel hands to the init of a PID namespace.
func (in *initProc) reap() {
	sigc := make(chan os.Signal, 64)
	signal.Notify(sigc, syscall.SIGCHLD)
	for {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if err != nil || pid <= 0 {
				break
			}
			in.mu.Lock()
			id, ok := in.procs[pid]
			if ok {
				delete(in.procs, pid)
				delete(in.pids, id)
			}
			in.mu.Unlock()
			if !ok {
				continue
			}
			reply := Reply{Op: "exit", ID: id}
			switch {
			case ws.Exited():
				reply.Code = ws.ExitStatus()
			case ws.Signaled():
				reply.Signal = int(ws.Signal())
				reply.Code = 128 + int(ws.Signal())
			}
			in.send(reply)
		}
		<-sigc
	}
}
