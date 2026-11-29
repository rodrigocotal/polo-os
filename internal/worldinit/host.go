package worldinit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// The two host processes of a world in microVM mode.
//
// A world that is a VM still needs two programs on the host: a file server,
// which gives the VM the world's files, and the VM monitor. Both do what the
// guest tells them, all day. So neither is trusted more than the world is,
// and each runs in a sandbox of its own, built here.
//
// polod starts its own binary again with one of the arguments below, inside
// new namespaces. That process finishes the sandbox, gives up what the
// program must not have, and then becomes the program. Nothing of polod is
// left in it.
//
//	file server  ids 0..65535 inside are the world's unprivileged ids
//	             outside, as for a namespace world. Its own mount, PID,
//	             network, IPC, UTS and cgroup namespaces. Its whole
//	             filesystem is made here, in memory and read-only: it holds
//	             the world's files, a /proc of its own, and the files of the
//	             program itself, each one mounted read-only. The program
//	             confines itself to the world's files; if it is made to leave
//	             them, this is all there is. The capabilities it can ever
//	             hold are the few a file server needs, and only over those
//	             ids.
//	VM monitor   one unprivileged id, used for nothing else. The same set of
//	             namespaces; the network namespace is empty. Its whole
//	             filesystem is a directory polod made, holding the kernel to
//	             boot, the device node for KVM and two sockets. It holds no
//	             capability at all and can never get one.
const (
	// FSArg makes polod the launcher of a world's file server.
	FSArg = "world-fs"
	// VMMArg makes polod the launcher of a world's VM monitor.
	VMMArg = "world-vmm"
)

// HostConfig is the one message polod sends a launcher.
type HostConfig struct {
	// Dir is a host path. For the file server it is the world's root. For
	// the VM monitor it is the directory that becomes its whole filesystem.
	Dir string `json:"dir"`
	// Program is what the launcher becomes: a host path for the file
	// server, a path in Dir for the VM monitor. Args are its arguments.
	// The file server's launcher adds the directory to share itself.
	Program string   `json:"program"`
	Args    []string `json:"args"`
	// Files are the host files the file server's program needs in order to
	// start, by path: the program itself and, unless it is one static
	// file, its loader and libraries. Each appears at the same path in the
	// file server's filesystem, and nothing else of the host does. Env is
	// the environment the program is started with. The VM monitor has
	// neither: its launcher refuses them.
	Files []string `json:"files,omitempty"`
	Env   []string `json:"env,omitempty"`
}

// FSWorld is where a world's files are in the filesystem its file server
// runs in.
const FSWorld = "/world"

// fsProc is where that filesystem has its /proc.
const fsProc = "/proc"

// FSCaps is what a world's file server can hold: what virtiofsd keeps to
// act as any of the world's ids, and the two it uses once while it starts,
// CAP_SYS_CHROOT to confine itself to the world's files and CAP_SETPCAP to
// give up the rest. They count only inside its own user namespace, so only
// over the world's unprivileged ids.
var FSCaps = []uint{
	0,  // CAP_CHOWN
	1,  // CAP_DAC_OVERRIDE
	3,  // CAP_FOWNER
	4,  // CAP_FSETID
	6,  // CAP_SETGID
	7,  // CAP_SETUID
	8,  // CAP_SETPCAP
	18, // CAP_SYS_CHROOT
	27, // CAP_MKNOD
	31, // CAP_SETFCAP
}

func capMask(caps []uint) uint64 {
	var m uint64
	for _, c := range caps {
		m |= 1 << c
	}
	return m
}

// hostFatal reports why a launcher cannot go on, and ends it.
func hostFatal(in *initProc, err error) {
	in.send(Reply{Op: "fatal", Error: err.Error()})
	os.Exit(113)
}

// hostConfig reads the launcher's one message.
func hostConfig() (*initProc, HostConfig) {
	syscall.CloseOnExec(ControlFD)
	syscall.Umask(0o022)
	conn, err := controlConn()
	if err != nil {
		os.Exit(111)
	}
	in := &initProc{conn: conn}
	req, files, err := in.read()
	closeAll(files)
	if err != nil || req.Op != "config" || req.Host == nil {
		in.send(Reply{Op: "fatal", Error: "expected a config message first"})
		os.Exit(112)
	}
	return in, *req.Host
}

// becomeInsideRoot switches from the user id polod has to id 0 of the new
// user namespace, which is an unprivileged id outside, and drops host
// root's groups. The parent-death signal is asked for again: changing the
// user id clears it.
func becomeInsideRoot() error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(0); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(0); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0); errno != 0 {
		return fmt.Errorf("parent-death signal: %w", errno)
	}
	return nil
}

// limitCaps reduces the process, on every thread, to the capabilities in
// keep, and makes that final: the bounding set is cut to keep, nothing is
// ambient or inheritable, and no_new_privs is set, so no program this
// process becomes or starts can hold more.
func limitCaps(keep uint64) error {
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
	return nil
}

// atFDCWD is AT_FDCWD: "relative to the current directory".
const atFDCWD = -100

// cloneTree returns a descriptor for a private copy of the mount at fd,
// with everything mounted below it.
func cloneTree(fd int) (int, error) {
	tree, _, errno := syscall.Syscall(sysOpenTree, uintptr(fd), uintptr(unsafe.Pointer(&emptyPath[0])),
		openTreeClone|openTreeCloexec|atEmptyPath|atRecursive)
	if errno != 0 {
		return -1, fmt.Errorf("open_tree: %w", errno)
	}
	return int(tree), nil
}

// The system calls that make a file system without attaching it anywhere,
// and what they take; see fsopen(2) and fsmount(2). The numbers are the
// same on amd64 and arm64.
const (
	sysFsopen   = 430
	sysFsconfig = 431
	sysFsmount  = 432

	fsopenCloexec     = 0x1
	fsconfigSetString = 1
	fsconfigCmdCreate = 6
	fsmountCloexec    = 0x1
	mountAttrNosuid   = 0x2
	mountAttrNodev    = 0x4
	mountAttrNoexec   = 0x8

	// stNoexec is ST_NOEXEC of statfs(2).
	stNoexec = 0x8
)

// newFS makes an empty file system in memory, small and of this process's
// own, and returns a descriptor of its root. It is attached nowhere yet, so
// no path leads to it. Nothing on it can be a device, set-id or executed.
func newFS() (int, error) {
	kind, _ := syscall.BytePtrFromString("tmpfs")
	fsfd, _, errno := syscall.Syscall(sysFsopen, uintptr(unsafe.Pointer(kind)), fsopenCloexec, 0)
	if errno != 0 {
		return -1, fmt.Errorf("fsopen: %w", errno)
	}
	defer syscall.Close(int(fsfd))
	for _, option := range [][2]string{{"mode", "0755"}, {"size", "1m"}, {"nr_inodes", "1024"}} {
		key, _ := syscall.BytePtrFromString(option[0])
		value, _ := syscall.BytePtrFromString(option[1])
		if _, _, errno := syscall.Syscall6(sysFsconfig, fsfd, fsconfigSetString,
			uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(value)), 0, 0); errno != 0 {
			return -1, fmt.Errorf("fsconfig %s: %w", option[0], errno)
		}
	}
	if _, _, errno := syscall.Syscall6(sysFsconfig, fsfd, fsconfigCmdCreate, 0, 0, 0, 0); errno != 0 {
		return -1, fmt.Errorf("fsconfig: %w", errno)
	}
	mount, _, errno := syscall.Syscall(sysFsmount, fsfd, fsmountCloexec, mountAttrNosuid|mountAttrNodev|mountAttrNoexec)
	if errno != 0 {
		return -1, fmt.Errorf("fsmount: %w", errno)
	}
	return int(mount), nil
}

// fsFiles checks the list of files a file server's program needs and
// returns it without repeats. Each is an absolute path with nothing to
// resolve in it, and none lies where the world's files or /proc will be.
func fsFiles(cfg *HostConfig) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	program := false
	for _, path := range cfg.Files {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return nil, fmt.Errorf("%q is not a plain absolute path of a file", path)
		}
		for _, taken := range []string{FSWorld, fsProc} {
			if path == taken || strings.HasPrefix(path, taken+"/") {
				return nil, fmt.Errorf("%s lies where the file server has %s", path, taken)
			}
		}
		program = program || path == cfg.Program
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	if !program {
		return nil, fmt.Errorf("the program %s is not among the files it is given", cfg.Program)
	}
	return out, nil
}

// bindFile makes one file of the host appear at the same path in the new
// file system, read-only. The current directory is the root of the new
// file system; the host's is still the root.
func bindFile(path string) error {
	rel := path[1:]
	if err := os.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		return err
	}
	f.Close()
	if err := syscall.Mount(path, rel, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("mount %s: %w", path, err)
	}
	// One file, and a file: not a device, a socket or a pipe that happens
	// to have that name.
	if st, err := os.Lstat(rel); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", path)
	}
	// Read-only, and never a device or set-id. A mount made in a user
	// namespace from one of the host's must keep the restrictions that one
	// has, and must say so; whether it may be executed is the only one that
	// is not always asked for here.
	var st syscall.Statfs_t
	if err := syscall.Statfs(rel, &st); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	flags := uintptr(syscall.MS_REMOUNT | syscall.MS_BIND | syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV)
	if st.Flags&stNoexec != 0 {
		flags |= syscall.MS_NOEXEC
	}
	if err := syscall.Mount("", rel, "", flags, ""); err != nil {
		return fmt.Errorf("make %s read-only: %w", path, err)
	}
	return nil
}

// FSMain is "polod world-fs": the launcher of a world's file server. It
// never returns.
func FSMain() {
	in, cfg := hostConfig()
	if err := fsSetup(&cfg); err != nil {
		hostFatal(in, fmt.Errorf("file server: %w", err))
	}
	// The program gets the environment it was given and no other: nothing
	// of polod's travels along.
	env := cfg.Env
	if env == nil {
		env = []string{}
	}
	err := syscall.Exec(cfg.Program, append([]string{cfg.Program}, cfg.Args...), env)
	hostFatal(in, fmt.Errorf("file server: run %s: %w", cfg.Program, err))
}

func fsSetup(cfg *HostConfig) error {
	files, err := fsFiles(cfg)
	if err != nil {
		return err
	}
	// Still with the user id polod has, and no capability outside the new
	// user namespace: that id is used to walk the root-only directories
	// that lead to the world's root, and for nothing else.
	rootFD, err := syscall.Open(cfg.Dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the world root: %w", err)
	}
	if err := becomeInsideRoot(); err != nil {
		return err
	}
	// Nothing mounted here may reach the host.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	// A copy of the world's root mount. The host's own mount table is not
	// touched.
	tree, err := cloneTree(rootFD)
	if err != nil {
		return err
	}
	// The file system the file server will have as its whole world. It
	// must be attached somewhere before anything can be mounted in it:
	// over the world's root, which this process holds. Where does not
	// matter, because it becomes the root below; it is entered through its
	// descriptor, and no path is used to find it.
	jail, err := newFS()
	if err != nil {
		return err
	}
	if _, _, errno := syscall.Syscall6(sysMoveMount, uintptr(jail), uintptr(unsafe.Pointer(&emptyPath[0])),
		uintptr(rootFD), uintptr(unsafe.Pointer(&emptyPath[0])), moveMountFEmptyPath|moveMountTEmptyPath, 0); errno != 0 {
		return fmt.Errorf("attach the file server's filesystem: %w", errno)
	}
	if err := syscall.Fchdir(jail); err != nil {
		return fmt.Errorf("enter the file server's filesystem: %w", err)
	}
	syscall.Close(jail)
	syscall.Close(rootFD)

	// From here on a path that does not start with "/" is in the new file
	// system, and one that does is still the host's.
	//
	// The world's files.
	world := FSWorld[1:]
	if err := os.Mkdir(world, 0o755); err != nil {
		return err
	}
	target, err := syscall.BytePtrFromString(world)
	if err != nil {
		return err
	}
	cwd := atFDCWD
	if _, _, errno := syscall.Syscall6(sysMoveMount, uintptr(tree), uintptr(unsafe.Pointer(&emptyPath[0])),
		uintptr(cwd), uintptr(unsafe.Pointer(target)), moveMountFEmptyPath, 0); errno != 0 {
		return fmt.Errorf("attach the world's files: %w", errno)
	}
	syscall.Close(tree)
	// A /proc for this process's own PID namespace: the program reads its
	// own entries and the kernel's limits there. It shows no process but
	// the file server.
	proc := fsProc[1:]
	if err := os.Mkdir(proc, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("proc", proc, "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	// The program, and what it loads to start.
	for _, path := range files {
		if err := bindFile(path); err != nil {
			return err
		}
	}
	// Nothing is ever created in this file system again.
	if err := syscall.Mount("", ".", "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("make the file server's filesystem read-only: %w", err)
	}

	// The file server keeps one descriptor for every file the guest knows
	// of. The limit is raised here because the program, unprivileged, could
	// not; and it is set explicitly so that it survives becoming the program.
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err == nil {
		lim.Cur = lim.Max
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
	}
	// No namespaces below this one. This is done through the host's /proc,
	// so it comes before the host's files go; and it comes after the file
	// systems above are attached, because one that is not yet attached
	// counts as a mount namespace.
	if err := forbidNamespaces(); err != nil {
		return err
	}
	// Swap roots and drop the host's tree. After this no path leads out,
	// and no descriptor does: every one opened here is closed.
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("detach the host's files: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return err
	}
	// Look before going on: the mount table must now be what was made
	// above and nothing else, whatever this host and its kernel did.
	if err := fsCheck(files); err != nil {
		return err
	}
	// No more capabilities than a file server needs, ever.
	if err := limitCaps(capMask(FSCaps)); err != nil {
		return err
	}
	cfg.Args = append(cfg.Args, "--shared-dir="+FSWorld)
	return nil
}

// fsCheck reads the file server's mount table, as it is once the host's
// tree is gone, and returns an error unless it holds exactly one root, the
// world's files, one /proc and one mount for each file of the program.
func fsCheck(files []string) error {
	data, err := os.ReadFile(fsProc + "/self/mountinfo")
	if err != nil {
		return fmt.Errorf("read the mount table: %w", err)
	}
	return checkMounts(string(data), files)
}

// checkMounts is fsCheck for a mount table in the form of
// /proc/self/mountinfo.
func checkMounts(table string, files []string) error {
	want := map[string]bool{"/": true, FSWorld: true, fsProc: true}
	for _, path := range files {
		want[path] = true
	}
	seen := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
		// id parent major:minor root mount-point options ...
		f := strings.Fields(line)
		if len(f) < 5 {
			return fmt.Errorf("mount table line %q", line)
		}
		point := unescapeMount(f[4])
		// Whatever is mounted inside the world's files came with them.
		if !want[point] && !strings.HasPrefix(point, FSWorld+"/") {
			return fmt.Errorf("the file server's filesystem holds a mount at %s that was not made for it", point)
		}
		seen[point]++
	}
	for point := range want {
		if seen[point] != 1 {
			return fmt.Errorf("the file server's filesystem has %d mounts at %s, want one", seen[point], point)
		}
	}
	return nil
}

// unescapeMount undoes the escaping of a path in a mount table: a space,
// tab, newline or backslash is written there as a backslash and three octal
// digits.
func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// VMMMain is "polod world-vmm": the launcher of a world's VM monitor. It
// never returns.
func VMMMain() {
	in, cfg := hostConfig()
	if err := vmmSetup(cfg); err != nil {
		hostFatal(in, fmt.Errorf("VM monitor: %w", err))
	}
	err := syscall.Exec(cfg.Program, append([]string{cfg.Program}, cfg.Args...), []string{})
	hostFatal(in, fmt.Errorf("VM monitor: run %s: %w", cfg.Program, err))
}

func vmmSetup(cfg HostConfig) error {
	// The monitor's filesystem is the directory polod made, and all of it.
	if len(cfg.Files) != 0 || len(cfg.Env) != 0 {
		return errors.New("a VM monitor is given no files and no environment")
	}
	// As in fsSetup: polod's user id, to reach the directory, then never
	// again.
	jailFD, err := syscall.Open(cfg.Dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the directory: %w", err)
	}
	if err := becomeInsideRoot(); err != nil {
		return err
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	// The directory becomes the root, the same way a namespace world's
	// root does: a copy of the mount, attached over the original, entered
	// through its descriptor, and then the host's tree is dropped.
	tree, err := cloneTree(jailFD)
	if err != nil {
		return err
	}
	// No namespaces below this one. This needs the host's /proc, so it
	// comes before the host's files go; and it comes after the copy above,
	// because a copy of a mount counts as a mount namespace until it is
	// attached.
	if err := forbidNamespaces(); err != nil {
		return err
	}
	if _, _, errno := syscall.Syscall6(sysMoveMount, uintptr(tree), uintptr(unsafe.Pointer(&emptyPath[0])),
		uintptr(jailFD), uintptr(unsafe.Pointer(&emptyPath[0])), moveMountFEmptyPath|moveMountTEmptyPath, 0); errno != 0 {
		return fmt.Errorf("move_mount: %w", errno)
	}
	if err := syscall.Fchdir(tree); err != nil {
		return fmt.Errorf("enter the directory: %w", err)
	}
	syscall.Close(tree)
	syscall.Close(jailFD)
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("detach the host's files: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return err
	}
	// No capability, now or after becoming the program.
	return limitCaps(0)
}
