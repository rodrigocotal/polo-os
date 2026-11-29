package worldinit

import (
	"fmt"
	"os"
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
//	             network, IPC, UTS and cgroup namespaces. The world's files
//	             are attached at one mount point and it confines itself to
//	             them. The capabilities it can ever hold are the few a file
//	             server needs, and only over those ids.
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
	// Files are host paths of files the file server's program needs to
	// start: the program itself and, unless it is one static file, its
	// loader and libraries. Env is the environment it is started with.
	Files []string `json:"files,omitempty"`
	Env   []string `json:"env,omitempty"`
}

// fsMountPoints are where the file server's launcher may attach the world's
// files: directories that exist on a Linux system for exactly this, and that
// an unprivileged id can reach. (The world's root itself lies under polod's
// state directory, which only host root can enter.)
var fsMountPoints = []string{"/mnt", "/media", "/srv"}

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

// FSMain is "polod world-fs": the launcher of a world's file server. It
// never returns.
func FSMain() {
	in, cfg := hostConfig()
	if err := fsSetup(&cfg); err != nil {
		hostFatal(in, fmt.Errorf("file server: %w", err))
	}
	// The program gets no environment: nothing of polod's travels along.
	err := syscall.Exec(cfg.Program, append([]string{cfg.Program}, cfg.Args...), []string{})
	hostFatal(in, fmt.Errorf("file server: run %s: %w", cfg.Program, err))
}

func fsSetup(cfg *HostConfig) error {
	// Still with the user id polod has, and no capability outside the new
	// user namespace: that id is used to walk the root-only directories
	// that lead to the world's root, and for nothing else.
	rootFD, err := syscall.Open(cfg.Dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the world root: %w", err)
	}
	mountPoint := ""
	for _, dir := range fsMountPoints {
		if st, err := os.Lstat(dir); err == nil && st.IsDir() {
			mountPoint = dir
			break
		}
	}
	if mountPoint == "" {
		return fmt.Errorf("none of %s exists to attach the world's files at", strings.Join(fsMountPoints, ", "))
	}
	if err := becomeInsideRoot(); err != nil {
		return err
	}
	// Nothing mounted here may reach the host.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	// A copy of the world's root mount, attached where this unprivileged id
	// can reach it. It hides whatever the host has there; the host's own
	// mount table is not touched.
	tree, err := cloneTree(rootFD)
	if err != nil {
		return err
	}
	target, err := syscall.BytePtrFromString(mountPoint)
	if err != nil {
		return err
	}
	cwd := atFDCWD
	if _, _, errno := syscall.Syscall6(sysMoveMount, uintptr(tree), uintptr(unsafe.Pointer(&emptyPath[0])),
		uintptr(cwd), uintptr(unsafe.Pointer(target)), moveMountFEmptyPath, 0); errno != 0 {
		return fmt.Errorf("attach the world's files at %s: %w", mountPoint, errno)
	}
	syscall.Close(tree)
	syscall.Close(rootFD)

	// The file server keeps one descriptor for every file the guest knows
	// of. The limit is raised here because the program, unprivileged, could
	// not; and it is set explicitly so that it survives becoming the program.
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err == nil {
		lim.Cur = lim.Max
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
	}
	// No namespaces below this one, and no more capabilities than a file
	// server needs, ever.
	if err := forbidNamespaces(); err != nil {
		return err
	}
	if err := limitCaps(capMask(FSCaps)); err != nil {
		return err
	}
	cfg.Args = append(cfg.Args, "--shared-dir="+mountPoint)
	return nil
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
