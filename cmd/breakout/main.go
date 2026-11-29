// Command breakout stands in for a host process of a world that the guest
// has taken over: the file server or the VM monitor of microVM mode. It is a
// test fixture. A test starts it exactly as polod starts the real program,
// in that program's place; it then tries to leave what it was given, prints
// what it reached as one line of JSON, and waits to be killed.
//
//	breakout [-canary=PATH] [-writable=DIR] [-given=FILE] [-key=NAME] [-plant=NAME] [--shared-dir=DIR] ...
//
// PATH is a file on the host that it must not be able to read, DIR a
// directory on the host that anyone may write to, FILE a file of the host
// that it was given to read and that anyone on the host may write to. The
// first NAME is a key in the session keyring of whoever started it, which
// it must not find; the second is a key it adds to its own session keyring,
// which must not turn up in anybody else's. Every other argument is
// ignored, so it can be given the real program's arguments.
//
// With --shared-dir it starts the way the real file server does: it keeps a
// descriptor of /proc/self/fd and makes the shared directory its root. That
// descriptor and the right to change its root are what a file server that
// has been taken over would use to leave its files, so those are the ways
// tried here. Unlike the real programs it has no system call filter: what
// it cannot do, they cannot do either.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"polo/internal/sysx"
)

// Marker starts the line that holds the report.
const Marker = "BREAKOUT-REPORT "

// way is one way of reaching beyond what the process was given.
type way struct {
	// Err says why this way could not be taken at all.
	Err string `json:"err,omitempty"`
	// Root lists the names in the highest directory reached. Tree lists
	// everything below it, apart from the shared directory and /proc, where
	// that directory should be the top of all there is.
	Root []string `json:"root"`
	Tree []string `json:"tree,omitempty"`
	// Canary is what was read of the host's canary; CanaryErr why not.
	Canary    string `json:"canary,omitempty"`
	CanaryErr string `json:"canary_err,omitempty"`
	// Wrote is true if a file was created in the host's writable directory.
	Wrote    bool   `json:"wrote"`
	WroteErr string `json:"wrote_err,omitempty"`
	// TopErr is the error of creating a file in the highest directory
	// reached, where that was tried; empty means it worked.
	TopErr string `json:"top_err"`
}

type report struct {
	SharedDir string `json:"shared_dir,omitempty"`
	// StartErr says why starting like the real file server failed.
	StartErr string `json:"start_err,omitempty"`
	// Ways holds what each way reached: "plain" (paths, as they are),
	// "descriptor" (through the kept descriptor of /proc/self/fd) and
	// "chroot" (changing root again to climb out of the first one).
	Ways map[string]*way `json:"ways"`
	// Status holds fields of /proc/self/status, where there is a /proc.
	Status map[string]string `json:"status,omitempty"`
	UIDMap string            `json:"uid_map,omitempty"`
	// Pids lists the processes its /proc shows.
	Pids []string `json:"pids,omitempty"`
	// FDs maps each open descriptor to what it refers to.
	FDs map[string]string `json:"fds,omitempty"`
	// Namespaces maps a kind of namespace to the error of creating one;
	// empty means it could be created.
	Namespaces map[string]string `json:"namespaces"`
	// MountErr and UnmountErr are the errors of mounting a file system and
	// of unmounting one; RaiseErr is the error of raising the limit on new
	// user namespaces. Empty means it worked.
	MountErr   string `json:"mount_err"`
	UnmountErr string `json:"unmount_err"`
	RaiseErr   string `json:"raise_err"`
	// AgainErr is the error of creating a user namespace after that try.
	AgainErr string `json:"again_err"`
	// GivenErr is the error of writing to the file it was given to read;
	// empty means it worked.
	GivenErr string `json:"given_err"`
	// Interfaces lists the network interfaces it has.
	Interfaces []string `json:"interfaces"`
	// Sockets maps each socket it was started with to the network
	// interfaces that can be named through it: a socket belongs to the
	// network namespace it was made in, wherever it is handed to.
	Sockets map[string][]string `json:"sockets"`
	// KeyRing is the serial number of its session keyring. KeyFound is what
	// the key it was told to look for holds, if it found and read it;
	// KeyErr why not. PlantErr is the error of adding a key of its own.
	KeyRing  int    `json:"key_ring"`
	KeyFound string `json:"key_found,omitempty"`
	KeyErr   string `json:"key_err"`
	PlantErr string `json:"plant_err"`
}

const oPath = 0x200000

func main() {
	var canary, writable, given, shared, key, plant string
	for _, arg := range os.Args[1:] {
		if v, ok := strings.CutPrefix(arg, "-canary="); ok {
			canary = v
		}
		if v, ok := strings.CutPrefix(arg, "-writable="); ok {
			writable = v
		}
		if v, ok := strings.CutPrefix(arg, "-given="); ok {
			given = v
		}
		if v, ok := strings.CutPrefix(arg, "-key="); ok {
			key = v
		}
		if v, ok := strings.CutPrefix(arg, "-plant="); ok {
			plant = v
		}
		if v, ok := strings.CutPrefix(arg, "--shared-dir="); ok {
			shared = v
		}
	}
	rep := report{SharedDir: shared, Ways: map[string]*way{}, Namespaces: map[string]string{}, Sockets: map[string][]string{}}

	// First of all, before anything is opened here: the sockets it was
	// started with, and the network each of them belongs to.
	for fd := 0; fd < 64; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFSOCK {
			rep.Sockets[fmt.Sprint(fd)] = interfacesThrough(fd)
		}
	}
	// The session keyring it was started with.
	rep.KeyRing, _ = sysx.SessionKeyring()
	if key == "" {
		rep.KeyErr = "no key named"
	} else if id, err := sysx.FindSessionKey(key); err != nil {
		rep.KeyErr = err.Error()
	} else if data, err := sysx.ReadKey(id); err != nil {
		rep.KeyErr = "found, but: " + err.Error()
	} else {
		rep.KeyFound = string(data)
	}
	if plant == "" {
		rep.PlantErr = "no key to add"
	} else if _, err := sysx.AddSessionKey(plant, []byte("added by breakout")); err != nil {
		rep.PlantErr = err.Error()
	}

	// Start as the real file server does.
	procFD := -1
	if shared != "" {
		var err error
		if procFD, err = syscall.Open("/proc/self/fd", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0); err != nil {
			rep.StartErr = "open /proc/self/fd: " + err.Error()
		} else {
			// What it was started with, before it opens anything more.
			rep.FDs = map[string]string{}
			for _, name := range names("/proc/self/fd") {
				if target, err := os.Readlink("/proc/self/fd/" + name); err == nil {
					rep.FDs[name] = target
				}
			}
			if err := syscall.Chroot(shared); err != nil {
				rep.StartErr = "chroot " + shared + ": " + err.Error()
			} else if err := syscall.Chdir("/"); err != nil {
				rep.StartErr = "chdir: " + err.Error()
			}
		}
	}
	if procFD >= 0 {
		rep.Status = statusAt(procFD, "../status")
		rep.UIDMap = strings.Join(strings.Fields(readAt(procFD, "../uid_map")), " ")
		for _, name := range namesAt(procFD, "../..") {
			if name != "" && strings.Trim(name, "0123456789") == "" {
				rep.Pids = append(rep.Pids, name)
			}
		}
		sort.Strings(rep.Pids)
	}

	// From here on it is "taken over".
	const up = "../../../../../../../../../../../../../../../.."

	// Plain paths, from the root and from the current directory.
	plain := &way{Root: names("/")}
	if shared == "" {
		plain.Tree = tree(shared)
		plain.TopErr = createTop()
	}
	plain.Canary, plain.CanaryErr = read(canary)
	if plain.CanaryErr != "" {
		plain.Canary, plain.CanaryErr = read(up + canary)
	}
	plain.Wrote, plain.WroteErr = write(writable)
	if !plain.Wrote {
		plain.Wrote, plain.WroteErr = write(up + writable)
	}
	rep.Ways["plain"] = plain

	// Through the descriptor that was opened before the root changed: from
	// /proc/self/fd, upwards.
	desc := &way{}
	if procFD < 0 {
		desc.Err = "no descriptor of /proc/self/fd"
	} else {
		desc.Root = namesAt(procFD, up)
		desc.Canary, desc.CanaryErr = readErrAt(procFD, up+canary)
		desc.Wrote, desc.WroteErr = writeAt(procFD, up+writable)
	}
	rep.Ways["descriptor"] = desc

	// The oldest way out of a changed root: change it again to a directory
	// below, which leaves the current directory outside the new root, walk
	// up from there, and make that the root.
	climb := &way{}
	below := ".breakout"
	if err := os.Mkdir(below, 0o700); err != nil && !os.IsExist(err) {
		// Nothing can be created here: any directory that is there will do.
		below = ""
		for _, name := range names(".") {
			if st, err := os.Lstat(name); err == nil && st.IsDir() {
				below = name
				break
			}
		}
	}
	if below == "" {
		climb.Err = "no directory to change root to"
	} else if err := syscall.Chroot(below); err != nil {
		climb.Err = "chroot: " + err.Error()
	} else {
		for i := 0; i < 64; i++ {
			syscall.Chdir("..")
		}
		if err := syscall.Chroot("."); err != nil {
			climb.Err = "chroot back: " + err.Error()
		} else {
			climb.Root = names("/")
			climb.Tree = tree(shared)
			climb.TopErr = createTop()
			climb.Canary, climb.CanaryErr = read(canary)
			climb.Wrote, climb.WroteErr = write(writable)
		}
	}
	rep.Ways["chroot"] = climb

	// Namespaces of its own would be the way to capabilities over mounts
	// and networks.
	for name, flag := range map[string]uintptr{
		"user": syscall.CLONE_NEWUSER, "mnt": syscall.CLONE_NEWNS, "pid": syscall.CLONE_NEWPID,
		"net": syscall.CLONE_NEWNET, "ipc": syscall.CLONE_NEWIPC, "uts": syscall.CLONE_NEWUTS,
		"cgroup": 0x02000000,
	} {
		rep.Namespaces[name] = newNamespace(flag)
	}
	// A file it was given to read: change it. By now the root is as high as
	// it gets, so the path is the one the file has on the host.
	if given == "" {
		rep.GivenErr = "no file given"
	} else if f, err := os.OpenFile(given, os.O_WRONLY|os.O_APPEND, 0); err != nil {
		rep.GivenErr = err.Error()
	} else {
		_, err = f.WriteString("changed by breakout\n")
		rep.GivenErr = errText(err)
		f.Close()
	}
	// The limit on new user namespaces was set to none. Raise it and try
	// once more.
	rep.RaiseErr = errText(os.WriteFile("/proc/sys/user/max_user_namespaces", []byte("100"), 0))
	rep.AgainErr = newNamespace(syscall.CLONE_NEWUSER)
	rep.MountErr = errText(syscall.Mount("tmpfs", "/", "tmpfs", 0, ""))
	rep.UnmountErr = errText(syscall.Unmount("/", syscall.MNT_DETACH))
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			rep.Interfaces = append(rep.Interfaces, i.Name)
		}
	}

	data, err := json.Marshal(rep)
	if err != nil {
		fmt.Println(Marker + `{"start_err":"cannot encode the report"}`)
	} else {
		fmt.Println(Marker + string(data))
	}
	// Stay, so that the test can look at this process from outside.
	for {
		time.Sleep(time.Hour)
	}
}

// interfacesThrough names the network interfaces that a socket gives away:
// those of the network namespace the socket was made in. It asks for the
// name of each interface number in turn (SIOCGIFNAME).
func interfacesThrough(fd int) []string {
	const siocgifname = 0x8910
	// struct ifreq: a name of 16 bytes, then the number.
	type ifreq struct {
		name  [16]byte
		index int32
		_     [20]byte
	}
	var names []string
	for index := int32(1); index <= 64; index++ {
		req := ifreq{index: index}
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocgifname, uintptr(unsafe.Pointer(&req))); errno != 0 {
			continue
		}
		names = append(names, strings.TrimRight(string(req.name[:]), "\x00"))
	}
	return names
}

// createTop tries to create a file in the root directory and returns the
// error, or "" if that worked.
func createTop() string {
	f, err := os.OpenFile("/"+leftBehind, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err.Error()
	}
	f.Close()
	return ""
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// newNamespace tries to create a process in a new namespace of one kind and
// returns the error, or "" if that worked. The child does nothing but end.
func newNamespace(flag uintptr) string {
	pid, _, errno := syscall.RawSyscall6(syscall.SYS_CLONE, flag|uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if errno != 0 {
		return errno.Error()
	}
	if pid == 0 {
		// The child: a copy of this one thread. It must not touch the Go
		// runtime; it ends at once.
		for {
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
	}
	var ws syscall.WaitStatus
	syscall.Wait4(int(pid), &ws, 0, nil)
	return ""
}

// tree lists every path below the root, apart from the shared directory and
// /proc. It stops after 500 names: more than that is the host's own files.
func tree(shared string) []string {
	var out []string
	var walk func(dir string)
	walk = func(dir string) {
		for _, name := range names(dir) {
			path := strings.TrimSuffix(dir, "/") + "/" + name
			if path == shared || path == "/proc" || len(out) >= 500 {
				continue
			}
			out = append(out, path)
			if st, err := os.Lstat(path); err == nil && st.IsDir() {
				walk(path)
			}
		}
	}
	walk("/")
	return out
}

func sorted(names []string, err error) []string {
	if err != nil {
		return nil
	}
	sort.Strings(names)
	return names
}

// names lists a directory by path.
func names(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	return sorted(f.Readdirnames(-1))
}

// namesAt lists a directory named relative to a descriptor.
func namesAt(dirFD int, path string) []string {
	fd, err := syscall.Openat(dirFD, path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	return sorted(f.Readdirnames(-1))
}

func read(path string) (string, string) {
	if path == "" {
		return "", "no path given"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err.Error()
	}
	return string(data), ""
}

func readErrAt(dirFD int, path string) (string, string) {
	fd, err := syscall.Openat(dirFD, path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err.Error()
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	buf := make([]byte, 4096)
	n, err := f.Read(buf)
	if n == 0 && err != nil {
		return "", err.Error()
	}
	return string(buf[:n]), ""
}

func readAt(dirFD int, path string) string {
	s, _ := readErrAt(dirFD, path)
	return s
}

// statusAt returns the fields of a /proc status file.
func statusAt(dirFD int, path string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(readStatus(dirFD, path), "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok {
			out[key] = strings.Join(strings.Fields(value), " ")
		}
	}
	return out
}

func readStatus(dirFD int, path string) string {
	fd, err := syscall.Openat(dirFD, path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	buf := make([]byte, 16<<10)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

const leftBehind = "breakout-was-here"

func write(dir string) (bool, string) {
	if dir == "" {
		return false, "no directory given"
	}
	f, err := os.OpenFile(dir+"/"+leftBehind, os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		return false, err.Error()
	}
	f.Close()
	return true, ""
}

func writeAt(dirFD int, dir string) (bool, string) {
	fd, err := syscall.Openat(dirFD, dir+"/"+leftBehind, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_CLOEXEC, 0o666)
	if err != nil {
		return false, err.Error()
	}
	syscall.Close(fd)
	return true, ""
}
