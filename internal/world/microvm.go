package world

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"polo/internal/netcfg"
	"polo/internal/sysx"
	"polo/internal/vsock"
	"polo/internal/worldinit"
)

// MicroVM mode: a world is a virtual machine.
//
// What a world is does not change: its files are the same layers on the
// host, kept, frozen, copied and compared by the same code, and its only
// network path is the pair of sockets handed to the gatekeeper. What
// changes is what runs the world's processes: a guest kernel of the world's
// own, under a hypervisor, instead of the host's kernel with namespaces.
//
// On the host a running world is then four things, all made here:
//
//	the file server   virtiofsd, serving the world's root to the VM. It runs
//	                  with the world's unprivileged ids, in namespaces of
//	                  its own, confined to the world's files.
//	the VM monitor    the pinned hypervisor. One unprivileged id, no
//	                  capability, an empty network namespace, and a
//	                  filesystem of a kernel, a device node and two sockets.
//	a link            a tap device in a network namespace that holds nothing
//	                  else but polod's two listening sockets. The monitor is
//	                  handed the tap's descriptor; the namespace has no
//	                  process in it at all.
//	a cgroup          holding the first two, so that freezing or ending the
//	                  world is the same statement as in namespace mode.
//
// polod talks to the init inside the VM through the hypervisor's vsock
// device. Everything that comes back that way comes from the world.

// Isolation modes.
const (
	IsolationNamespace = "namespace"
	IsolationMicroVM   = "microvm"
)

// VMMID is the host user and group id of every world's VM monitor: the
// first id above the range of the worlds' own ids. Nothing else uses it and
// it owns nothing but the monitor's device node and sockets.
const VMMID = IDBase + IDCount

// MicroVM is what microVM mode needs on the host. polod checks the pinned
// files against their checksums before it puts them here.
type MicroVM struct {
	// Hypervisor is the pinned VM monitor and Kernel the pinned guest kernel.
	Hypervisor string
	Kernel     string
	// Initramfs is what polod built for the guest: this binary as /init and
	// the pinned kernel modules.
	Initramfs string
	// FileServer is virtiofsd. FileServerFiles are the host files it needs
	// in order to start, itself included, and FileServerEnv the
	// environment it is started with: see microvm.ProgramFiles. Its
	// filesystem holds those files and nothing else of the host.
	FileServer      string
	FileServerFiles []string
	FileServerEnv   []string
	// MemoryMB and CPUs size every world's VM.
	MemoryMB int
	CPUs     int
}

// Names inside the VM monitor's filesystem.
const (
	jailProgram   = "/vmm"
	jailKernel    = "/kernel"
	jailInitramfs = "/initramfs"
	jailFSSocket  = "/fs/fs.sock"
	jailVsock     = "/run/vsock.sock"
)

// The link between a VM and the gatekeeper.
const (
	vmTapName = "gate0"
	// Locally administered, and the same in every world: each link is a
	// network of its own.
	vmGuestMAC = "02:00:00:00:00:02"
)

func (w *World) vmDir() string { return filepath.Join(w.dir(), "vm") }

// vmRun is the live part of a world that is a VM.
type vmRun struct {
	dir string
	// runDir is the directory, inside the monitor's filesystem, where the
	// monitor creates the socket of its vsock device.
	runDir *os.File
	netns  *os.File
	tap    *os.File

	fsPid  int
	fsDone chan struct{}

	// What the guest printed on its console, what the monitor said and what
	// the file server said: the last of each, for when a start fails.
	console, monitor, fsLog *tailBuffer

	mu     sync.Mutex
	nextID uint64
}

// tailBuffer keeps the last bytes written to it, in a ring of fixed size:
// writing costs what is written, however much came before.
type tailBuffer struct {
	mu   sync.Mutex
	ring []byte
	next int  // where the next byte goes
	full bool // the ring has wrapped
	max  int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ring == nil {
		t.ring = make([]byte, t.max)
	}
	n := len(p)
	if len(p) >= t.max {
		// Only the end of it can stay.
		copy(t.ring, p[len(p)-t.max:])
		t.next, t.full = 0, true
		return n, nil
	}
	first := copy(t.ring[t.next:], p)
	if first < len(p) {
		copy(t.ring, p[first:])
		t.full = true
	}
	t.next = (t.next + len(p)) % t.max
	if t.next == 0 && len(p) > 0 {
		t.full = true
	}
	return n, nil
}

// bytes returns what is kept, oldest first.
func (t *tailBuffer) bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.full {
		return append([]byte(nil), t.ring[:t.next]...)
	}
	return append(append([]byte(nil), t.ring[t.next:]...), t.ring[:t.next]...)
}

// drainRate bounds how fast polod reads what a world's host processes
// print: at most one read of drainChunk bytes every drainPause.
const (
	drainChunk = 16 << 10
	drainPause = 5 * time.Millisecond
)

// drain reads everything from r into the buffer until r ends, and closes
// it. The writer on the other end is the guest's console, or a program that
// works for the guest: it may write as fast as it can for as long as it
// likes. polod reads at a pace of its own, so that this costs polod next to
// nothing; a writer that outruns it waits.
func (t *tailBuffer) drain(r *os.File) {
	defer r.Close()
	buf := make([]byte, drainChunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			t.Write(buf[:n])
		}
		if err != nil {
			return
		}
		time.Sleep(drainPause)
	}
}

// text returns the kept bytes as something safe to show: it was written by
// a program that works for the guest.
func (t *tailBuffer) text(max int) string {
	data := t.bytes()
	if len(data) > max {
		data = data[len(data)-max:]
	}
	s := strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return ' '
		}
		return r
	}, strings.ToValidUTF8(string(data), "?"))
	return strings.TrimSpace(s)
}

// unmountTree unmounts dir and everything mounted below it.
func unmountTree(dir string) {
	for i := 0; i < 20 && isMountPoint(dir); i++ {
		syscall.Unmount(dir, syscall.MNT_DETACH)
	}
}

// bindReadOnly makes dst a read-only view of the file src.
func bindReadOnly(src, dst string, executable bool) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		return err
	}
	f.Close()
	if err := syscall.Mount(src, dst, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind %s: %w", src, err)
	}
	flags := uintptr(syscall.MS_BIND | syscall.MS_REMOUNT | syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV)
	if !executable {
		flags |= syscall.MS_NOEXEC
	}
	if err := syscall.Mount("", dst, "", flags, ""); err != nil {
		return fmt.Errorf("make %s read-only: %w", dst, err)
	}
	return nil
}

// listenUnix makes a Unix socket that listens at path, and returns it. It
// is for a socket that is handed to a process of a world.
//
// A socket belongs to the network namespace it was made in, wherever it
// goes afterwards, and whoever holds it can ask for the names and addresses
// of that namespace's interfaces through it. So this one is made in a
// network namespace of its own, which holds nothing; the namespace lives
// exactly as long as the socket. A socket with a name in the file system
// can be connected to from any network namespace.
func listenUnix(path string) (*os.File, error) {
	var file *os.File
	ns, err := netcfg.NewNamespace(func() error {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return err
		}
		l.SetUnlinkOnClose(false)
		file, err = l.File()
		l.Close()
		return err
	})
	if err != nil {
		return nil, err
	}
	ns.Close()
	return file, nil
}

// kvmDevice returns the device number of the host's /dev/kvm.
func kvmDevice() (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/dev/kvm", &st); err != nil {
		return 0, fmt.Errorf("/dev/kvm: %w", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFCHR {
		return 0, errors.New("/dev/kvm is not a character device")
	}
	return st.Rdev, nil
}

// buildJail makes the VM monitor's whole filesystem: a small file system of
// its own that holds the program, the kernel and initramfs to boot, the
// device node for KVM, a source of randomness, and two directories for the
// two sockets. It returns a descriptor of the directory for the monitor's
// own socket and the listening socket of the file server.
func (w *World) buildJail(kvm uint64) (runDir, fsListener *os.File, err error) {
	vm := w.m.opts.VM
	dir := w.vmDir()
	unmountTree(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	// Device nodes work on this file system, and nothing on it can be
	// executed or be set-id. The monitor's program is a separate, read-only
	// mount inside it.
	if err := syscall.Mount("tmpfs", dir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NOEXEC, "mode=0755,size=1m,nr_inodes=64"); err != nil {
		return nil, nil, fmt.Errorf("file system for the VM monitor: %w", err)
	}
	defer func() {
		if err != nil {
			if runDir != nil {
				runDir.Close()
			}
			if fsListener != nil {
				fsListener.Close()
			}
			runDir, fsListener = nil, nil
			unmountTree(dir)
		}
	}()
	// Modes are set explicitly: polod's umask is not this code's business.
	mkdir := func(name string, mode os.FileMode, owner int) error {
		path := filepath.Join(dir, name)
		if err := os.Mkdir(path, mode); err != nil {
			return err
		}
		if err := os.Chown(path, owner, owner); err != nil {
			return err
		}
		return os.Chmod(path, mode)
	}
	mknod := func(name string, rdev uint64, mode uint32, owner int) error {
		path := filepath.Join(dir, name)
		if err := syscall.Mknod(path, syscall.S_IFCHR|mode, int(rdev)); err != nil {
			return fmt.Errorf("device node %s: %w", name, err)
		}
		if err := os.Chown(path, owner, owner); err != nil {
			return err
		}
		return os.Chmod(path, os.FileMode(mode))
	}
	if err := mkdir("dev", 0o755, 0); err != nil {
		return nil, nil, err
	}
	// The one thing that makes this process a VM monitor: KVM, for this id
	// and no other.
	if err := mknod("dev/kvm", kvm, 0o600, VMMID); err != nil {
		return nil, nil, err
	}
	if err := mknod("dev/urandom", 1<<8|9, 0o444, 0); err != nil {
		return nil, nil, err
	}
	for _, f := range []struct {
		src, name  string
		executable bool
	}{
		{vm.Hypervisor, jailProgram, true},
		{vm.Kernel, jailKernel, false},
		{vm.Initramfs, jailInitramfs, false},
	} {
		if err := bindReadOnly(f.src, filepath.Join(dir, f.name), f.executable); err != nil {
			return nil, nil, err
		}
	}
	// The monitor's own directory: it creates its vsock socket there. polod
	// only ever enters it through this descriptor.
	if err := mkdir("run", 0o700, VMMID); err != nil {
		return nil, nil, err
	}
	fd, err := syscall.Open(filepath.Join(dir, "run"), sysx.OPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	runDir = os.NewFile(uintptr(fd), "vm-run")
	// The file server's socket: made here, listened on by the file server,
	// connected to by the monitor. The directory is not the monitor's.
	if err := mkdir("fs", 0o755, 0); err != nil {
		return nil, nil, err
	}
	fsDir, err := os.Open(filepath.Join(dir, "fs"))
	if err != nil {
		return nil, nil, err
	}
	defer fsDir.Close()
	// Named through the descriptor: a socket address has room for 107
	// bytes, and the state directory's path can be longer than that.
	sockPath := fmt.Sprintf("/proc/self/fd/%d/%s", fsDir.Fd(), filepath.Base(jailFSSocket))
	if fsListener, err = listenUnix(sockPath); err != nil {
		return nil, nil, fmt.Errorf("file server socket: %w", err)
	}
	sock := filepath.Join(dir, jailFSSocket)
	if err := os.Chown(sock, VMMID, VMMID); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return nil, nil, err
	}
	return runDir, fsListener, nil
}

// hostProc is one of a world's two host processes in microVM mode.
type hostProc struct {
	pid  int
	done chan struct{}
}

// startHost starts polod again as one of the two launchers of
// internal/worldinit/host.go, in new namespaces and with the given id
// mapping, and waits until the launcher has become its program. extra are
// descriptors the program inherits, numbered from 4.
func (w *World) startHost(arg string, cfg worldinit.HostConfig, ids []syscall.SysProcIDMap, extra []*os.File,
	cgroupDir *os.File, stdout, stderr *tailBuffer, prepare func(pid int) error) (*hostProc, error) {
	m := w.m
	// What the program prints goes into pipes that polod empties at its own
	// pace (tailBuffer.drain). The program gets the writing ends; nothing
	// of polod waits on them.
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	errR, errW := outR, outW
	if stderr != stdout {
		if errR, errW, err = os.Pipe(); err != nil {
			outR.Close()
			outW.Close()
			return nil, err
		}
	}
	closeWriters := func() {
		outW.Close()
		if errW != outW {
			errW.Close()
		}
	}
	closeReaders := func() {
		outR.Close()
		if errR != outR {
			errR.Close()
		}
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		closeWriters()
		closeReaders()
		return nil, err
	}
	parentFile := os.NewFile(uintptr(pair[0]), "control")
	childFile := os.NewFile(uintptr(pair[1]), "control-child")
	c, err := net.FileConn(parentFile)
	parentFile.Close()
	if err != nil {
		childFile.Close()
		closeWriters()
		closeReaders()
		return nil, err
	}
	conn := c.(*net.UnixConn)
	defer conn.Close()

	cmd := &exec.Cmd{
		Path:   m.opts.Exe,
		Args:   []string{"polod", arg},
		Env:    []string{},
		Stdout: outW,
		Stderr: errW,
		// Descriptor 3 is the control socket; see worldinit.ControlFD.
		ExtraFiles: append([]*os.File{childFile}, extra...),
		SysProcAttr: &syscall.SysProcAttr{
			// Every namespace is new, the network namespace included: it is
			// empty, and stays empty.
			Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
				syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNET | cloneNewCgroup,
			UidMappings:                ids,
			GidMappings:                ids,
			GidMappingsEnableSetgroups: true,
			// As for a world's init: the launcher starts with polod's user
			// id and no capability outside its namespace, uses that id to
			// open one directory, and then gives it up. See worldinit.
			AmbientCaps: allCaps(),
			Pdeathsig:   syscall.SIGKILL,
			Setsid:      true,
			UseCgroupFD: true,
			CgroupFD:    int(cgroupDir.Fd()),
		},
	}
	p := &hostProc{done: make(chan struct{})}
	started := make(chan error, 1)
	// The parent-death signal is tied to the thread that forks, so the
	// thread lives as long as the process does. It takes a new session
	// keyring first: the process is not to have polod's.
	go sysx.OnOwnThread(func() {
		if err := ownSessionKeyring(); err != nil {
			started <- err
			return
		}
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		p.pid = cmd.Process.Pid
		started <- nil
		cmd.Wait()
		close(p.done)
	})
	err = <-started
	// The launcher has its end of the control socket now. This copy must go:
	// the socket closing, when the launcher becomes its program, is how
	// polod learns that it did. The same for the writing ends of the pipes:
	// they end when the program does.
	childFile.Close()
	closeWriters()
	if err != nil {
		closeReaders()
		return nil, fmt.Errorf("start %s: %w", arg, err)
	}
	go stdout.drain(outR)
	if errR != outR {
		go stderr.drain(errR)
	}
	fail := func(err error) (*hostProc, error) {
		syscall.Kill(p.pid, syscall.SIGKILL)
		return nil, err
	}
	if prepare != nil {
		if err := prepare(p.pid); err != nil {
			return fail(err)
		}
	}
	data, err := json.Marshal(worldinit.Request{Op: "config", Host: &cfg})
	if err != nil {
		return fail(err)
	}
	if _, err := conn.Write(data); err != nil {
		return fail(fmt.Errorf("configure %s: %w", arg, err))
	}
	// The launcher says something only if it cannot go on. When it becomes
	// its program the socket closes, and that is the answer.
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	buf := make([]byte, 16<<10)
	n, err := conn.Read(buf)
	if n > 0 {
		var reply worldinit.Reply
		if json.Unmarshal(buf[:n], &reply) != nil || reply.Error == "" {
			reply.Error = "the launcher sent something that is not a reply"
		}
		return fail(errors.New(clipText(reply.Error, 500)))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return fail(fmt.Errorf("%s did not start: %w", arg, err))
	}
	return p, nil
}

// setNoFile raises a process's limit on open files to what the system
// allows any process. The file server keeps a descriptor for every file the
// guest knows of, and cannot raise the limit itself. Where polod may not
// raise it either, the file server runs with the limit polod has.
func setNoFile(pid int) error {
	limit := uint64(1 << 20)
	if data, err := os.ReadFile("/proc/sys/fs/nr_open"); err == nil {
		var n uint64
		if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &n); err == nil && n > 0 && n < limit {
			limit = n
		}
	}
	lim := syscall.Rlimit{Cur: limit, Max: limit}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(pid), syscall.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&lim)), 0, 0, 0); errno != 0 && errno != syscall.EPERM {
		return fmt.Errorf("raise the file server's limit on open files: %w", errno)
	}
	return nil
}

// startVM starts a world as a VM. The world's root is mounted and its
// cgroup exists. On success run is complete except for the fields the
// caller sets.
func (w *World) startVM(run *running, cgroupDir *os.File) (err error) {
	m := w.m
	vm := m.opts.VM
	if vm == nil {
		return errors.New("microVM mode is not configured")
	}
	v := &vmRun{
		dir:     w.vmDir(),
		fsDone:  make(chan struct{}),
		console: &tailBuffer{max: 64 << 10},
		monitor: &tailBuffer{max: 16 << 10},
		fsLog:   &tailBuffer{max: 16 << 10},
	}
	run.vm = v
	// Whoever waits for the world's processes to be gone must not wait for
	// ones that were never started.
	fsStarted, vmmStarted := false, false
	defer func() {
		if err != nil && !fsStarted {
			close(v.fsDone)
		}
		if err != nil && !vmmStarted {
			close(run.done)
		}
	}()
	kvm, err := kvmDevice()
	if err != nil {
		return err
	}
	var fsListener *os.File
	if v.runDir, fsListener, err = w.buildJail(kvm); err != nil {
		return err
	}
	defer fsListener.Close()
	// From here on a failure is cleaned up by the caller, through teardown.
	why := func(err error) error {
		// What the programs said last is still on its way: it is read at a
		// measured pace.
		time.Sleep(100 * time.Millisecond)
		var b strings.Builder
		b.WriteString(err.Error())
		for _, part := range []struct {
			name string
			buf  *tailBuffer
		}{{"the VM monitor said", v.monitor}, {"the file server said", v.fsLog}, {"the guest's console ended with", v.console}} {
			if text := part.buf.text(1500); text != "" {
				fmt.Fprintf(&b, "\n%s:\n%s", part.name, text)
			}
		}
		return errors.New(b.String())
	}

	// The file server. Ids 0..65535 inside are the world's ids outside,
	// exactly as for a namespace world, so a file means the same in both
	// modes.
	worldIDs := []syscall.SysProcIDMap{{ContainerID: 0, HostID: IDBase, Size: IDCount}}
	fsProc, err := w.startHost(worldinit.FSArg, worldinit.HostConfig{
		Dir:     w.rootDir(),
		Program: vm.FileServer,
		Files:   vm.FileServerFiles,
		Env:     vm.FileServerEnv,
		Args: []string{
			// The listening socket: descriptor 4.
			"--fd=4",
			// The namespaces and the filesystem are made by the launcher;
			// inside them the program confines itself to the world's
			// files. That is a second wall, not the only one: what it would
			// find beyond is the launcher's small filesystem.
			"--sandbox=chroot",
			// The guest keeps no copy of file data or names: polod also
			// writes to these files, and what it writes must be what the
			// guest sees next.
			"--cache=never",
			"--xattr",
			// The limit on open files is set here, not by the program.
			"--rlimit-nofile=0",
			"--log-level=warn",
		},
	}, worldIDs, []*os.File{fsListener}, cgroupDir, v.fsLog, v.fsLog, setNoFile)
	if err != nil {
		return why(fmt.Errorf("file server of %s: %w", w.meta.Name, err))
	}
	fsStarted = true
	v.fsPid = fsProc.pid
	go func() {
		<-fsProc.done
		// A VM without its files is not a world. The monitor goes too. This
		// comes before fsDone is closed: whoever tears the world down waits
		// for fsDone before it lets go of the cgroup's name.
		killCgroup(run.cgroup)
		close(v.fsDone)
	}()

	// The link to the gatekeeper: a network namespace that holds a tap
	// device, the gate's address on it, and polod's two listening sockets.
	// No process is in it. No agent code has run yet.
	var api, proxy net.Listener
	v.netns, err = netcfg.NewNamespace(func() error {
		if err := netcfg.DisableIPv6(); err != nil {
			return err
		}
		var err error
		if v.tap, err = netcfg.NewTap(vmTapName); err != nil {
			return err
		}
		if err := netcfg.LinkUp(vmTapName); err != nil {
			return err
		}
		if err := netcfg.AddAddr(vmTapName, net.ParseIP(GateIP), worldinit.VMGuestPrefix); err != nil {
			return err
		}
		if m.opts.Network == nil {
			return nil
		}
		if api, err = net.Listen("tcp4", fmt.Sprintf("%s:%d", GateIP, APIPort)); err != nil {
			return err
		}
		if proxy, err = net.Listen("tcp4", fmt.Sprintf("%s:%d", GateIP, ProxyPort)); err != nil {
			api.Close()
			api = nil
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("network of %s: %w", w.meta.Name, err)
	}
	closeListeners := func() {
		if api != nil {
			api.Close()
			proxy.Close()
		}
	}

	// The VM monitor: one id, mapped to itself alone.
	monitorIDs := []syscall.SysProcIDMap{{ContainerID: 0, HostID: VMMID, Size: 1}}
	vmmProc, err := w.startHost(worldinit.VMMArg, worldinit.HostConfig{
		Dir:     v.dir,
		Program: jailProgram,
		Args: []string{
			"--kernel", jailKernel,
			"--initramfs", jailInitramfs,
			// The console is the guest's only voice outside the channel to
			// its init, and it is kept only as the tail of a log. A guest
			// kernel that panics restarts, which ends the monitor.
			"--cmdline", "console=ttyS0 quiet panic=-1",
			"--cpus", fmt.Sprintf("boot=%d", vm.CPUs),
			// Shared memory is what lets the file server serve the guest.
			"--memory", fmt.Sprintf("size=%dM,shared=on", vm.MemoryMB),
			"--serial", "tty",
			"--console", "off",
			"--fs", "tag=" + worldinit.VMRootTag + ",socket=" + jailFSSocket + ",num_queues=1,queue_size=512",
			"--vsock", "cid=3,socket=" + jailVsock,
			// The tap: descriptor 4.
			"--net", "fd=4,mac=" + vmGuestMAC,
			"--guest-reset-action", "exit-vmm",
		},
	}, monitorIDs, []*os.File{v.tap}, cgroupDir, v.console, v.monitor, nil)
	if err != nil {
		closeListeners()
		return why(fmt.Errorf("VM monitor of %s: %w", w.meta.Name, err))
	}
	vmmStarted = true
	run.pid = vmmProc.pid
	go func() {
		<-vmmProc.done
		close(run.done)
	}()

	// The init in the guest: wait for it to listen, then configure it.
	cfg := worldinit.Config{Hostname: w.meta.Name, RunFiles: w.runFiles()}
	deadline := time.Now().Add(90 * time.Second)
	var conn net.Conn
	for {
		select {
		case <-run.done:
			closeListeners()
			return why(fmt.Errorf("world %s: the VM ended during start", w.meta.Name))
		default:
		}
		if conn, err = v.dial(2 * time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			closeListeners()
			return why(fmt.Errorf("world %s: the init in the VM did not come up: %v", w.meta.Name, err))
		}
		time.Sleep(20 * time.Millisecond)
	}
	err = worldinit.WriteJSONFrame(conn, worldinit.FrameRequest, worldinit.Request{Op: "config", Config: &cfg})
	var reply worldinit.Reply
	if err == nil {
		conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		var typ byte
		var payload []byte
		if typ, payload, err = worldinit.ReadFrame(conn); err == nil {
			if typ != worldinit.FrameReply || json.Unmarshal(payload, &reply) != nil {
				err = errors.New("the init sent something that is not a reply")
			}
		}
	}
	conn.Close()
	if err == nil && reply.Op != "ready" {
		err = errors.New(clipText(reply.Error, 500))
	}
	if err != nil {
		closeListeners()
		return why(fmt.Errorf("world %s did not start: %w", w.meta.Name, err))
	}

	if m.opts.Network != nil {
		if err := m.opts.Network.WorldUp(w.meta.Name, api, proxy); err != nil {
			closeListeners()
			return fmt.Errorf("gatekeeper for %s: %w", w.meta.Name, err)
		}
		run.netUp = true
	}
	return nil
}

// release gives back what startVM took, once the world's processes are
// gone.
func (v *vmRun) release() {
	select {
	case <-v.fsDone:
	case <-time.After(15 * time.Second):
	}
	for _, f := range []*os.File{v.tap, v.netns, v.runDir} {
		if f != nil {
			f.Close()
		}
	}
	unmountTree(v.dir)
}

// dial opens a connection to the init in the VM. The socket is the VM
// monitor's, in a directory the monitor owns: it is opened without
// following anything, checked to be a socket, and connected to through its
// descriptor, so that the monitor cannot point polod at something else.
func (v *vmRun) dial(timeout time.Duration) (net.Conn, error) {
	fd, err := syscall.Openat(int(v.runDir.Fd()), filepath.Base(jailVsock), sysx.OPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("the VM's socket: %w", err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return nil, errors.New("the VM's socket is not a socket")
	}
	return vsock.Dial(fmt.Sprintf("/proc/self/fd/%d", fd), worldinit.VMPort, timeout)
}

// ask sends one request on a connection of its own and returns the reply.
func (v *vmRun) ask(req worldinit.Request, timeout time.Duration) (worldinit.Reply, error) {
	var reply worldinit.Reply
	conn, err := v.dial(timeout)
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if err := worldinit.WriteJSONFrame(conn, worldinit.FrameRequest, req); err != nil {
		return reply, err
	}
	typ, payload, err := worldinit.ReadFrame(conn)
	if err != nil {
		return reply, err
	}
	if typ != worldinit.FrameReply || json.Unmarshal(payload, &reply) != nil {
		return reply, errors.New("the init sent something that is not a reply")
	}
	return reply, nil
}

// execVM runs a command in a world that is a VM. It is Exec for this mode:
// the same request, the same result.
func (m *Manager) execVM(ctx context.Context, name string, run *running, req ExecRequest, dir string) (ExecResult, error) {
	v := run.vm
	// A world that is frozen for a checkpoint answers when it is thawed.
	conn, err := v.dial(30 * time.Second)
	if err != nil {
		return ExecResult{}, fmt.Errorf("world %s: %w", name, err)
	}
	defer conn.Close()
	v.mu.Lock()
	v.nextID++
	id := v.nextID
	v.mu.Unlock()

	request := worldinit.Request{Op: "exec", ID: id, Argv: req.Argv, Env: append(m.baseEnv(name), req.Env...), Dir: dir}
	data, err := json.Marshal(request)
	if err != nil {
		return ExecResult{}, err
	}
	if len(data) > worldinit.MaxMessage {
		return ExecResult{}, errors.New("command and environment are too large")
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := worldinit.WriteFrame(conn, worldinit.FrameRequest, data); err != nil {
		return ExecResult{}, fmt.Errorf("world %s: %w", name, err)
	}
	typ, payload, err := worldinit.ReadFrame(conn)
	var first worldinit.Reply
	if err == nil && (typ != worldinit.FrameReply || json.Unmarshal(payload, &first) != nil) {
		err = errors.New("the init sent something that is not a reply")
	}
	if err != nil {
		select {
		case <-run.done:
			// The world stopped before the command started.
			return ExecResult{Code: 137, Signal: int(syscall.SIGKILL), Killed: true}, nil
		default:
		}
		return ExecResult{}, fmt.Errorf("world %s: the init did not start the command: %w", name, err)
	}
	if first.Op != "started" {
		return ExecResult{}, fmt.Errorf("in world %s: %s", name, clipText(first.Error, 500))
	}
	conn.SetDeadline(time.Time{})
	if req.Started != nil {
		req.Started(first.Pid)
	}

	// Input for the command. Nothing else writes to the connection.
	go func() {
		if req.Stdin != nil {
			buf := make([]byte, 32<<10)
			for {
				n, err := req.Stdin.Read(buf)
				if n > 0 {
					if worldinit.WriteFrame(conn, worldinit.FrameStdin, buf[:n]) != nil {
						return
					}
				}
				if err != nil {
					break
				}
			}
		}
		worldinit.WriteFrame(conn, worldinit.FrameStdinEOF, nil)
	}()

	stdout, stderr := req.Stdout, req.Stderr
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	// The command's output and its end. What arrives is the world's: frames
	// are bounded, and only the three kinds below mean anything.
	type ending struct {
		reply worldinit.Reply
		ok    bool
	}
	ended := make(chan ending, 1)
	go func() {
		for {
			typ, payload, err := worldinit.ReadFrame(conn)
			if err != nil {
				ended <- ending{}
				return
			}
			switch typ {
			case worldinit.FrameStdout:
				stdout.Write(payload)
			case worldinit.FrameStderr:
				stderr.Write(payload)
			case worldinit.FrameExit:
				var reply worldinit.Reply
				ok := json.Unmarshal(payload, &reply) == nil
				ended <- ending{reply, ok}
				return
			}
		}
	}()
	gone := ExecResult{Code: 137, Signal: int(syscall.SIGKILL), Killed: true}
	result := func(e ending, killed bool) ExecResult {
		if !e.ok {
			// The connection broke: the world stopped.
			return gone
		}
		return ExecResult{Code: e.reply.Code, Signal: e.reply.Signal, Killed: killed}
	}
	select {
	case e := <-ended:
		return result(e, false), nil
	case <-ctx.Done():
		// The command is ended from outside its own connection, so that a
		// command that does not read its input cannot be in the way.
		v.ask(worldinit.Request{Op: "signal", ID: id, Signal: int(syscall.SIGKILL)}, 5*time.Second)
		select {
		case e := <-ended:
			return result(e, true), nil
		case <-time.After(10 * time.Second):
			return gone, nil
		}
	}
}

// runFiles are the files a world finds under /run when it starts.
func (w *World) runFiles() map[string]worldinit.RunFile {
	m := w.m
	files := map[string]worldinit.RunFile{}
	info, _ := json.Marshal(map[string]any{
		"world": w.meta.Name, "kind": w.meta.Kind, "parent": w.meta.Parent,
		"gate": "http://" + GateHost, "proxy": fmt.Sprintf("http://%s:%d", GateHost, ProxyPort),
	})
	files["polod/world.json"] = worldinit.RunFile{Content: string(info) + "\n", Mode: 0o644}
	if m.opts.RunFiles != nil {
		for name, f := range m.opts.RunFiles(w.meta.Name) {
			files[name] = worldinit.RunFile{Content: f.Content, Mode: f.Mode}
		}
	}
	return files
}
