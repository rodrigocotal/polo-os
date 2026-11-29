package worldinit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"polo/internal/netcfg"
	"polo/internal/vsock"
)

// The first process of a world in microVM mode.
//
// Here the world is a virtual machine with a kernel of its own. The kernel
// starts this program as /init from an initramfs that holds nothing but
// this program and four kernel modules. It:
//
//  1. loads the modules for the channel to polod (vsock) and for the
//     world's files (virtio-fs);
//  2. waits for polod's first message, the configuration;
//  3. mounts the world's files, which the host shares with the VM, makes
//     them the root, and builds /proc, /dev and /run in them;
//  4. gives up the same things the init of a namespace world gives up, so
//     that a world looks the same from inside in both modes;
//  5. stays as pid 1 and starts commands when polod asks.
//
// The boundary in this mode is the VM, not this program: everything in the
// guest, kernel included, is the world's. polod believes nothing that comes
// out of it except the exit statuses of the world's own commands.

// VMInitName is the name the kernel runs the init under.
const VMInitName = "/init"

// Names fixed between polod and the init.
const (
	// VMRootTag is the virtio-fs tag of the world's files.
	VMRootTag = "world"
	// VMNetDevice is the VM's one network device.
	VMNetDevice = "eth0"
	// VMGuestIP is the VM's address on its link to the gatekeeper. The
	// gatekeeper is at the first address of the same /30.
	VMGuestIP     = "10.77.0.2"
	VMGuestPrefix = 30
)

// moduleInitCompressedFile tells finit_module that the file is compressed;
// the kernel decompresses it.
const moduleInitCompressedFile = 4

func say(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "polo init: "+format+"\n", args...)
}

// powerOff ends the VM. It is used when the init cannot go on: a world
// without an init has no purpose.
func powerOff() {
	syscall.Sync()
	syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	// Without the capability to power off, the exit of pid 1 ends the VM:
	// the kernel panics and the hypervisor exits on the reset.
	os.Exit(1)
}

// VMMain is the init of a world's VM.
func VMMain() {
	syscall.Umask(0o022)
	dropSignals()
	// The initramfs has empty /proc and /dev directories.
	syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
	syscall.Mount("devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID, "")

	if err := loadModules(); err != nil {
		say("FATAL: %v", err)
		powerOff()
	}
	listener, err := vsock.Listen(VMPort)
	if err != nil {
		say("FATAL: %v", err)
		powerOff()
	}
	say("listening for polod on vsock port %d", VMPort)

	// The first connection carries the configuration.
	conn, err := acceptHost(listener)
	if err != nil {
		say("FATAL: %v", err)
		powerOff()
	}
	typ, payload, err := ReadFrame(conn)
	var req Request
	if err == nil && typ == FrameRequest {
		err = json.Unmarshal(payload, &req)
	}
	if err != nil || req.Op != "config" || req.Config == nil {
		say("FATAL: expected a config message first (%v)", err)
		WriteJSONFrame(conn, FrameReply, Reply{Op: "fatal", Error: "world init: expected a config message first"})
		powerOff()
	}
	if err := vmSetup(*req.Config); err != nil {
		say("FATAL: %v", err)
		WriteJSONFrame(conn, FrameReply, Reply{Op: "fatal", Error: "world init: " + err.Error()})
		conn.Close()
		powerOff()
	}
	WriteJSONFrame(conn, FrameReply, Reply{Op: "ready"})
	conn.Close()
	say("ready")

	v := &vmInit{waiters: map[int]chan syscall.WaitStatus{}, pids: map[uint64]int{}}
	go v.reap()
	for {
		conn, err := acceptHost(listener)
		if err != nil {
			say("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go v.handle(conn)
	}
}

// acceptHost accepts the next connection that comes from the host. Anything
// else that manages to connect, from inside the VM, is turned away.
func acceptHost(l *vsock.Listener) (*os.File, error) {
	for {
		conn, cid, err := l.Accept()
		if err != nil {
			return nil, err
		}
		if cid != vsock.CIDHost {
			conn.Close()
			continue
		}
		return conn, nil
	}
}

// loadModules loads the kernel modules of the initramfs, in the order the
// file "order" lists them.
func loadModules() error {
	order, err := os.ReadFile(filepath.Join("/modules", "order"))
	if err != nil {
		return fmt.Errorf("module list: %w", err)
	}
	for _, name := range strings.Fields(string(order)) {
		if name != filepath.Base(name) {
			return fmt.Errorf("bad module name %q", name)
		}
		f, err := os.Open(filepath.Join("/modules", name))
		if err != nil {
			return err
		}
		flags := uintptr(0)
		if strings.HasSuffix(name, ".zst") || strings.HasSuffix(name, ".xz") || strings.HasSuffix(name, ".gz") {
			flags = moduleInitCompressedFile
		}
		_, _, errno := syscall.Syscall(sysFinitModule, f.Fd(), uintptr(unsafe.Pointer(&emptyPath[0])), flags)
		f.Close()
		if errno != 0 && errno != syscall.EEXIST {
			return fmt.Errorf("load module %s: %w", name, errno)
		}
	}
	return nil
}

// vmSetup makes the world out of the bare VM. It ends with the same steps
// as the setup of a namespace world.
func vmSetup(cfg Config) error {
	const root = "/newroot"
	// The world's files: shared by the host, where polod keeps them, and
	// mounted the way a namespace world's root is: no devices, no set-id.
	if err := syscall.Mount(VMRootTag, root, "virtiofs", syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		return fmt.Errorf("mount the world's files: %w", err)
	}
	if err := syscall.Chdir(root); err != nil {
		return err
	}
	for _, dir := range []string{"proc", "dev", "run", "sys"} {
		if err := realDir(dir); err != nil {
			return err
		}
	}
	if err := syscall.Mount("proc", "proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	if err := setupDevVM(); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "run", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755,size=64m"); err != nil {
		return fmt.Errorf("mount /run: %w", err)
	}
	if err := writeRunFiles(cfg); err != nil {
		return err
	}

	// The VM's one link: to the gatekeeper.
	if err := netcfg.LinkUp("lo"); err != nil {
		return fmt.Errorf("loopback: %w", err)
	}
	if err := netcfg.LinkUp(VMNetDevice); err != nil {
		return fmt.Errorf("network device: %w", err)
	}
	if err := netcfg.AddAddr(VMNetDevice, net.ParseIP(VMGuestIP), VMGuestPrefix); err != nil {
		return fmt.Errorf("network address: %w", err)
	}

	// What the initramfs held is not needed again. Then the world's files
	// become the root; nothing of the initramfs can be named after that.
	os.Remove(VMInitName)
	os.RemoveAll("/modules")
	if err := syscall.Mount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move the root: %w", err)
	}
	if err := syscall.Chroot("."); err != nil {
		return fmt.Errorf("chroot: %w", err)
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

// writeRunFiles writes the files polod sends for /run. The caller is in the
// world's root.
func writeRunFiles(cfg Config) error {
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
	return nil
}

// setupDevVM builds the same small /dev a namespace world has. In a VM the
// device nodes are made here, before the capability to make any is given up.
func setupDevVM() error {
	if err := syscall.Mount("tmpfs", "dev", "tmpfs", syscall.MS_NOSUID|syscall.MS_STRICTATIME, "mode=0755,size=4m"); err != nil {
		return fmt.Errorf("mount /dev: %w", err)
	}
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	for name, dev := range map[string][2]int{
		"null": {1, 3}, "zero": {1, 5}, "full": {1, 7}, "random": {1, 8}, "urandom": {1, 9}, "tty": {5, 0},
	} {
		if err := syscall.Mknod(filepath.Join("dev", name), syscall.S_IFCHR|0o666, dev[0]<<8|dev[1]); err != nil {
			return fmt.Errorf("make /dev/%s: %w", name, err)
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

// vmInit serves polod's requests in a VM.
type vmInit struct {
	mu      sync.Mutex
	waiters map[int]chan syscall.WaitStatus
	// pids maps the id polod gave a running command to its process.
	pids map[uint64]int
}

// reap collects every child of pid 1 and tells whoever started it.
func (v *vmInit) reap() {
	sigc := make(chan os.Signal, 64)
	signal.Notify(sigc, syscall.SIGCHLD)
	for {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if err != nil || pid <= 0 {
				break
			}
			v.mu.Lock()
			ch, ok := v.waiters[pid]
			delete(v.waiters, pid)
			v.mu.Unlock()
			if ok {
				ch <- ws
			}
		}
		<-sigc
	}
}

// handle serves one connection: one request.
func (v *vmInit) handle(conn *os.File) {
	defer conn.Close()
	typ, payload, err := ReadFrame(conn)
	if err != nil || typ != FrameRequest {
		return
	}
	var req Request
	if err := json.Unmarshal(payload, &req); err != nil {
		WriteJSONFrame(conn, FrameReply, Reply{Op: "error", Error: "bad request"})
		return
	}
	switch req.Op {
	case "exec":
		v.exec(conn, req)
	case "signal":
		// A signal for a command comes on a connection of its own, so that
		// it arrives whatever the command's own connection is busy with.
		v.mu.Lock()
		pid, ok := v.pids[req.ID]
		v.mu.Unlock()
		if ok && req.Signal > 0 && req.Signal < 65 {
			// The command leads its own session and process group.
			syscall.Kill(-pid, syscall.Signal(req.Signal))
		}
		WriteJSONFrame(conn, FrameReply, Reply{Op: "done", ID: req.ID})
	default:
		WriteJSONFrame(conn, FrameReply, Reply{Op: "error", Error: "unknown request"})
	}
}

// exec starts a command and carries its standard streams over the
// connection until it ends.
func (v *vmInit) exec(conn *os.File, req Request) {
	var writeMu sync.Mutex
	send := func(typ byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return WriteFrame(conn, typ, payload)
	}
	reply := func(typ byte, r Reply) {
		data, _ := json.Marshal(r)
		send(typ, data)
	}
	fail := func(err error) { reply(FrameReply, Reply{Op: "error", ID: req.ID, Error: err.Error()}) }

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
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		fail(err)
		return
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		fail(err)
		return
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		closeAll([]*os.File{stdinR, stdinW, stdoutR, stdoutW})
		fail(err)
		return
	}

	// The reaper looks the pid up under this lock, so a command that exits
	// at once still finds its waiter.
	exited := make(chan syscall.WaitStatus, 1)
	v.mu.Lock()
	proc, err := os.StartProcess(path, req.Argv, &os.ProcAttr{
		Dir:   dir,
		Env:   req.Env,
		Files: []*os.File{stdinR, stdoutW, stderrW},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err == nil {
		v.waiters[proc.Pid] = exited
		v.pids[req.ID] = proc.Pid
	}
	v.mu.Unlock()
	closeAll([]*os.File{stdinR, stdoutW, stderrW})
	if err != nil {
		closeAll([]*os.File{stdinW, stdoutR, stderrR})
		fail(err)
		return
	}
	pid := proc.Pid
	proc.Release()
	reply(FrameReply, Reply{Op: "started", ID: req.ID, Pid: pid})

	// The command's output, to polod.
	var pumps sync.WaitGroup
	pump := func(typ byte, from *os.File) {
		defer pumps.Done()
		buf := make([]byte, dataChunk)
		for {
			n, err := from.Read(buf)
			if n > 0 {
				if send(typ, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	pumps.Add(2)
	go pump(FrameStdout, stdoutR)
	go pump(FrameStderr, stderrR)

	// polod's side: input for the command, signals, or its going away.
	var finished atomic.Bool
	go func() {
		defer stdinW.Close()
		for {
			typ, payload, err := ReadFrame(conn)
			if err != nil {
				if !finished.Load() {
					// polod gave up on the command.
					syscall.Kill(-pid, syscall.SIGKILL)
				}
				return
			}
			switch typ {
			case FrameStdin:
				stdinW.Write(payload)
			case FrameStdinEOF:
				stdinW.Close()
			}
		}
	}()

	ws := <-exited
	v.mu.Lock()
	delete(v.pids, req.ID)
	v.mu.Unlock()
	// The command has ended. Something it left running may still hold its
	// output open; that is given a moment and then no longer waited for.
	drained := make(chan struct{})
	go func() {
		pumps.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(500 * time.Millisecond):
	}
	stdoutR.Close()
	stderrR.Close()
	<-drained

	out := Reply{Op: "exit", ID: req.ID}
	switch {
	case ws.Exited():
		out.Code = ws.ExitStatus()
	case ws.Signaled():
		out.Signal = int(ws.Signal())
		out.Code = 128 + int(ws.Signal())
	}
	finished.Store(true)
	reply(FrameExit, out)
}
