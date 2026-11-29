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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"polo/internal/netcfg"
	"polo/internal/sysx"
	"polo/internal/worldinit"
)

// cloneNewCgroup is CLONE_NEWCGROUP, which package syscall does not name.
const cloneNewCgroup = 0x02000000

// allCaps lists every capability the kernel knows.
// ownSessionKeyring gives the calling thread a new, empty session keyring,
// so that a process started from this thread next has that one. The kernel
// hands a session keyring on to every process a process starts, and across
// user namespaces too; without this a world would have the keyring polod
// was started with, and could read, change and add to the keys of the
// session polod runs in, and so could every other world. It changes this
// thread only, which is why it is called on the thread that then starts
// the process, and on no other.
//
// On a kernel that has no keyrings there is nothing to keep apart.
func ownSessionKeyring() error {
	err := sysx.NewSessionKeyring()
	if err == nil || errors.Is(err, syscall.ENOSYS) {
		return nil
	}
	return fmt.Errorf("a session keyring of its own: %w", err)
}

func allCaps() []uintptr {
	last := 40
	if data, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && n > 0 && n < 64 {
			last = n
		}
	}
	caps := make([]uintptr, 0, last+1)
	for c := 0; c <= last; c++ {
		caps = append(caps, uintptr(c))
	}
	return caps
}

// running is the live part of a started world.
type running struct {
	pid    int
	conn   *net.UnixConn // control socket to the world's init; nil for a VM
	cgroup string
	done   chan struct{} // closed when the init, or the VM monitor, has exited
	netUp  bool
	// vm is set when the world is a VM; see microvm.go.
	vm *vmRun

	sendMu sync.Mutex

	mu      sync.Mutex
	nextID  uint64
	waiters map[uint64]*execWaiter
	ready   chan worldinit.Reply
}

type execWaiter struct {
	started chan worldinit.Reply // "started" or "error"
	exit    chan worldinit.Reply // "exit"
}

// Start mounts a world's root filesystem and starts its init in new
// namespaces. When Start returns the world can run commands, and its only
// network path is the pair of listeners handed to the gatekeeper.
func (m *Manager) Start(name string) error {
	w, err := m.get(name)
	if err != nil {
		return err
	}
	w.op.Lock()
	defer w.op.Unlock()
	if w.run != nil {
		return fmt.Errorf("world %s is already running", name)
	}
	if err := w.startLocked(); err != nil {
		return err
	}
	_, err = m.record("world.start", name, map[string]any{"init_pid": int64(w.run.pid)})
	return err
}

func (w *World) startLocked() (err error) {
	m := w.m
	if err := w.mountRoot(); err != nil {
		return err
	}
	cgroup := filepath.Join(m.cgroup, w.meta.Name)
	killCgroup(cgroup)
	removeCgroup(cgroup)
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		return fmt.Errorf("cgroup for %s: %w", w.meta.Name, err)
	}
	cgroupDir, err := os.Open(cgroup)
	if err != nil {
		return err
	}
	defer cgroupDir.Close()
	if m.opts.Isolation == IsolationMicroVM {
		run := &running{cgroup: cgroup, done: make(chan struct{}), waiters: map[uint64]*execWaiter{}}
		if err := w.startVM(run, cgroupDir); err != nil {
			w.teardown(run)
			return err
		}
		w.mu.Lock()
		w.run = run
		w.mu.Unlock()
		go w.watch(run, "the world's VM ended")
		return nil
	}
	// The control channel: a pair of sequenced-packet sockets. One end goes
	// to the init, the other stays here.
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parentFile := os.NewFile(uintptr(pair[0]), "control")
	childFile := os.NewFile(uintptr(pair[1]), "control-child")
	defer childFile.Close()
	c, err := net.FileConn(parentFile)
	parentFile.Close()
	if err != nil {
		return err
	}
	conn := c.(*net.UnixConn)

	cmd := &exec.Cmd{
		Path: m.opts.Exe,
		Args: []string{"polod", worldinit.Arg},
		Env:  []string{},
		// Descriptor 3 in the child; see worldinit.ControlFD.
		ExtraFiles: []*os.File{childFile},
		SysProcAttr: &syscall.SysProcAttr{
			Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
				syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNET | cloneNewCgroup,
			// Id 0 inside is an ordinary, unprivileged id outside.
			UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: IDBase, Size: IDCount}},
			GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: IDBase, Size: IDCount}},
			GidMappingsEnableSetgroups: true,
			// The init switches to that id itself, as its second step: it
			// first needs host root's user id (without any capability
			// outside its namespace) to find its root directory. See
			// worldinit.setup. Until then it is not "root" in its own
			// namespace, and would lose its capabilities there when it is
			// executed; making them ambient carries them across. The init
			// clears them again when it drops privileges.
			AmbientCaps: allCaps(),
			// The world does not outlive polod: without polod it has no
			// gatekeeper.
			Pdeathsig:   syscall.SIGKILL,
			Setsid:      true,
			UseCgroupFD: true,
			CgroupFD:    int(cgroupDir.Fd()),
		},
	}

	run := &running{
		conn:    conn,
		cgroup:  cgroup,
		done:    make(chan struct{}),
		waiters: map[uint64]*execWaiter{},
		ready:   make(chan worldinit.Reply, 1),
	}

	// The parent-death signal is tied to the thread that forks, so the init
	// is started from a thread that lives exactly as long as the init does.
	// That thread first takes a new session keyring, which the init and
	// every process of the world then have in place of polod's.
	started := make(chan error, 1)
	go sysx.OnOwnThread(func() {
		if err := ownSessionKeyring(); err != nil {
			started <- err
			return
		}
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		run.pid = cmd.Process.Pid
		started <- nil
		cmd.Wait()
		close(run.done)
	})
	if err := <-started; err != nil {
		conn.Close()
		removeCgroup(cgroup)
		return fmt.Errorf("start init of %s: %w", w.meta.Name, err)
	}
	defer func() {
		if err != nil {
			w.teardown(run)
		}
	}()
	go run.readLoop()

	cfg := worldinit.Config{Root: w.rootDir(), Hostname: w.meta.Name, RunFiles: w.runFiles()}
	if err := run.send(worldinit.Request{Op: "config", Config: &cfg}, nil); err != nil {
		return fmt.Errorf("configure init of %s: %w", w.meta.Name, err)
	}
	select {
	case reply := <-run.ready:
		if reply.Op != "ready" {
			return fmt.Errorf("world %s did not start: %s", w.meta.Name, reply.Error)
		}
	case <-run.done:
		return fmt.Errorf("world %s: init exited during start", w.meta.Name)
	case <-time.After(60 * time.Second):
		return fmt.Errorf("world %s: init did not become ready", w.meta.Name)
	}

	// The world's network namespace holds a loopback interface and nothing
	// else. polod enters it once, adds the gate address and creates the
	// gatekeeper's two listening sockets there. No agent code has run yet.
	var api, proxy net.Listener
	nsPath := fmt.Sprintf("/proc/%d/ns/net", run.pid)
	err = netcfg.InNamespace(nsPath, func() error {
		if err := netcfg.LinkUp("lo"); err != nil {
			return err
		}
		if err := netcfg.AddAddr("lo", net.ParseIP(GateIP), 32); err != nil {
			return err
		}
		if m.opts.Network == nil {
			return nil
		}
		var err error
		if api, err = net.Listen("tcp4", fmt.Sprintf("%s:%d", GateIP, APIPort)); err != nil {
			return err
		}
		if proxy, err = net.Listen("tcp4", fmt.Sprintf("%s:%d", GateIP, ProxyPort)); err != nil {
			api.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("network of %s: %w", w.meta.Name, err)
	}
	if m.opts.Network != nil {
		if err := m.opts.Network.WorldUp(w.meta.Name, api, proxy); err != nil {
			api.Close()
			proxy.Close()
			return fmt.Errorf("gatekeeper for %s: %w", w.meta.Name, err)
		}
		run.netUp = true
	}

	w.mu.Lock()
	w.run = run
	w.mu.Unlock()

	go w.watch(run, "the world's init exited")
	return nil
}

// watch stops a world whose init, or whose VM, ends by itself.
func (w *World) watch(run *running, reason string) {
	<-run.done
	w.op.Lock()
	defer w.op.Unlock()
	w.mu.Lock()
	current := w.run == run
	w.mu.Unlock()
	if current {
		w.teardown(run)
		w.m.record("world.stop", w.meta.Name, map[string]any{"reason": reason})
	}
}

// Stop ends every process of a world and unmounts its root.
func (m *Manager) Stop(name string) error {
	w, err := m.get(name)
	if err != nil {
		return err
	}
	w.op.Lock()
	defer w.op.Unlock()
	if w.run == nil {
		return fmt.Errorf("world %s is not running", name)
	}
	w.stopLocked("stopped by the owner")
	return nil
}

func (w *World) stopLocked(reason string) {
	run := w.run
	if run == nil {
		return
	}
	w.teardown(run)
	w.m.record("world.stop", w.meta.Name, map[string]any{"reason": reason})
}

// teardown ends a world's processes and releases what Start set up. The
// caller holds w.op.
func (w *World) teardown(run *running) {
	w.mu.Lock()
	if w.run == run {
		w.run = nil
	}
	w.mu.Unlock()

	if run.netUp && w.m.opts.Network != nil {
		w.m.opts.Network.WorldDown(w.meta.Name)
		run.netUp = false
	}
	// Killing pid 1 of a PID namespace makes the kernel kill everything in
	// it. The cgroup kill is the same statement made a second way.
	if run.pid > 0 {
		syscall.Kill(run.pid, syscall.SIGKILL)
	}
	thaw := func() { os.WriteFile(filepath.Join(run.cgroup, "cgroup.freeze"), []byte("0"), 0) }
	thaw()
	killCgroup(run.cgroup)
	select {
	case <-run.done:
	case <-time.After(15 * time.Second):
		w.m.opts.Log.Printf("world %s: init did not exit after SIGKILL", w.meta.Name)
	}
	if run.conn != nil {
		run.conn.Close()
	}
	run.failAll()
	if run.vm != nil {
		run.vm.release()
	}
	removeCgroup(run.cgroup)
	unmountAll(w.rootDir())
}

// --- the control channel --------------------------------------------------

func (r *running) send(req worldinit.Request, files []*os.File) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(data) > worldinit.MaxMessage {
		return errors.New("command and environment are too large")
	}
	var oob []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, f := range files {
			fds[i] = int(f.Fd())
		}
		oob = syscall.UnixRights(fds...)
	}
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	_, _, err = r.conn.WriteMsgUnix(data, oob, nil)
	runtime.KeepAlive(files)
	return err
}

// readLoop reads what the world's init says. The init is inside the world,
// so this is untrusted input: messages are bounded, anything that does not
// parse or does not match a waiting request is dropped, and descriptors sent
// along are never received (plain Read discards them).
func (r *running) readLoop() {
	buf := make([]byte, 64<<10)
	for {
		n, err := r.conn.Read(buf)
		if err != nil {
			r.failAll()
			return
		}
		var reply worldinit.Reply
		if json.Unmarshal(buf[:n], &reply) != nil {
			continue
		}
		switch reply.Op {
		case "ready", "fatal":
			select {
			case r.ready <- reply:
			default:
			}
		case "started", "error":
			r.mu.Lock()
			w := r.waiters[reply.ID]
			r.mu.Unlock()
			if w != nil {
				select {
				case w.started <- reply:
				default:
				}
			}
		case "exit":
			r.mu.Lock()
			w := r.waiters[reply.ID]
			delete(r.waiters, reply.ID)
			r.mu.Unlock()
			if w != nil {
				select {
				case w.exit <- reply:
				default:
				}
			}
		}
	}
}

// failAll wakes everything that waits for the init.
func (r *running) failAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, w := range r.waiters {
		delete(r.waiters, id)
		select {
		case w.exit <- worldinit.Reply{Op: "exit", ID: id, Code: 137, Signal: int(syscall.SIGKILL), Error: "the world stopped"}:
		default:
		}
	}
}

// --- running a command ----------------------------------------------------

// ExecRequest describes a command to run in a world.
type ExecRequest struct {
	Argv []string
	// Env is added to the world's default environment (KEY=value).
	Env []string
	// Dir is the working directory; the default is /root.
	Dir string
	// Stdin is fed to the command; nil means an empty input.
	Stdin io.Reader
	// Stdout and Stderr receive the command's output; nil discards it.
	Stdout io.Writer
	Stderr io.Writer
	// Started, if set, is called with the command's process id inside the
	// world once it runs.
	Started func(pid int)
}

// ExecResult is how a command ended.
type ExecResult struct {
	Code   int
	Signal int
	// Killed is set when the command was ended because its context was
	// cancelled or the world stopped.
	Killed bool
}

// baseEnv is the environment every command in a world starts from.
func (m *Manager) baseEnv(name string) []string {
	proxy := fmt.Sprintf("http://%s:%d", GateHost, ProxyPort)
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"USER=root",
		"LOGNAME=root",
		"SHELL=/bin/bash",
		"LANG=C.UTF-8",
		"TERM=dumb",
		"HOSTNAME=" + name,
		"POLO_WORLD=" + name,
		"POLO_GATE=http://" + GateHost,
		"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy,
		"http_proxy=" + proxy, "https_proxy=" + proxy,
		"NO_PROXY=" + GateHost + ",localhost,127.0.0.1",
		"no_proxy=" + GateHost + ",localhost,127.0.0.1",
		"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
	}
	if m.opts.Env != nil {
		env = append(env, m.opts.Env(name)...)
	}
	return env
}

// Exec runs a command in a running world and waits for it. Cancelling the
// context kills the command.
func (m *Manager) Exec(ctx context.Context, name string, req ExecRequest) (ExecResult, error) {
	w, err := m.get(name)
	if err != nil {
		return ExecResult{}, err
	}
	w.mu.Lock()
	run := w.run
	w.mu.Unlock()
	if run == nil {
		return ExecResult{}, fmt.Errorf("world %s is not running", name)
	}
	if len(req.Argv) == 0 {
		return ExecResult{}, errors.New("no command")
	}
	for _, kv := range req.Env {
		if !strings.Contains(kv, "=") || strings.ContainsRune(kv, 0) {
			return ExecResult{}, fmt.Errorf("bad environment entry %q", kv)
		}
	}
	dir := req.Dir
	if dir == "" {
		dir = "/root"
	}
	if run.vm != nil {
		return m.execVM(ctx, name, run, req, dir)
	}

	// Three pipes carry the standard streams. The world gets one end of
	// each and nothing else.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return ExecResult{}, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		return ExecResult{}, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		stdoutR.Close()
		stdoutW.Close()
		return ExecResult{}, err
	}
	closeOurs := func() {
		stdinW.Close()
		stdoutR.Close()
		stderrR.Close()
	}

	waiter := &execWaiter{started: make(chan worldinit.Reply, 1), exit: make(chan worldinit.Reply, 1)}
	run.mu.Lock()
	run.nextID++
	id := run.nextID
	run.waiters[id] = waiter
	run.mu.Unlock()
	forget := func() {
		run.mu.Lock()
		delete(run.waiters, id)
		run.mu.Unlock()
	}

	err = run.send(worldinit.Request{
		Op:   "exec",
		ID:   id,
		Argv: req.Argv,
		Env:  append(m.baseEnv(name), req.Env...),
		Dir:  dir,
	}, []*os.File{stdinR, stdoutW, stderrW})
	stdinR.Close()
	stdoutW.Close()
	stderrW.Close()
	if err != nil {
		closeOurs()
		forget()
		return ExecResult{}, fmt.Errorf("world %s: %w", name, err)
	}

	select {
	case reply := <-waiter.started:
		if reply.Op == "error" {
			closeOurs()
			forget()
			return ExecResult{}, fmt.Errorf("in world %s: %s", name, reply.Error)
		}
		if req.Started != nil {
			req.Started(reply.Pid)
		}
	case reply := <-waiter.exit:
		// The world stopped before the command started.
		closeOurs()
		return ExecResult{Code: reply.Code, Signal: reply.Signal, Killed: true}, nil
	case <-time.After(30 * time.Second):
		closeOurs()
		forget()
		return ExecResult{}, fmt.Errorf("world %s: the init did not start the command", name)
	}

	var copies sync.WaitGroup
	go func() {
		if req.Stdin != nil {
			io.Copy(stdinW, req.Stdin)
		}
		stdinW.Close()
	}()
	pump := func(dst io.Writer, src *os.File) {
		defer copies.Done()
		if dst == nil {
			dst = io.Discard
		}
		io.Copy(dst, src)
	}
	copies.Add(2)
	go pump(req.Stdout, stdoutR)
	go pump(req.Stderr, stderrR)

	var result ExecResult
	select {
	case reply := <-waiter.exit:
		result = ExecResult{Code: reply.Code, Signal: reply.Signal, Killed: reply.Error != ""}
	case <-ctx.Done():
		run.send(worldinit.Request{Op: "signal", ID: id, Signal: int(syscall.SIGKILL)}, nil)
		select {
		case reply := <-waiter.exit:
			result = ExecResult{Code: reply.Code, Signal: reply.Signal, Killed: true}
		case <-time.After(10 * time.Second):
			forget()
			result = ExecResult{Code: 137, Signal: int(syscall.SIGKILL), Killed: true}
		}
	}

	// The command has exited. Something it left running may still hold the
	// output pipes open; give the output a moment to drain and then stop
	// reading rather than wait for that something.
	drained := make(chan struct{})
	go func() {
		copies.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(500 * time.Millisecond):
	}
	stdoutR.Close()
	stderrR.Close()
	<-drained
	return result, nil
}
