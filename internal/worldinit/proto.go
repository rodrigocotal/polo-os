// Package worldinit is the first process of a world, and the small protocol
// polod speaks with it. This file and init.go are namespace mode, described
// below. vm.go is the first process of a world that is a virtual machine,
// frame.go the protocol's shape there, and host.go the launchers of the two
// host processes such a world has.
//
// polod starts its own binary again as "polod world-init" inside new user,
// mount, PID, UTS, IPC, network and cgroup namespaces. That process:
//
//  1. builds the world's view of the filesystem (/proc, /dev, /run) and
//     calls pivot_root, after which no host path can be named;
//  2. gives up everything a world must not have: the capability bounding set
//     is cut down, no_new_privs is set, new namespaces are forbidden;
//  3. stays as pid 1 and starts commands when polod asks, so that every
//     process of the world is created inside the world.
//
// Step 3 means the init is part of the world. Once commands run, polod
// treats what the init says as untrusted: it only carries the exit statuses
// of the world's own commands.
package worldinit

// Arg is the argument that makes polod act as a world init.
const Arg = "world-init"

// ControlFD is the descriptor the init inherits from polod: one end of a
// SOCK_SEQPACKET pair.
const ControlFD = 3

// MaxMessage bounds one message on the control socket.
const MaxMessage = 192 << 10

// Config is the first message polod sends.
type Config struct {
	// Root is the host path of the world's overlay mount.
	Root     string `json:"root"`
	Hostname string `json:"hostname"`
	// RunFiles are written under /run before any command starts. Keys are
	// paths relative to /run.
	RunFiles map[string]RunFile `json:"run_files,omitempty"`
}

// RunFile is one file the init creates under /run.
type RunFile struct {
	Content string `json:"content"`
	Mode    uint32 `json:"mode"`
}

// Request is a message from polod to the init.
type Request struct {
	Op string `json:"op"` // "config", "exec", "signal"

	Config *Config `json:"config,omitempty"`
	// Host is the configuration of one of the launchers in host.go.
	Host *HostConfig `json:"host,omitempty"`

	// exec: the standard streams arrive as three file descriptors with the
	// message.
	ID   uint64   `json:"id,omitempty"`
	Argv []string `json:"argv,omitempty"`
	Env  []string `json:"env,omitempty"`
	Dir  string   `json:"dir,omitempty"`

	// signal
	Signal int `json:"signal,omitempty"`
}

// Reply is a message from the init to polod.
type Reply struct {
	Op string `json:"op"` // "ready", "fatal", "started", "error", "exit"

	ID     uint64 `json:"id,omitempty"`
	Pid    int    `json:"pid,omitempty"`
	Code   int    `json:"code,omitempty"`
	Signal int    `json:"signal,omitempty"`
	Error  string `json:"error,omitempty"`
}

// KeepCaps is the capability set a world is left with. It is the usual
// container default without CAP_NET_RAW and CAP_MKNOD. In particular there
// is no CAP_SYS_ADMIN (no mounts, no namespaces), no CAP_NET_ADMIN, no
// CAP_SYS_PTRACE, no CAP_SYS_MODULE, no CAP_SYS_RAWIO, no CAP_SYS_TIME, no
// CAP_SYS_BOOT, no CAP_BPF and no CAP_SYS_RESOURCE.
var KeepCaps = []uint{
	0,  // CAP_CHOWN
	1,  // CAP_DAC_OVERRIDE
	3,  // CAP_FOWNER
	4,  // CAP_FSETID
	5,  // CAP_KILL
	6,  // CAP_SETGID
	7,  // CAP_SETUID
	8,  // CAP_SETPCAP
	10, // CAP_NET_BIND_SERVICE
	18, // CAP_SYS_CHROOT
	29, // CAP_AUDIT_WRITE
	31, // CAP_SETFCAP
}

// KeepMask is KeepCaps as a bit mask.
func KeepMask() uint64 {
	var m uint64
	for _, c := range KeepCaps {
		m |= 1 << c
	}
	return m
}
