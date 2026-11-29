// Package world is the world manager: it creates worlds from the pinned
// Ubuntu base, runs commands in them, and checkpoints, rolls back, forks,
// diffs, merges and discards them.
//
// This file holds the manager and the bookkeeping. layers.go is the storage
// (overlay mounts, snapshots, tree hashes), runtime.go is namespace mode
// (starting a world and running commands in it), microvm.go is microVM mode
// (the same, with the world a virtual machine), checkpoint.go and diff.go
// are the operations on top. The storage and the operations are the same in
// both modes.
//
// Namespace mode shares the host kernel. It is a development boundary; the
// production boundary is a microVM per world, which is microVM mode.
package world

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"polo/internal/record"
)

const (
	// IDBase is the host id that id 0 inside a world maps to, and IDCount is
	// the size of the mapped range. All worlds share the range; see
	// docs/THREAT_MODEL.md.
	IDBase  = 2_000_000
	IDCount = 65536

	// GateHost is the name of the gatekeeper inside a world and GateIP the
	// address it resolves to. The address is on the world's loopback
	// interface; the sockets behind it are polod's.
	GateHost  = "gate.polo.internal"
	GateIP    = "10.77.0.1"
	APIPort   = 80
	ProxyPort = 3128
)

// World kinds.
const (
	KindHome       = "home"       // created by the owner; long-lived
	KindFork       = "fork"       // a disposable copy of another world
	KindQuarantine = "quarantine" // a fork with no surrogates and a read-only policy
)

// Recorder is the part of the record the manager writes to.
type Recorder interface {
	Append(typ, world string, payload any) (record.Entry, error)
}

// Network is implemented by the gatekeeper. The manager creates a world's
// two listening sockets inside the world's network namespace and hands them
// over; they are the world's only way out.
type Network interface {
	// WorldUp is called when a world has started. The listeners identify
	// the world: whatever arrives on them came from that world.
	WorldUp(world string, api, proxy net.Listener) error
	// WorldDown is called when a world stops. It closes the listeners.
	WorldDown(world string)
}

// Options configure a Manager.
type Options struct {
	// Dir is where worlds are kept (<state>/worlds).
	Dir string
	// LayerDir is where generated layers are kept (<state>/layers).
	LayerDir string
	// BaseDir is the unpacked, id-shifted base image.
	BaseDir string
	// SystemFiles are the files of the system layer that sits on top of the
	// base in every world: the gate's CA certificate, /etc/hosts and so on.
	SystemFiles map[string]SystemFile
	// CgroupName names polod's subtree in the cgroup v2 hierarchy.
	CgroupName string
	// Exe is the polod binary, re-executed as the world init.
	Exe string
	// Record receives world events.
	Record Recorder
	// Network receives a world's listeners. It may be nil.
	Network Network
	// Env returns extra environment variables for commands in a world,
	// such as the world's surrogate tokens. It may be nil.
	Env func(world string) []string
	// RunFiles returns files to place under /run in a world at start. It
	// may be nil.
	RunFiles func(world string) map[string]RunFile
	Log      *log.Logger
	// Isolation is IsolationNamespace (the default) or IsolationMicroVM,
	// and VM is what the second needs.
	Isolation string
	VM        *MicroVM
	// Alert tells the owner about something that needs their attention. It
	// may be nil.
	Alert func(world, kind, reason string)
}

// RunFile is a file placed under /run when a world starts.
type RunFile struct {
	Content string
	Mode    uint32
}

// Checkpoint is a frozen copy of a world's writable layer.
type Checkpoint struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	Note string    `json:"note,omitempty"`
	// By says who asked: "owner", "agent", or "fork" for the implicit
	// checkpoint a fork is made from.
	By string `json:"by"`
	// RecordSeq is the position of the checkpoint in the record. Effects
	// with a higher sequence number were made after it.
	RecordSeq int64 `json:"record_seq"`
	// TreeHash is the hash of the world's whole file tree at the checkpoint.
	TreeHash string `json:"tree_hash"`
	// Labels are the world's taint labels at the checkpoint.
	Labels []string `json:"labels"`
}

// Meta is what is persisted about a world.
type Meta struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Parent    string    `json:"parent,omitempty"`
	ForkPoint string    `json:"fork_point,omitempty"` // checkpoint of the parent
	Created   time.Time `json:"created"`
	// Lowers are the read-only layers under the writable one, top first.
	// "base" is the Ubuntu base, "sys" the system layer, and
	// "snap:<world>/<checkpoint>" a checkpoint of another world.
	Lowers      []string     `json:"lowers"`
	Checkpoints []Checkpoint `json:"checkpoints"`
	NextCP      int          `json:"next_checkpoint"`
	// Labels are the world's taint labels (see the gatekeeper).
	Labels []string `json:"labels"`
	// Task names what a fork was created to do. It ends when the world does.
	Task string `json:"task,omitempty"`
	// TaskID identifies the world's current task; empty means none. Grants
	// with scope "task" end when it changes. A fork's task is its whole
	// life.
	TaskID string `json:"task_id,omitempty"`
}

// Info is a snapshot of a world for callers.
type Info struct {
	Meta
	Running bool     `json:"running"`
	InitPid int      `json:"init_pid,omitempty"`
	Forks   []string `json:"forks,omitempty"`
}

// World is one world known to the manager.
type World struct {
	m *Manager

	// op serialises the operations that change a world as a whole: start,
	// stop, checkpoint, rollback, fork, merge, discard.
	op sync.Mutex

	// mu guards meta and run.
	mu   sync.Mutex
	meta Meta
	run  *running
}

// Manager owns all worlds.
type Manager struct {
	opts   Options
	cgroup string // polod's directory in the cgroup v2 hierarchy
	sysDir string // the current system layer

	mu     sync.Mutex
	worlds map[string]*World
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidName reports whether s can name a world.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ErrNotFound is returned for a world that does not exist.
var ErrNotFound = errors.New("no such world")

// NewManager prepares the storage, removes what a previous polod left
// behind, and loads the worlds on disk. All worlds start out stopped.
func NewManager(opts Options) (*Manager, error) {
	if opts.Log == nil {
		opts.Log = log.New(os.Stderr, "", log.LstdFlags)
	}
	for _, p := range []string{opts.Dir, opts.LayerDir, opts.BaseDir} {
		if strings.ContainsAny(p, ",:") {
			return nil, fmt.Errorf("path %q contains ',' or ':', which overlayfs mount options cannot carry", p)
		}
	}
	for _, dir := range []string{opts.Dir, opts.LayerDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	m := &Manager{opts: opts, worlds: map[string]*World{}}

	var err error
	if m.sysDir, err = buildSystemLayer(opts.LayerDir, opts.SystemFiles); err != nil {
		return nil, fmt.Errorf("system layer: %w", err)
	}
	if m.cgroup, err = prepareCgroup(opts.CgroupName); err != nil {
		return nil, fmt.Errorf("cgroup: %w", err)
	}

	entries, err := os.ReadDir(opts.Dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !ValidName(e.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(opts.Dir, e.Name(), "meta.json"))
		if err != nil {
			opts.Log.Printf("world %s: no metadata, ignored: %v", e.Name(), err)
			continue
		}
		var meta Meta
		if err := json.Unmarshal(data, &meta); err != nil || meta.Name != e.Name() {
			return nil, fmt.Errorf("world %s: bad metadata: %v", e.Name(), err)
		}
		w := &World{m: m, meta: meta}
		// A mount left by a polod that did not shut down cleanly.
		unmountAll(w.rootDir())
		unmountAll(w.lowerViewDir())
		unmountTree(w.vmDir())
		// And whatever it was in the middle of.
		if err := m.recoverWorld(w); err != nil {
			return nil, err
		}
		m.worlds[meta.Name] = w
	}
	return m, nil
}

func (w *World) dir() string          { return filepath.Join(w.m.opts.Dir, w.meta.Name) }
func (w *World) upperDir() string     { return filepath.Join(w.dir(), "upper") }
func (w *World) workDir() string      { return filepath.Join(w.dir(), "work") }
func (w *World) rootDir() string      { return filepath.Join(w.dir(), "root") }
func (w *World) lowerViewDir() string { return filepath.Join(w.dir(), "lowerview") }
func (w *World) checkpointDir(id string) string {
	return filepath.Join(w.dir(), "checkpoints", id)
}

func (w *World) saveMeta() error {
	w.mu.Lock()
	data, err := json.MarshalIndent(w.meta, "", "  ")
	w.mu.Unlock()
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(w.dir(), "meta.json"), append(data, '\n'), 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) get(name string) (*World, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.worlds[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return w, nil
}

func (m *Manager) record(typ, world string, payload map[string]any) (int64, error) {
	if m.opts.Record == nil {
		return 0, nil
	}
	e, err := m.opts.Record.Append(typ, world, payload)
	return e.Seq, err
}

// Create makes a new, stopped home world on the base image.
func (m *Manager) Create(name string) (Info, error) {
	if !ValidName(name) {
		return Info{}, fmt.Errorf("%q is not a valid world name (lower-case letters, digits and '-', at most 32 characters)", name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.worlds[name]; ok {
		return Info{}, fmt.Errorf("world %s already exists", name)
	}
	w := &World{m: m, meta: Meta{
		Name:    name,
		Kind:    KindHome,
		Created: time.Now().UTC(),
		Lowers:  []string{"sys", "base"},
		Labels:  []string{},
	}}
	if err := w.makeDirs(); err != nil {
		return Info{}, err
	}
	if _, err := m.record("world.create", name, map[string]any{"kind": KindHome, "lowers": w.meta.Lowers}); err != nil {
		removeTree(w.dir())
		return Info{}, err
	}
	if err := w.saveMeta(); err != nil {
		removeTree(w.dir())
		return Info{}, err
	}
	m.worlds[name] = w
	return w.info(nil), nil
}

// makeDirs creates the directories of a new world. The writable layer's
// root belongs to world root, like the base image's.
func (w *World) makeDirs() error {
	for _, dir := range []string{w.dir(), w.workDir(), w.rootDir(), w.lowerViewDir(), filepath.Join(w.dir(), "checkpoints")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if err := os.Mkdir(w.upperDir(), 0o755); err != nil {
		return err
	}
	return os.Lchown(w.upperDir(), IDBase, IDBase)
}

func (w *World) info(forks []string) Info {
	w.mu.Lock()
	defer w.mu.Unlock()
	info := Info{Meta: w.meta, Forks: forks}
	info.Checkpoints = append([]Checkpoint(nil), w.meta.Checkpoints...)
	info.Labels = append([]string{}, w.meta.Labels...)
	info.Lowers = append([]string(nil), w.meta.Lowers...)
	if w.run != nil {
		info.Running = true
		info.InitPid = w.run.pid
	}
	return info
}

func (m *Manager) forksOf(name string) []string {
	var out []string
	for _, w := range m.worlds {
		w.mu.Lock()
		if w.meta.Parent == name {
			out = append(out, w.meta.Name)
		}
		w.mu.Unlock()
	}
	sort.Strings(out)
	return out
}

// Get returns a snapshot of one world.
func (m *Manager) Get(name string) (Info, error) {
	w, err := m.get(name)
	if err != nil {
		return Info{}, err
	}
	m.mu.Lock()
	forks := m.forksOf(name)
	m.mu.Unlock()
	return w.info(forks), nil
}

// List returns all worlds, sorted by name.
func (m *Manager) List() []Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Info, 0, len(m.worlds))
	for name, w := range m.worlds {
		out = append(out, w.info(m.forksOf(name)))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Root returns the world a world descends from: itself, or for a fork the
// first ancestor that is not a fork. The owner's policy for that world
// governs the fork too.
func (m *Manager) Root(name string) (string, error) {
	for depth := 0; depth < 64; depth++ {
		w, err := m.get(name)
		if err != nil {
			return "", err
		}
		w.mu.Lock()
		parent := w.meta.Parent
		w.mu.Unlock()
		if parent == "" {
			return name, nil
		}
		name = parent
	}
	return "", errors.New("fork chain too deep")
}

// Exists reports whether a world exists.
func (m *Manager) Exists(name string) bool {
	_, err := m.get(name)
	return err == nil
}

// Discard stops a world and deletes it. A world that still has forks is not
// discarded, because the forks stand on its checkpoints.
func (m *Manager) Discard(name string) error {
	w, err := m.get(name)
	if err != nil {
		return err
	}
	w.op.Lock()
	defer w.op.Unlock()

	m.mu.Lock()
	forks := m.forksOf(name)
	m.mu.Unlock()
	if len(forks) > 0 {
		return fmt.Errorf("world %s has forks (%s); discard them first", name, strings.Join(forks, ", "))
	}
	if w.run != nil {
		w.stopLocked("discard")
	}
	unmountAll(w.rootDir())
	unmountAll(w.lowerViewDir())
	if _, err := m.record("world.discard", name, map[string]any{"kind": w.meta.Kind, "parent": w.meta.Parent}); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.worlds, name)
	m.mu.Unlock()
	// The tree holds whatever the world wrote: it is removed without
	// following a symbolic link, and whatever its shape.
	return removeTree(w.dir())
}

// Shutdown stops every running world. polod calls it before it exits.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	worlds := make([]*World, 0, len(m.worlds))
	for _, w := range m.worlds {
		worlds = append(worlds, w)
	}
	m.mu.Unlock()
	for _, w := range worlds {
		w.op.Lock()
		if w.run != nil {
			w.stopLocked("polod is stopping")
		}
		unmountAll(w.rootDir())
		w.op.Unlock()
	}
	removeCgroup(m.cgroup)
}

// Labels returns a world's taint labels.
func (m *Manager) Labels(name string) ([]string, error) {
	w, err := m.get(name)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string{}, w.meta.Labels...), nil
}

// AddLabel adds a taint label to a world and reports whether it was new.
// Labels are only ever removed by a rollback.
func (m *Manager) AddLabel(name, label string) (bool, error) {
	w, err := m.get(name)
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	for _, l := range w.meta.Labels {
		if l == label {
			w.mu.Unlock()
			return false, nil
		}
	}
	w.meta.Labels = append(w.meta.Labels, label)
	sort.Strings(w.meta.Labels)
	w.mu.Unlock()
	return true, w.saveMeta()
}

// Task returns a world's current task and whether the world exists.
func (m *Manager) Task(name string) (string, bool) {
	w, err := m.get(name)
	if err != nil {
		return "", false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.meta.TaskID, true
}

// SetTask starts a task in a world, or with an empty id ends the current
// one. Grants that were given for the previous task stop working.
func (m *Manager) SetTask(name, id string) error {
	if id != "" && !ValidName(id) {
		return fmt.Errorf("%q is not a valid task name (lower-case letters, digits and '-')", id)
	}
	w, err := m.get(name)
	if err != nil {
		return err
	}
	w.mu.Lock()
	previous := w.meta.TaskID
	w.meta.TaskID = id
	w.mu.Unlock()
	if _, err := m.record("world.task", name, map[string]any{"task": id, "previous": previous}); err != nil {
		return err
	}
	return w.saveMeta()
}
