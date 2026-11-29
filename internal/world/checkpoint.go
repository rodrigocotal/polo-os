package world

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// quiesce makes sure nothing writes to a world's files: a running world is
// frozen, a stopped one has its root mounted so that it can be read. The
// returned function undoes it. The caller holds w.op.
func (w *World) quiesce() (release func(), err error) {
	if w.run != nil {
		cgroup := w.run.cgroup
		if err := freezeCgroup(cgroup, true); err != nil {
			freezeCgroup(cgroup, false)
			return nil, fmt.Errorf("freeze world %s: %w", w.meta.Name, err)
		}
		return func() { freezeCgroup(cgroup, false) }, nil
	}
	if err := w.mountRoot(); err != nil {
		return nil, err
	}
	return func() { unmountAll(w.rootDir()) }, nil
}

// TreeHash returns the hash of a world's whole file tree as it is now.
func (m *Manager) TreeHash(name string) (string, int, error) {
	w, err := m.get(name)
	if err != nil {
		return "", 0, err
	}
	w.op.Lock()
	defer w.op.Unlock()
	release, err := w.quiesce()
	if err != nil {
		return "", 0, err
	}
	defer release()
	return hashTree(w.rootDir())
}

// Checkpoint freezes a copy of a world's writable layer. The world keeps
// running; its processes are paused only while the copy is made. Process
// memory is not part of a checkpoint.
func (m *Manager) Checkpoint(name, note, by string) (Checkpoint, error) {
	w, err := m.get(name)
	if err != nil {
		return Checkpoint{}, err
	}
	w.op.Lock()
	defer w.op.Unlock()
	return w.checkpointLocked(note, by)
}

// MaxCheckpoints bounds how many checkpoints one world keeps. A checkpoint
// is a full copy of the writable layer, and the agent may ask for them.
const MaxCheckpoints = 64

func (w *World) checkpointLocked(note, by string) (Checkpoint, error) {
	if len(note) > 200 {
		note = note[:200]
	}
	if len(w.meta.Checkpoints) >= MaxCheckpoints {
		return Checkpoint{}, fmt.Errorf("world %s already has %d checkpoints", w.meta.Name, MaxCheckpoints)
	}
	release, err := w.quiesce()
	if err != nil {
		return Checkpoint{}, err
	}
	defer release()

	id := fmt.Sprintf("c%d", w.meta.NextCP+1)
	dir := w.checkpointDir(id)
	if err := removeTree(dir); err != nil {
		return Checkpoint{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Checkpoint{}, err
	}
	tmp := filepath.Join(dir, "upper.tmp")
	if err := copyTree(w.upperDir(), tmp); err != nil {
		removeTree(dir)
		return Checkpoint{}, fmt.Errorf("checkpoint %s of %s: %w", id, w.meta.Name, err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "upper")); err != nil {
		removeTree(dir)
		return Checkpoint{}, err
	}
	hash, entries, err := hashTree(w.rootDir())
	if err != nil {
		removeTree(dir)
		return Checkpoint{}, fmt.Errorf("hash %s: %w", w.meta.Name, err)
	}

	w.mu.Lock()
	labels := append([]string{}, w.meta.Labels...)
	w.mu.Unlock()
	seq, err := w.m.record("world.checkpoint", w.meta.Name, map[string]any{
		"checkpoint": id, "note": note, "by": by, "tree_hash": hash, "entries": int64(entries), "labels": labels,
	})
	if err != nil {
		removeTree(dir)
		return Checkpoint{}, err
	}
	cp := Checkpoint{ID: id, Time: time.Now().UTC(), Note: note, By: by, RecordSeq: seq, TreeHash: hash, Labels: labels}
	w.mu.Lock()
	w.meta.NextCP++
	w.meta.Checkpoints = append(w.meta.Checkpoints, cp)
	w.mu.Unlock()
	if err := w.saveMeta(); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

func (w *World) findCheckpoint(id string) (Checkpoint, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, cp := range w.meta.Checkpoints {
		if cp.ID == id {
			return cp, true
		}
	}
	return Checkpoint{}, false
}

// RollbackResult describes a finished rollback.
type RollbackResult struct {
	World              string   `json:"world"`
	Checkpoint         string   `json:"checkpoint"`
	CheckpointTreeHash string   `json:"checkpoint_tree_hash"`
	TreeHash           string   `json:"tree_hash"`
	Match              bool     `json:"tree_hash_matches"`
	ProcessesStopped   bool     `json:"processes_stopped"`
	Restarted          bool     `json:"restarted"`
	LabelsBefore       []string `json:"labels_before"`
	LabelsAfter        []string `json:"labels_after"`
	RecordSeq          int64    `json:"record_seq"`
}

// Rollback restores a world's files to a checkpoint.
//
// The world is stopped first, because its processes hold state from after
// the checkpoint and process memory is not checkpointed. The writable layer
// is replaced by a copy of the snapshot, and the world's labels by the ones
// stored with the checkpoint. If the world was running it is started again.
//
// between, if not nil, runs while the world is stopped and its files are
// restored. polod uses it to undo outside effects; what it returns is added
// to the record entry of the rollback.
func (m *Manager) Rollback(name, checkpoint string, between func(cp Checkpoint) (map[string]any, error)) (RollbackResult, error) {
	w, err := m.get(name)
	if err != nil {
		return RollbackResult{}, err
	}
	w.op.Lock()
	defer w.op.Unlock()

	cp, ok := w.findCheckpoint(checkpoint)
	if !ok {
		return RollbackResult{}, fmt.Errorf("world %s has no checkpoint %q", name, checkpoint)
	}
	snapshot := filepath.Join(w.checkpointDir(cp.ID), "upper")
	if st, err := os.Stat(snapshot); err != nil || !st.IsDir() {
		return RollbackResult{}, fmt.Errorf("checkpoint %s of %s has no snapshot", cp.ID, name)
	}

	res := RollbackResult{World: name, Checkpoint: cp.ID, CheckpointTreeHash: cp.TreeHash}
	wasRunning := w.run != nil
	if wasRunning {
		w.stopLocked("rollback to " + cp.ID)
		res.ProcessesStopped = true
	}
	unmountAll(w.rootDir())

	// Build the restored layer next to the live one. Nothing has changed
	// yet: a failure here leaves the world as it was.
	restored := w.restoreDir()
	removeTree(restored)
	if err := copyTree(snapshot, restored); err != nil {
		removeTree(restored)
		return res, fmt.Errorf("restore %s of %s: %w", cp.ID, name, err)
	}

	// From here on the world changes. The note tells a polod that starts
	// after this one stopped in the middle; see recover.go.
	w.mu.Lock()
	res.LabelsBefore = append([]string{}, w.meta.Labels...)
	w.mu.Unlock()
	res.LabelsAfter = append([]string{}, cp.Labels...)
	if err := w.setPending(pendingNote{Op: "rollback", Checkpoint: cp.ID, LabelsBefore: res.LabelsBefore}); err != nil {
		removeTree(restored)
		return res, err
	}
	// While the files are in between, the world has the labels of both
	// states.
	if err := w.setLabels(unionLabels(res.LabelsBefore, cp.Labels)); err != nil {
		return res, err
	}
	if err := w.swapUpper(restored); err != nil {
		return res, err
	}
	if err := w.setLabels(cp.Labels); err != nil {
		return res, err
	}

	var extra map[string]any
	var betweenErr error
	if between != nil {
		extra, betweenErr = between(cp)
	}

	if err := w.mountRoot(); err != nil {
		return res, err
	}
	hash, _, err := hashTree(w.rootDir())
	if err != nil {
		return res, err
	}
	res.TreeHash = hash
	res.Match = hash == cp.TreeHash

	payload := map[string]any{
		"checkpoint":           cp.ID,
		"checkpoint_tree_hash": cp.TreeHash,
		"tree_hash":            hash,
		"tree_hash_matches":    res.Match,
		"processes_stopped":    res.ProcessesStopped,
		"labels_before":        res.LabelsBefore,
		"labels_after":         res.LabelsAfter,
	}
	for k, v := range extra {
		payload[k] = v
	}
	seq, err := m.record("world.rollback", name, payload)
	if err != nil {
		return res, err
	}
	res.RecordSeq = seq
	// The rollback is done and recorded.
	if err := w.clearPending(); err != nil {
		return res, err
	}

	if wasRunning {
		if err := w.startLocked(); err != nil {
			return res, fmt.Errorf("files are restored but world %s did not start again: %w", name, err)
		}
		res.Restarted = true
		m.record("world.start", name, map[string]any{"init_pid": int64(w.run.pid), "after_rollback": cp.ID})
	} else {
		unmountAll(w.rootDir())
	}
	if !res.Match {
		return res, fmt.Errorf("after rollback the tree hash of %s is %s, at checkpoint %s it was %s", name, hash, cp.ID, cp.TreeHash)
	}
	return res, betweenErr
}

// Fork creates a new, stopped world on the parent's layers at a checkpoint.
// With an empty checkpoint the parent is checkpointed now. The fork's
// writable layer starts empty; its changes are invisible to the parent.
func (m *Manager) Fork(parent, name, checkpoint, kind, task string) (Info, error) {
	if kind != KindFork && kind != KindQuarantine {
		return Info{}, fmt.Errorf("bad fork kind %q", kind)
	}
	p, err := m.get(parent)
	if err != nil {
		return Info{}, err
	}
	p.op.Lock()
	defer p.op.Unlock()

	m.mu.Lock()
	if name == "" {
		for i := 1; ; i++ {
			candidate := fmt.Sprintf("%s-f%d", parent, i)
			if _, taken := m.worlds[candidate]; !taken {
				name = candidate
				break
			}
		}
	}
	_, exists := m.worlds[name]
	m.mu.Unlock()
	if !ValidName(name) {
		return Info{}, fmt.Errorf("%q is not a valid world name", name)
	}
	if exists {
		return Info{}, fmt.Errorf("world %s already exists", name)
	}

	var cp Checkpoint
	if checkpoint == "" {
		if cp, err = p.checkpointLocked("fork point of "+name, "fork"); err != nil {
			return Info{}, err
		}
	} else {
		var ok bool
		if cp, ok = p.findCheckpoint(checkpoint); !ok {
			return Info{}, fmt.Errorf("world %s has no checkpoint %q", parent, checkpoint)
		}
	}

	p.mu.Lock()
	lowers := append([]string{"snap:" + parent + "/" + cp.ID}, p.meta.Lowers...)
	p.mu.Unlock()
	if len(lowers) > 12 {
		return Info{}, errors.New("this world is forked too deeply")
	}
	f := &World{m: m, meta: Meta{
		Name:      name,
		Kind:      kind,
		Parent:    parent,
		ForkPoint: cp.ID,
		Created:   time.Now().UTC(),
		Lowers:    lowers,
		// A fork inherits the labels its files had at the fork point.
		Labels: append([]string{}, cp.Labels...),
		Task:   task,
		TaskID: "fork-" + name,
	}}
	if err := f.makeDirs(); err != nil {
		removeTree(f.dir())
		return Info{}, err
	}
	// The root directory of the fork looks like the parent's did.
	if err := copyRootAttrs(filepath.Join(p.checkpointDir(cp.ID), "upper"), f.upperDir()); err != nil {
		removeTree(f.dir())
		return Info{}, err
	}
	if _, err := m.record("world.fork", name, map[string]any{
		"parent": parent, "checkpoint": cp.ID, "kind": kind, "labels": f.meta.Labels,
	}); err != nil {
		removeTree(f.dir())
		return Info{}, err
	}
	if err := f.saveMeta(); err != nil {
		removeTree(f.dir())
		return Info{}, err
	}
	m.mu.Lock()
	m.worlds[name] = f
	m.mu.Unlock()
	return f.info(nil), nil
}
