package world

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"polo/internal/sysx"
)

// Replacing a world's writable layer, and what happens if polod stops in
// the middle.
//
// A rollback replaces the layer with a copy of a checkpoint. A merge writes
// a fork's changes into it. Both take several steps, and polod can fail or
// be killed between any two of them. Three things make that safe:
//
//   - Before the first step that changes the world, polod leaves a note in
//     the world's directory (pending.json). The note is removed after the
//     last step. A polod that starts and finds a note knows the operation
//     did not finish, and puts the world into a state it can vouch for.
//   - A layer is put in place by exchanging two names in one step, so the
//     world never lacks its layer.
//   - Labels only ever err on the side of more: while the files are in
//     between, the world carries the labels of both states.
//
// For a merge the note comes with a full copy of the parent's layer as it
// was (merge.undo). A merge that fails, or is interrupted, is undone from
// that copy: the parent is as it was before, files and labels.

// pendingNote says what was being done to a world's writable layer.
type pendingNote struct {
	Op string `json:"op"` // "rollback" or "merge"
	// Checkpoint is the checkpoint a rollback was going to.
	Checkpoint string `json:"checkpoint,omitempty"`
	// Fork is the fork a merge was bringing in.
	Fork string `json:"fork,omitempty"`
	// LabelsBefore are the world's labels when the operation began.
	LabelsBefore []string `json:"labels_before"`
	Started      string   `json:"started"`
}

func (w *World) pendingPath() string  { return filepath.Join(w.dir(), "pending.json") }
func (w *World) mergeUndoDir() string { return filepath.Join(w.dir(), "merge.undo") }
func (w *World) restoreDir() string   { return w.upperDir() + ".restore" }
func (w *World) strayNames() []string {
	return []string{
		"upper.restore", "upper.restore" + linksSuffix, "upper.discard",
		"merge.undo.tmp", "merge.undo.tmp" + linksSuffix,
	}
}

// setPending leaves the note. It is on disk when this returns.
func (w *World) setPending(note pendingNote) error {
	note.Started = time.Now().UTC().Format(time.RFC3339)
	if note.LabelsBefore == nil {
		note.LabelsBefore = []string{}
	}
	data, err := json.MarshalIndent(note, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(w.pendingPath(), append(data, '\n'), 0o600)
}

func (w *World) clearPending() error {
	err := os.Remove(w.pendingPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// swapUpper puts the tree at replacement in place of the world's writable
// layer, in one step, and removes the layer that was there. The world's root
// must not be mounted.
func (w *World) swapUpper(replacement string) error {
	if err := sysx.Exchange(w.upperDir(), replacement); err != nil {
		return fmt.Errorf("exchange %s: %w", replacement, err)
	}
	// replacement now names the old layer.
	if err := removeTree(replacement); err != nil {
		w.m.opts.Log.Printf("world %s: the replaced layer could not be removed: %v", w.meta.Name, err)
	}
	// The overlay's work directory belongs to the layer it worked for.
	if err := removeTree(w.workDir()); err != nil {
		return err
	}
	return os.Mkdir(w.workDir(), 0o700)
}

// setLabels replaces the world's labels and saves them.
func (w *World) setLabels(labels []string) error {
	out := append([]string{}, labels...)
	sort.Strings(out)
	w.mu.Lock()
	w.meta.Labels = out
	w.mu.Unlock()
	return w.saveMeta()
}

// unionLabels returns the labels in any of the sets, sorted.
func unionLabels(sets ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, set := range sets {
		for _, l := range set {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	sort.Strings(out)
	return out
}

// recoverWorld is run for every world when polod starts, before anything
// else touches it. No world is running then.
func (m *Manager) recoverWorld(w *World) error {
	name := w.meta.Name
	data, err := os.ReadFile(w.pendingPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
		// Nothing was in progress. Copies without a note belong to an
		// operation that finished, or never got as far as changing
		// anything.
		return w.removeStrays(true)
	case err != nil:
		return err
	}
	var note pendingNote
	if err := json.Unmarshal(data, &note); err != nil {
		return fmt.Errorf("world %s: unreadable %s: %w", name, w.pendingPath(), err)
	}

	switch note.Op {
	case "merge":
		// The copy of the layer from before the merge is there (it is made
		// before the note is written). Put it back.
		if _, err := os.Lstat(w.mergeUndoDir()); err != nil {
			return fmt.Errorf("world %s: a merge of %s was interrupted and the copy to undo it from is missing: %w", name, note.Fork, err)
		}
		if err := w.swapUpper(w.mergeUndoDir()); err != nil {
			return fmt.Errorf("world %s: undoing the interrupted merge of %s: %w", name, note.Fork, err)
		}
		if err := w.setLabels(note.LabelsBefore); err != nil {
			return err
		}
		reason := "polod stopped during the merge"
		if _, err := m.record("world.merge.undone", name, map[string]any{"fork": note.Fork, "reason": reason, "labels": note.LabelsBefore}); err != nil {
			return err
		}
		m.alert(name, "merge_undone", fmt.Sprintf("a merge of %s into %s was interrupted (%s) and has been undone; %s is as it was before, and the merge can be run again", note.Fork, name, reason, name))

	case "rollback":
		// The files are either still the later ones or already the
		// checkpoint's; both are whole. Which, polod does not know, so the
		// world keeps the labels of both, and the owner is told to run the
		// rollback again.
		var cpLabels []string
		if cp, ok := w.findCheckpoint(note.Checkpoint); ok {
			cpLabels = cp.Labels
		}
		w.mu.Lock()
		current := append([]string{}, w.meta.Labels...)
		w.mu.Unlock()
		labels := unionLabels(current, note.LabelsBefore, cpLabels)
		if err := w.setLabels(labels); err != nil {
			return err
		}
		if _, err := m.record("world.rollback.interrupted", name, map[string]any{"checkpoint": note.Checkpoint, "labels": labels}); err != nil {
			return err
		}
		m.alert(name, "rollback_interrupted", fmt.Sprintf("a rollback of %s to %s was interrupted when polod stopped; its files are whole but may be from before or after, and outside effects may be only partly undone: run \"polo world rollback %s %s\" again", name, note.Checkpoint, name, note.Checkpoint))

	default:
		return fmt.Errorf("world %s: %s names an unknown operation %q", name, w.pendingPath(), note.Op)
	}

	if err := w.removeStrays(true); err != nil {
		return err
	}
	return w.clearPending()
}

// removeStrays removes the copies an unfinished operation may have left in
// the world's directory. withUndo also removes the copy a merge is undone
// from, which is only right when no merge is pending.
func (w *World) removeStrays(withUndo bool) error {
	names := w.strayNames()
	if withUndo {
		names = append(names, "merge.undo")
	}
	for _, n := range names {
		p := filepath.Join(w.dir(), n)
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		w.m.opts.Log.Printf("world %s: removing %s, left by an operation that did not finish", w.meta.Name, n)
		if err := removeTree(p); err != nil {
			return err
		}
	}
	// A work directory may be missing if polod stopped right after putting
	// a layer in place.
	if err := os.Mkdir(w.workDir(), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// alert tells the owner something through polod, if polod listens.
func (m *Manager) alert(world, kind, reason string) {
	m.opts.Log.Printf("world %s: %s", world, reason)
	if m.opts.Alert != nil {
		m.opts.Alert(world, kind, reason)
	}
}
