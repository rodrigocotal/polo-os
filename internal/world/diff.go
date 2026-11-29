package world

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"polo/internal/sysx"
)

// Change kinds, as shown by "polo world diff".
const (
	Added    = "added"    // nothing was there before
	Modified = "modified" // the same kind of thing was there before
	Replaced = "replaced" // something else was there before, or a directory was emptied and refilled
	Deleted  = "deleted"  // something was there before and is gone
)

// Change is one difference between a world and the layers under it.
type Change struct {
	Path string `json:"path"` // absolute path inside the world
	Kind string `json:"kind"`
	// covers is set when the change stands for everything below Path as
	// well: a deletion, a replacement, or anything that is not a directory.
	covers bool
	isDir  bool
}

// copyRootAttrs gives dst the owner, mode and times of src. Both are
// directories.
func copyRootAttrs(src, dst string) error {
	var st syscall.Stat_t
	if err := syscall.Lstat(src, &st); err != nil {
		return err
	}
	if err := os.Lchown(dst, int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if err := syscall.Chmod(dst, st.Mode&0o7777); err != nil {
		return err
	}
	return sysx.Lutimes(dst, st.Atim, st.Mtim)
}

// Diff lists what a world's writable layer changes relative to the layers
// under it. For a fork that is everything the fork did since it was forked.
func (m *Manager) Diff(name string) ([]Change, error) {
	w, err := m.get(name)
	if err != nil {
		return nil, err
	}
	w.op.Lock()
	defer w.op.Unlock()
	release, err := w.quiesce()
	if err != nil {
		return nil, err
	}
	defer release()
	return w.diffLocked()
}

// diffLocked walks the writable layer and asks the kernel, through a
// read-only mount of the lower layers alone, what was there before. The
// world is quiesced by the caller.
func (w *World) diffLocked() ([]Change, error) {
	if err := w.mountLowerView(); err != nil {
		return nil, err
	}
	defer unmountAll(w.lowerViewDir())

	upper, err := openCursor(w.upperDir())
	if err != nil {
		return nil, err
	}
	defer upper.close()
	lower, err := openCursor(w.lowerViewDir())
	if err != nil {
		return nil, err
	}
	defer lower.close()

	var changes []Change
	walk := &treeWalk{a: upper, b: lower}
	walk.visit = func(tw *treeWalk, name string, ust, lst *syscall.Stat_t) (descent, error) {
		before := lst != nil
		utype := ust.Mode & syscall.S_IFMT
		var ltype uint32
		if before {
			ltype = lst.Mode & syscall.S_IFMT
		}
		switch {
		case isWhiteout(ust):
			if before {
				changes = append(changes, Change{Path: tw.path(name), Kind: Deleted, covers: true, isDir: ltype == syscall.S_IFDIR})
			}
			return skip, nil
		case utype == syscall.S_IFDIR:
			opaque := isOpaque(upper.at(name))
			switch {
			case !before:
				changes = append(changes, Change{Path: tw.path(name), Kind: Added, isDir: true})
			case ltype != syscall.S_IFDIR || opaque:
				changes = append(changes, Change{Path: tw.path(name), Kind: Replaced, covers: true, isDir: true})
			case ust.Mode != lst.Mode || ust.Uid != lst.Uid || ust.Gid != lst.Gid:
				changes = append(changes, Change{Path: tw.path(name), Kind: Modified, isDir: true})
			}
			if before && ltype == syscall.S_IFDIR {
				return intoBoth, nil
			}
			return intoA, nil
		default:
			kind := Added
			if before && utype == ltype {
				kind = Modified
			} else if before {
				kind = Replaced
			}
			changes = append(changes, Change{Path: tw.path(name), Kind: kind, covers: true})
			return skip, nil
		}
	}
	if err := walk.run(); err != nil {
		return nil, fmt.Errorf("diff: %w", err)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

// layerChange is one path whose entry differs between two copies of a
// writable layer.
type layerChange struct {
	path   string
	covers bool
}

// compareLayers lists the paths that differ between two writable layers of
// the same world: now and at a checkpoint. A plain directory that exists in
// both with the same owner and mode is not a difference; what is inside it
// may be.
func compareLayers(now, then string) ([]layerChange, error) {
	a, err := openCursor(now)
	if err != nil {
		return nil, err
	}
	defer a.close()
	b, err := openCursor(then)
	if err != nil {
		return nil, err
	}
	defer b.close()

	var out []layerChange
	walk := &treeWalk{a: a, b: b, union: true}
	walk.visit = func(tw *treeWalk, name string, ast, bst *syscall.Stat_t) (descent, error) {
		switch {
		case bst == nil:
			// Only in the layer as it is now. A plain directory is a
			// container (new, or copied up from below): the difference is
			// in what it holds. Anything else stands for itself.
			if ast.Mode&syscall.S_IFMT == syscall.S_IFDIR && !isOpaque(a.at(name)) {
				out = append(out, layerChange{tw.path(name), false})
				return intoA, nil
			}
			out = append(out, layerChange{tw.path(name), true})
			return skip, nil
		case ast == nil:
			// Only in the layer as it was: the world has since removed it,
			// or was rolled back past it. Everything below is affected.
			out = append(out, layerChange{tw.path(name), true})
			return skip, nil
		}
		aDir := ast.Mode&syscall.S_IFMT == syscall.S_IFDIR
		bDir := bst.Mode&syscall.S_IFMT == syscall.S_IFDIR
		if aDir && bDir {
			switch {
			case isOpaque(a.at(name)) != isOpaque(b.at(name)):
				out = append(out, layerChange{tw.path(name), true})
			case ast.Mode != bst.Mode || ast.Uid != bst.Uid || ast.Gid != bst.Gid:
				out = append(out, layerChange{tw.path(name), false})
			}
			return intoBoth, nil
		}
		same, err := sameEntry(a.at(name), b.at(name), ast, bst)
		if err != nil {
			return skip, err
		}
		if !same {
			out = append(out, layerChange{tw.path(name), true})
		}
		return skip, nil
	}
	if err := walk.run(); err != nil {
		return nil, fmt.Errorf("compare %s with %s: %w", now, then, err)
	}
	return out, nil
}

// sameEntry compares two entries that are not both directories.
func sameEntry(a, b string, ast, bst *syscall.Stat_t) (bool, error) {
	if ast.Mode != bst.Mode || ast.Uid != bst.Uid || ast.Gid != bst.Gid || ast.Rdev != bst.Rdev {
		return false, nil
	}
	switch ast.Mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		at, err := os.Readlink(a)
		if err != nil {
			return false, err
		}
		bt, err := os.Readlink(b)
		if err != nil {
			return false, err
		}
		return at == bt, nil
	case syscall.S_IFREG:
		if ast.Size != bst.Size {
			return false, nil
		}
		return sameContent(a, b)
	}
	return true, nil
}

func sameContent(a, b string) (bool, error) {
	fa, err := os.OpenFile(a, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	defer fa.Close()
	fb, err := os.OpenFile(b, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	defer fb.Close()
	bufA, bufB := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		na, errA := io.ReadFull(fa, bufA)
		nb, errB := io.ReadFull(fb, bufB)
		if na != nb || !bytes.Equal(bufA[:na], bufB[:nb]) {
			return false, nil
		}
		endA := errA == io.EOF || errA == io.ErrUnexpectedEOF
		endB := errB == io.EOF || errB == io.ErrUnexpectedEOF
		if endA && endB {
			return true, nil
		}
		if errA != nil && !endA {
			return false, errA
		}
		if errB != nil && !endB {
			return false, errB
		}
		if endA != endB {
			return false, nil
		}
	}
}

// under reports whether p is strictly below dir.
func under(p, dir string) bool {
	return strings.HasPrefix(p, dir+"/")
}

// conflicts returns the fork's changed paths that collide with something
// the parent changed since the fork point: the same path, a change of the
// parent somewhere under a path the fork deleted or replaced, or a change
// of the fork under a path the parent deleted or replaced.
func conflicts(fork []Change, parent []layerChange) []string {
	var out []string
	for _, f := range fork {
		hit := false
		for _, p := range parent {
			switch {
			case p.path == f.Path:
				// Both made the same directory, or both adjusted it: what
				// matters is inside, and that is checked path by path.
				hit = f.covers || p.covers
			case under(p.path, f.Path):
				hit = f.covers
			case under(f.Path, p.path):
				hit = p.covers
			}
			if hit {
				break
			}
		}
		if hit {
			out = append(out, f.Path)
		}
	}
	sort.Strings(out)
	return out
}

// ConflictError is returned by Merge when the parent changed the same paths
// as the fork. Nothing was applied.
type ConflictError struct {
	Fork, Parent string
	Paths        []string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("merge of %s into %s refused: %d conflicting paths: %s", e.Fork, e.Parent, len(e.Paths), strings.Join(e.Paths, ", "))
}

// MergeResult describes a finished merge.
type MergeResult struct {
	Fork    string   `json:"fork"`
	Parent  string   `json:"parent"`
	Applied int      `json:"applied"`
	Labels  []string `json:"labels"`
}

// Merge applies a fork's changes to its parent. If the parent changed any of
// the same paths since the fork point, nothing is applied and the
// conflicting paths are returned in a *ConflictError.
//
// The fork's taint labels are added to the parent's: the files the merge
// brings may contain whatever the fork read.
func (m *Manager) Merge(forkName string) (MergeResult, error) {
	f, err := m.get(forkName)
	if err != nil {
		return MergeResult{}, err
	}
	f.mu.Lock()
	parentName, forkPoint := f.meta.Parent, f.meta.ForkPoint
	f.mu.Unlock()
	if parentName == "" {
		return MergeResult{}, fmt.Errorf("world %s is not a fork", forkName)
	}
	p, err := m.get(parentName)
	if err != nil {
		return MergeResult{}, err
	}
	// Always parent before fork, so that two merges cannot deadlock.
	p.op.Lock()
	defer p.op.Unlock()
	f.op.Lock()
	defer f.op.Unlock()

	releaseP, err := p.quiesce()
	if err != nil {
		return MergeResult{}, err
	}
	defer releaseP()
	releaseF, err := f.quiesce()
	if err != nil {
		return MergeResult{}, err
	}
	defer releaseF()

	forkChanges, err := f.diffLocked()
	if err != nil {
		return MergeResult{}, err
	}
	snapshot := filepath.Join(p.checkpointDir(forkPoint), "upper")
	parentChanges, err := compareLayers(p.upperDir(), snapshot)
	if err != nil {
		return MergeResult{}, err
	}
	if paths := conflicts(forkChanges, parentChanges); len(paths) > 0 {
		// The record gets the first of them, shortened; the owner gets all.
		listed := make([]string, 0, 200)
		for _, p := range paths {
			if len(listed) == 200 {
				break
			}
			listed = append(listed, clipText(p, 500))
		}
		m.record("world.merge.refused", parentName, map[string]any{
			"fork": forkName, "conflicts": listed, "conflict_count": int64(len(paths)),
		})
		return MergeResult{}, &ConflictError{Fork: forkName, Parent: parentName, Paths: paths}
	}

	f.mu.Lock()
	forkLabels := append([]string{}, f.meta.Labels...)
	f.mu.Unlock()
	p.mu.Lock()
	labelsBefore := append([]string{}, p.meta.Labels...)
	p.mu.Unlock()
	labels := unionLabels(labelsBefore, forkLabels)

	// A copy of the parent's layer as it is now. If the merge fails or
	// polod stops in the middle, the parent is put back from it: see
	// recover.go. Nothing has changed yet.
	undoTmp := p.mergeUndoDir() + ".tmp"
	removeTree(undoTmp)
	removeTree(p.mergeUndoDir())
	if err := copyTree(p.upperDir(), undoTmp); err != nil {
		removeTree(undoTmp)
		return MergeResult{}, fmt.Errorf("merge of %s into %s: copying the parent's layer first: %w", forkName, parentName, err)
	}
	if err := os.Rename(undoTmp, p.mergeUndoDir()); err != nil {
		removeTree(undoTmp)
		return MergeResult{}, err
	}
	abandon := func(err error) (MergeResult, error) {
		// Given up before anything changed.
		removeTree(p.mergeUndoDir())
		p.clearPending()
		return MergeResult{}, err
	}
	if err := p.setPending(pendingNote{Op: "merge", Fork: forkName, LabelsBefore: labelsBefore}); err != nil {
		return abandon(err)
	}
	// The labels come first: whatever of the fork's files reaches the
	// parent, the parent already carries the fork's labels.
	if err := p.setLabels(labels); err != nil {
		p.setLabels(labelsBefore)
		return abandon(err)
	}
	if _, err := m.record("world.merge.begin", parentName, map[string]any{
		"fork": forkName, "fork_point": forkPoint, "changes": int64(len(forkChanges)), "labels": labels,
	}); err != nil {
		p.setLabels(labelsBefore)
		return abandon(err)
	}

	// Apply through the parent's mounted root, so that the overlay does the
	// bookkeeping, and through os.Root on both sides, so that no symbolic
	// link in either world can point a host-side write somewhere else.
	applyErr := func() error {
		src, err := os.OpenRoot(f.rootDir())
		if err != nil {
			return err
		}
		defer src.Close()
		dst, err := os.OpenRoot(p.rootDir())
		if err != nil {
			return err
		}
		defer dst.Close()
		return applyChanges(src, dst, forkChanges)
	}()
	if applyErr == nil {
		_, applyErr = m.record("world.merge", parentName, map[string]any{
			"fork": forkName, "fork_point": forkPoint, "applied": int64(len(forkChanges)), "labels": labels,
		})
	}
	if applyErr != nil {
		if undoErr := p.undoMerge(forkName, labelsBefore, applyErr.Error()); undoErr != nil {
			return MergeResult{}, fmt.Errorf("merge of %s into %s failed part-way (%v) and could not be undone: %w; polod will undo it when it next starts", forkName, parentName, applyErr, undoErr)
		}
		return MergeResult{}, fmt.Errorf("merge of %s into %s failed and was undone, %s is as it was before: %w", forkName, parentName, parentName, applyErr)
	}
	// Done and recorded. The note goes first: without it the copy is just
	// something to remove.
	if err := p.clearPending(); err != nil {
		return MergeResult{}, err
	}
	removeTree(p.mergeUndoDir())
	return MergeResult{Fork: forkName, Parent: parentName, Applied: len(forkChanges), Labels: labels}, nil
}

// undoMerge puts a parent back as it was before a merge that failed: its
// writable layer from the copy made first, and its labels. A running parent
// has to be stopped for that, since its root is mounted on the layer; it is
// started again afterwards. The caller holds p.op.
func (p *World) undoMerge(forkName string, labelsBefore []string, reason string) error {
	name := p.meta.Name
	wasRunning := p.run != nil
	if wasRunning {
		p.stopLocked("a merge of " + forkName + " failed and is undone")
	}
	unmountAll(p.rootDir())
	if err := p.swapUpper(p.mergeUndoDir()); err != nil {
		return err
	}
	if err := p.setLabels(labelsBefore); err != nil {
		return err
	}
	if _, err := p.m.record("world.merge.undone", name, map[string]any{
		"fork": forkName, "reason": clipText(reason, 300), "labels": labelsBefore, "processes_stopped": wasRunning,
	}); err != nil {
		return err
	}
	if err := p.clearPending(); err != nil {
		return err
	}
	if wasRunning {
		if err := p.startLocked(); err != nil {
			return fmt.Errorf("the files of %s are as before the merge, but it did not start again: %w", name, err)
		}
		p.m.record("world.start", name, map[string]any{"init_pid": int64(p.run.pid), "after_merge_undone": forkName})
		return nil
	}
	// A stopped parent had its root mounted for the merge by quiesce, whose
	// release will unmount it again.
	return p.mountRoot()
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// applyChanges replays a fork's changes onto the parent's root. Changes are
// sorted by path, so a directory comes before what is in it.
func applyChanges(src, dst *os.Root, changes []Change) error {
	type dirAttr struct {
		rel string
		st  *syscall.Stat_t
	}
	var dirs []dirAttr
	for _, c := range changes {
		rel := strings.TrimPrefix(c.Path, "/")
		if rel == "" {
			continue
		}
		if c.Kind == Deleted {
			if err := removeInRoot(dst, rel); err != nil {
				return err
			}
			continue
		}
		info, err := src.Lstat(rel)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s: no stat data", c.Path)
		}
		if c.Kind == Replaced || !c.isDir {
			if err := removeInRoot(dst, rel); err != nil {
				return err
			}
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			if err := dst.Mkdir(rel, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			dirs = append(dirs, dirAttr{rel, st})
		case syscall.S_IFREG:
			if err := copyRegular(src, dst, rel, st); err != nil {
				return err
			}
		case syscall.S_IFLNK:
			target, err := src.Readlink(rel)
			if err != nil {
				return err
			}
			if err := dst.Symlink(target, rel); err != nil {
				return err
			}
			if err := dst.Lchown(rel, int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		case syscall.S_IFIFO, syscall.S_IFSOCK:
			parent, err := dst.Open(path.Dir(rel))
			if err != nil {
				return err
			}
			err = sysx.Mknodat(int(parent.Fd()), path.Base(rel), st.Mode, 0)
			parent.Close()
			if err != nil {
				return err
			}
			if err := dst.Lchown(rel, int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		default:
			// Device nodes: a world cannot create them, so a fork has none
			// of its own to bring.
			return fmt.Errorf("%s: cannot merge a device node", c.Path)
		}
	}
	// Directory owners and modes last, deepest first.
	sort.Slice(dirs, func(i, j int) bool { return strings.Count(dirs[i].rel, "/") > strings.Count(dirs[j].rel, "/") })
	for _, d := range dirs {
		if err := dst.Lchown(d.rel, int(d.st.Uid), int(d.st.Gid)); err != nil {
			return err
		}
		if err := dst.Chmod(d.rel, modeOf(d.st)); err != nil {
			return err
		}
	}
	return nil
}

// removeInRoot removes the entry rel of a world's tree, with everything
// below it, however deep that is. The directory that holds the entry is
// found through the os.Root, so a symbolic link cannot lead out of the tree.
func removeInRoot(root *os.Root, rel string) error {
	dir, name := path.Split(rel)
	if dir == "" {
		dir = "."
	}
	parent, err := root.Open(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer parent.Close()
	fd, err := syscall.Openat(int(parent.Fd()), ".", dirFlags, 0)
	if err != nil {
		return err
	}
	c := &cursor{fd: fd}
	defer c.close()
	return removeAt(c, name)
}

func timeOf(ts syscall.Timespec) time.Time {
	return time.Unix(int64(ts.Sec), int64(ts.Nsec))
}

func modeOf(st *syscall.Stat_t) fs.FileMode {
	mode := fs.FileMode(st.Mode & 0o777)
	if st.Mode&syscall.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if st.Mode&syscall.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if st.Mode&syscall.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

func copyRegular(src, dst *os.Root, rel string, st *syscall.Stat_t) error {
	in, err := src.Open(rel)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := dst.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Chown(int(st.Uid), int(st.Gid)); err != nil {
		out.Close()
		return err
	}
	if err := out.Chmod(modeOf(st)); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return dst.Chtimes(rel, timeOf(st.Atim), timeOf(st.Mtim))
}
