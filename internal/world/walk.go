package world

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"polo/internal/sysx"
)

// Reading file trees that a world built.
//
// A world decides what its tree looks like, and polod reads that tree to
// hash it, copy it and compare it. So the tree is hostile input: it may be
// nested deeper than any path can be long, and deeper than a call stack or
// a table of open files can hold. The walks here are built so that none of
// that matters:
//
//   - A directory is opened relative to the one above it, never by a path
//     from the top, so no path grows with the depth and every step costs
//     the same.
//   - Only one directory is open at a time. Going back up opens "..", and
//     the result is checked against what was noted on the way down.
//   - The walk is a loop with its own stack, not a recursion.
//   - Nothing follows a symbolic link.
//
// The trees are read while nothing can change them: the world is frozen or
// stopped, or the tree is a snapshot only polod can reach.
//
// What a walk keeps in memory grows with the depth of the tree and with the
// size of its largest directory. Both are bounded (maxDepth, maxEntries): a
// tree beyond them is refused with an error that says so, and polod stays
// well. Such a world can no longer be checkpointed; its earlier checkpoints
// remain. That is the same kind of limit as a full disk: a world can use up
// what it is given, see docs/THREAT_MODEL.md.

// Variables, so that tests can reach the bounds with small trees.
var (
	// maxDepth is how deep a tree may be nested for polod to read it.
	maxDepth = 100_000
	// maxEntries is how many entries one directory may have.
	maxEntries = 1_000_000
)

// ErrTreeTooBig is returned for a tree beyond maxDepth or maxEntries.
var ErrTreeTooBig = errors.New("the file tree is beyond what polod reads")

// cursor is a position in a directory tree: one open directory, and the
// identities of the directories that were passed on the way to it.
type cursor struct {
	fd    int
	above []inodeKey
}

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC

// openCursor opens a cursor at dir, a path polod itself chose.
func openCursor(dir string) (*cursor, error) {
	fd, err := syscall.Open(dir, dirFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	return &cursor{fd: fd}, nil
}

func (c *cursor) close() {
	if c.fd >= 0 {
		syscall.Close(c.fd)
		c.fd = -1
	}
}

// at returns a path for the entry name of the directory the cursor is in.
// The path is short whatever the depth, and it is resolved from the open
// directory, so it cannot be redirected by anything above it. System calls
// that do not follow a final symbolic link do not follow one here either.
func (c *cursor) at(name string) string {
	return "/proc/self/fd/" + strconv.Itoa(c.fd) + "/" + name
}

func identityOf(fd int) (inodeKey, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return inodeKey{}, err
	}
	return inodeKey{uint64(st.Dev), st.Ino}, nil
}

// plainName reports whether name is a single directory entry.
func plainName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "/")
}

// enter moves the cursor into the sub-directory name. A symbolic link is
// not followed.
func (c *cursor) enter(name string) error {
	if !plainName(name) {
		return fmt.Errorf("walk: %q is not a directory entry", name)
	}
	here, err := identityOf(c.fd)
	if err != nil {
		return err
	}
	fd, err := syscall.Openat(c.fd, name, dirFlags|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open directory %q: %w", clipName(name), err)
	}
	syscall.Close(c.fd)
	c.fd = fd
	c.above = append(c.above, here)
	return nil
}

// leave moves the cursor back to the directory it entered from.
func (c *cursor) leave() error {
	if len(c.above) == 0 {
		return errors.New("walk: nothing to go back to")
	}
	fd, err := syscall.Openat(c.fd, "..", dirFlags|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("walk: going back up: %w", err)
	}
	got, err := identityOf(fd)
	if err != nil || got != c.above[len(c.above)-1] {
		syscall.Close(fd)
		return errors.New("walk: the tree changed while it was being read")
	}
	syscall.Close(c.fd)
	c.fd = fd
	c.above = c.above[:len(c.above)-1]
	return nil
}

// names lists the directory the cursor is in.
func (c *cursor) names() ([]string, error) {
	fd, err := syscall.Openat(c.fd, ".", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "directory")
	defer f.Close()
	var names []string
	for {
		more, err := f.Readdirnames(4096)
		names = append(names, more...)
		if len(names) > maxEntries {
			return nil, fmt.Errorf("%w: a directory has more than %d entries", ErrTreeTooBig, maxEntries)
		}
		if errors.Is(err, io.EOF) || (err == nil && len(more) == 0) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func clipName(name string) string {
	if len(name) > 60 {
		return name[:60] + "…"
	}
	return name
}

// descent says what a walk does with an entry after it was visited.
type descent int

const (
	skip     descent = iota // do not go into it
	intoA                   // go into it in the first tree only
	intoBoth                // go into it in both trees
)

// treeWalk walks one tree, or two trees side by side.
type treeWalk struct {
	a, b *cursor // b is nil for a walk of one tree
	// union makes a walk of two trees visit the names of both. Without it
	// only the names in the first tree are visited.
	union bool
	// visit is called for every entry, with the cursors at the directory
	// that holds it. ast or bst is nil where a tree has no such entry.
	visit func(w *treeWalk, name string, ast, bst *syscall.Stat_t) (descent, error)
	// leave, if set, is called after everything in a directory was
	// visited, with the cursors back at the directory that holds it.
	leave func(w *treeWalk, name string, ast *syscall.Stat_t) error

	frames []walkFrame
	// bGone counts the directories on the way down that the second tree
	// does not have. Below them it has nothing.
	bGone int
}

type walkFrame struct {
	name  string
	ast   syscall.Stat_t
	withB bool
	names []string
	next  int
}

// bHere reports whether the second tree has the directory the walk is in.
func (w *treeWalk) bHere() bool { return w.b != nil && w.bGone == 0 }

// path returns the absolute path, inside the tree, of the entry name in the
// directory the walk is in. It is as long as the tree is deep; it is for
// reporting only.
func (w *treeWalk) path(name string) string {
	var b strings.Builder
	for _, f := range w.frames[1:] {
		b.WriteByte('/')
		b.WriteString(f.name)
	}
	b.WriteByte('/')
	b.WriteString(name)
	return b.String()
}

// depth is how many directories the walk is below its start.
func (w *treeWalk) depth() int { return len(w.frames) - 1 }

// list returns the names to visit in the directory the walk is in, sorted.
func (w *treeWalk) list() ([]string, error) {
	names, err := w.a.names()
	if err != nil {
		return nil, err
	}
	if w.union && w.bHere() {
		more, err := w.b.names()
		if err != nil {
			return nil, err
		}
		names = append(names, more...)
	}
	sort.Strings(names)
	out := names[:0]
	for i, n := range names {
		if i == 0 || n != names[i-1] {
			out = append(out, n)
		}
	}
	return out, nil
}

func lstatAt(c *cursor, name string, st *syscall.Stat_t) (bool, error) {
	err := syscall.Lstat(c.at(name), st)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ENOTDIR):
		return false, nil
	}
	return false, fmt.Errorf("lstat %q: %w", clipName(name), err)
}

// run walks the tree, or trees, from where the cursors are. Entries are
// visited in byte order of their names, a directory before what is in it.
func (w *treeWalk) run() error {
	names, err := w.list()
	if err != nil {
		return err
	}
	w.frames = append(w.frames[:0], walkFrame{withB: w.b != nil, names: names})
	w.bGone = 0
	for len(w.frames) > 0 {
		top := &w.frames[len(w.frames)-1]
		if top.next == len(top.names) {
			// Everything in this directory has been visited.
			done := *top
			w.frames = w.frames[:len(w.frames)-1]
			if len(w.frames) == 0 {
				break
			}
			if err := w.a.leave(); err != nil {
				return err
			}
			if done.withB {
				if err := w.b.leave(); err != nil {
					return err
				}
			} else if w.b != nil {
				w.bGone--
			}
			if w.leave != nil {
				if err := w.leave(w, done.name, &done.ast); err != nil {
					return err
				}
			}
			continue
		}
		name := top.names[top.next]
		top.next++
		if !plainName(name) {
			return fmt.Errorf("walk: %q is not a directory entry", name)
		}

		var ast, bst syscall.Stat_t
		var ap, bp *syscall.Stat_t
		if ok, err := lstatAt(w.a, name, &ast); err != nil {
			return err
		} else if ok {
			ap = &ast
		}
		if w.bHere() {
			if ok, err := lstatAt(w.b, name, &bst); err != nil {
				return err
			} else if ok {
				bp = &bst
			}
		}
		if ap == nil && bp == nil {
			continue
		}
		how, err := w.visit(w, name, ap, bp)
		if err != nil {
			return err
		}
		if how == skip {
			continue
		}
		if ap == nil || ast.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return fmt.Errorf("walk: %q is not a directory to go into", clipName(name))
		}
		withB := how == intoBoth
		if withB && (bp == nil || bst.Mode&syscall.S_IFMT != syscall.S_IFDIR) {
			return fmt.Errorf("walk: %q is not a directory in both trees", clipName(name))
		}
		if len(w.frames) > maxDepth {
			return fmt.Errorf("%w: it is nested more than %d directories deep", ErrTreeTooBig, maxDepth)
		}
		if err := w.a.enter(name); err != nil {
			return err
		}
		if withB {
			if err := w.b.enter(name); err != nil {
				return err
			}
		} else if w.b != nil {
			w.bGone++
		}
		names, err := w.list()
		if err != nil {
			return err
		}
		w.frames = append(w.frames, walkFrame{name: name, ast: ast, withB: withB, names: names})
	}
	return nil
}

// removeTree removes path and, if it is a directory, everything in it. It
// is what os.RemoveAll is, for trees a world built: it keeps one directory
// open however deep the tree is, where os.RemoveAll keeps one per level and
// fails on a tree deeper than the limit on open files. A tree can always be
// removed, also one beyond the bounds that reading has.
//
// The directory that holds path is one polod made. A path that does not
// exist is not an error.
func removeTree(path string) error {
	dir, name := filepath.Split(filepath.Clean(path))
	if dir == "" {
		dir = "."
	}
	if !plainName(name) {
		return fmt.Errorf("remove %s: not something to remove", path)
	}
	c, err := openCursor(dir)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	defer c.close()
	if err := removeAt(c, name); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// removeAt removes the entry name of the directory the cursor is in, with
// everything below it. The cursor ends where it started.
func removeAt(c *cursor, name string) error {
	if !plainName(name) {
		return fmt.Errorf("%q is not a directory entry", name)
	}
	start := len(c.above)
	// Try the entry as a file and as an empty directory first.
	done, err := unlinkEntry(c, name)
	if err != nil || done {
		return err
	}
	if err := c.enter(name); err != nil {
		return err
	}
	for {
		batch, err := firstNames(c, 256)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			// Empty. Go up; the directory itself goes when its parent's
			// entries are tried again, or below if it is the one asked for.
			if err := c.leave(); err != nil {
				return err
			}
			if len(c.above) == start {
				done, err := unlinkEntry(c, name)
				if err != nil {
					return err
				}
				if !done {
					return errors.New("the tree is being written to while it is removed")
				}
				return nil
			}
			continue
		}
		for _, child := range batch {
			if !plainName(child) {
				return fmt.Errorf("%q is not a directory entry", child)
			}
			done, err := unlinkEntry(c, child)
			if err != nil {
				return err
			}
			if !done {
				// A directory that is not empty: go in. What is left of
				// this batch is read again on the way back.
				if err := c.enter(child); err != nil {
					return err
				}
				break
			}
		}
	}
}

// unlinkEntry removes one entry if it is anything but a directory with
// something in it. It reports whether the entry is gone.
func unlinkEntry(c *cursor, name string) (bool, error) {
	err := sysx.Unlinkat(c.fd, name, 0)
	if err == nil || errors.Is(err, syscall.ENOENT) {
		return true, nil
	}
	// A directory: EISDIR, or EPERM from some file systems.
	if !errors.Is(err, syscall.EISDIR) && !errors.Is(err, syscall.EPERM) {
		return false, fmt.Errorf("unlink %q: %w", clipName(name), err)
	}
	err = sysx.Unlinkat(c.fd, name, sysx.AtRemoveDir)
	switch {
	case err == nil, errors.Is(err, syscall.ENOENT):
		return true, nil
	case errors.Is(err, syscall.ENOTEMPTY), errors.Is(err, syscall.EEXIST):
		return false, nil
	case errors.Is(err, syscall.ENOTDIR):
		// Not a directory after all, and the plain unlink was refused.
		return false, fmt.Errorf("unlink %q: operation not permitted", clipName(name))
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return false, fmt.Errorf("rmdir %q: %w", clipName(name), err)
	}
	return false, fmt.Errorf("rmdir %q: %w", clipName(name), err)
}

// firstNames reads up to n names from the directory the cursor is in.
func firstNames(c *cursor, n int) ([]string, error) {
	fd, err := syscall.Openat(c.fd, ".", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "directory")
	defer f.Close()
	names, err := f.Readdirnames(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return names, nil
}
