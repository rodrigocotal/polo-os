package world

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"polo/internal/sysx"
)

// chain makes a chain of n nested directories called name under dir and
// returns a cursor at the bottom. No path is ever longer than one name.
func chain(t *testing.T, dir, name string, n int) *cursor {
	t.Helper()
	c, err := openCursor(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := syscall.Mkdirat(c.fd, name, 0o755); err != nil {
			t.Fatalf("mkdir at depth %d: %v", i, err)
		}
		if err := c.enter(name); err != nil {
			t.Fatalf("enter at depth %d: %v", i, err)
		}
	}
	return c
}

func mustHash(t *testing.T, dir string) string {
	t.Helper()
	h, _, err := hashTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// sample builds a small tree with one of everything.
func sample(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tree")
	for _, d := range []string{"a/b/c", "a/empty", "z"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, "a/file"), "one\n", 0o644)
	write(t, filepath.Join(dir, "a/b/c/deep"), "two\n", 0o600)
	write(t, filepath.Join(dir, "z/exec"), "#!/bin/sh\n", 0o755)
	if err := os.Symlink("../a/file", filepath.Join(dir, "z/link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/target", filepath.Join(dir, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "a/file"), filepath.Join(dir, "z/hard")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "a/file"), filepath.Join(dir, "a/b/third")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "a/pipe"), 0o640); err != nil {
		t.Fatal(err)
	}
	fixTimes(t, dir)
	return dir
}

// fixTimes gives everything in a tree, and the tree's top, the same time,
// so that two builds of the same tree are the same.
func fixTimes(t *testing.T, dir string) {
	t.Helper()
	at := syscall.Timespec{Sec: 1580608922, Nsec: 123456789}
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return sysx.Lutimes(p, at, at)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHashTreeSeesEveryKindOfChange(t *testing.T) {
	dir := sample(t)
	base := mustHash(t, dir)
	if again := mustHash(t, dir); again != base {
		t.Fatal("hashing the same tree twice gave two hashes")
	}
	changes := map[string]func(){
		"content":                 func() { write(t, filepath.Join(dir, "a/b/c/deep"), "TWO\n", 0o600) },
		"mode":                    func() { os.Chmod(filepath.Join(dir, "z/exec"), 0o700) },
		"a set-id bit":            func() { os.Chmod(filepath.Join(dir, "z/exec"), 0o755|os.ModeSetuid) },
		"a directory's mode":      func() { os.Chmod(filepath.Join(dir, "a/empty"), 0o700) },
		"modification time":       func() { os.Chtimes(filepath.Join(dir, "z/exec"), time.Unix(1, 0), time.Unix(1, 0)) },
		"a link's target":         func() { os.Remove(filepath.Join(dir, "z/link")); os.Symlink("../a/pipe", filepath.Join(dir, "z/link")) },
		"a new empty file":        func() { write(t, filepath.Join(dir, "a/empty/new"), "", 0o644) },
		"a new empty directory":   func() { os.Mkdir(filepath.Join(dir, "a/empty/dir"), 0o755) },
		"a removed file":          func() { os.Remove(filepath.Join(dir, "a/pipe")) },
		"a file became a fifo":    func() { os.Remove(filepath.Join(dir, "z/exec")); syscall.Mkfifo(filepath.Join(dir, "z/exec"), 0o755) },
		"a rename":                func() { os.Rename(filepath.Join(dir, "z/exec"), filepath.Join(dir, "z/exec2")) },
		"a move to another place": func() { os.Rename(filepath.Join(dir, "a/b/c/deep"), filepath.Join(dir, "a/b/deep")) },
	}
	for name, change := range changes {
		dir = sample(t)
		if got := mustHash(t, dir); got != base {
			t.Fatalf("two builds of the sample tree hash differently: is something in it not fixed?")
		}
		change()
		// Only the change itself is to count, not the times it touched on
		// the way; the one case that is about a time is left as it is.
		if name != "modification time" {
			fixTimes(t, dir)
		}
		if got := mustHash(t, dir); got == base {
			t.Errorf("the hash did not change after changing %s", name)
		}
	}

	// Nesting is part of the hash: a file in a directory, and the same file
	// beside that directory, are different trees.
	one, two := filepath.Join(t.TempDir(), "one"), filepath.Join(t.TempDir(), "two")
	for _, d := range []string{one, two} {
		if err := os.MkdirAll(filepath.Join(d, "dir"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(one, "dir/x"), "x", 0o644)
	write(t, filepath.Join(two, "x"), "x", 0o644)
	fixTimes(t, one)
	fixTimes(t, two)
	if mustHash(t, one) == mustHash(t, two) {
		t.Fatal("a file inside a directory and the same file beside it hash the same")
	}
}

func TestHashTreeCoversExtendedAttributes(t *testing.T) {
	dir := sample(t)
	file := filepath.Join(dir, "a/b/c/deep")
	if err := sysx.Lsetxattr(file, "user.probe", []byte("1")); err != nil {
		t.Skipf("this file system takes no user attributes: %v", err)
	}
	with := mustHash(t, dir)
	if err := sysx.Lsetxattr(file, "user.probe", []byte("2")); err != nil {
		t.Fatal(err)
	}
	if mustHash(t, dir) == with {
		t.Fatal("the hash did not change with the value of an extended attribute")
	}
	other := sample(t)
	if mustHash(t, other) == with {
		t.Fatal("the hash is the same with and without an extended attribute")
	}
}

func TestCopyTreeIsFaithful(t *testing.T) {
	src := sample(t)
	sysx.Lsetxattr(filepath.Join(src, "a/b/c/deep"), "user.probe", []byte("kept")) // where supported
	dst := filepath.Join(t.TempDir(), "copy")
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if a, b := mustHash(t, src), mustHash(t, dst); a != b {
		t.Fatalf("the copy hashes %s, the original %s", b, a)
	}
	// Hard links are links in the copy too, and to each other, not to the
	// original.
	var st, st2, st3, orig syscall.Stat_t
	syscall.Lstat(filepath.Join(dst, "a/file"), &st)
	syscall.Lstat(filepath.Join(dst, "z/hard"), &st2)
	syscall.Lstat(filepath.Join(dst, "a/b/third"), &st3)
	syscall.Lstat(filepath.Join(src, "a/file"), &orig)
	if st.Nlink != 3 || st.Ino != st2.Ino || st.Ino != st3.Ino || st.Ino == orig.Ino {
		t.Fatalf("hard links in the copy: nlink %d, inodes %d %d %d (original %d)", st.Nlink, st.Ino, st2.Ino, st3.Ino, orig.Ino)
	}
	// Nothing is left next to the copy.
	if _, err := os.Lstat(dst + linksSuffix); !os.IsNotExist(err) {
		t.Fatalf("the directory for hard links is still there: %v", err)
	}
	// The copy does not follow links: the dangling one is still a link.
	if target, err := os.Readlink(filepath.Join(dst, "dangling")); err != nil || target != "/nonexistent/target" {
		t.Fatalf("dangling link in the copy: %q %v", target, err)
	}
	if err := copyTree(src, dst); err == nil {
		t.Fatal("copying onto an existing directory succeeded")
	}
}

// A tree nested far deeper than a path can be long is hashed and copied
// like any other, in time that grows with its size and not with the square
// of its depth.
func TestDeepTrees(t *testing.T) {
	// Deeper than this process may have files open.
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	depth := 30000
	if limit.Cur < uint64(depth) {
		depth = int(limit.Cur) + 2000
	}
	base := t.TempDir()
	dir := filepath.Join(base, "deep")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The test's own cleanup uses os.RemoveAll, which cannot remove this.
	defer func() {
		for _, name := range []string{"deep", "copy"} {
			if err := removeTree(filepath.Join(base, name)); err != nil {
				t.Errorf("removing the deep tree: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(base, name)); !os.IsNotExist(err) {
				t.Errorf("%s is still there after removeTree: %v", name, err)
			}
		}
	}()
	bottom := chain(t, dir, "d", depth)
	if err := os.WriteFile(bottom.at("file"), []byte("at the bottom\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Back to the top, checking the way.
	for i := 0; i < depth; i++ {
		if err := bottom.leave(); err != nil {
			t.Fatalf("leave at step %d: %v", i, err)
		}
	}
	top, err := identityOf(bottom.fd)
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	syscall.Lstat(dir, &st)
	if top != (inodeKey{uint64(st.Dev), st.Ino}) {
		t.Fatal("going back up did not arrive at the top")
	}
	if err := bottom.leave(); err == nil {
		t.Fatal("a cursor went above where it started")
	}
	bottom.close()

	began := time.Now()
	hash, entries, err := hashTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	if entries != depth+2 {
		t.Fatalf("hashed %d entries, want %d", entries, depth+2)
	}
	if took := time.Since(began); took > 20*time.Second {
		t.Fatalf("hashing a %d-deep chain took %s", depth, took)
	}
	copyDir := filepath.Join(base, "copy")
	if err := copyTree(dir, copyDir); err != nil {
		t.Fatal(err)
	}
	if got := mustHash(t, copyDir); got != hash {
		t.Fatal("the copy of a deep tree hashes differently")
	}
	// The file at the bottom of the copy.
	c, err := openCursor(copyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	for i := 0; i < depth; i++ {
		if err := c.enter("d"); err != nil {
			t.Fatalf("copy, depth %d: %v", i, err)
		}
	}
	if data, err := os.ReadFile(c.at("file")); err != nil || string(data) != "at the bottom\n" {
		t.Fatalf("the file at the bottom of the copy: %q %v", data, err)
	}
	// And a change down there is seen from the top.
	if err := os.WriteFile(c.at("file"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if mustHash(t, copyDir) == hash {
		t.Fatal("a change at the bottom of a deep tree did not change the hash")
	}
	changes, err := compareLayers(copyDir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || !strings.HasSuffix(changes[0].path, "/d/file") || len(changes[0].path) != 2*depth+5 {
		t.Fatalf("comparing the deep trees found %d differences", len(changes))
	}
}

// Beyond the bounds a tree is refused, with an error that says why.
func TestTreesBeyondTheBounds(t *testing.T) {
	oldDepth, oldEntries := maxDepth, maxEntries
	defer func() { maxDepth, maxEntries = oldDepth, oldEntries }()

	dir := filepath.Join(t.TempDir(), "deep")
	os.Mkdir(dir, 0o755)
	chain(t, dir, "d", 50).close()
	maxDepth = 49
	// What cannot be read can still be removed.
	doomed := filepath.Join(t.TempDir(), "doomed")
	os.Mkdir(doomed, 0o755)
	chain(t, doomed, "d", 60).close()
	if err := removeTree(doomed); err != nil {
		t.Fatalf("removing a tree deeper than the bound: %v", err)
	}
	if _, err := os.Lstat(doomed); !os.IsNotExist(err) {
		t.Fatal("the tree deeper than the bound is still there")
	}
	if _, _, err := hashTree(dir); !errors.Is(err, ErrTreeTooBig) {
		t.Fatalf("hashing a tree deeper than the bound: %v", err)
	}
	if err := copyTree(dir, filepath.Join(t.TempDir(), "copy")); !errors.Is(err, ErrTreeTooBig) {
		t.Fatalf("copying a tree deeper than the bound: %v", err)
	}
	maxDepth = 50
	if _, _, err := hashTree(dir); err != nil {
		t.Fatalf("hashing a tree exactly at the bound: %v", err)
	}

	wide := filepath.Join(t.TempDir(), "wide")
	os.Mkdir(wide, 0o755)
	for i := 0; i < 30; i++ {
		write(t, filepath.Join(wide, fmt.Sprintf("f%02d", i)), "", 0o644)
	}
	maxEntries = 29
	if _, _, err := hashTree(wide); !errors.Is(err, ErrTreeTooBig) {
		t.Fatalf("hashing a directory with more entries than the bound: %v", err)
	}
	maxEntries = 30
	if _, _, err := hashTree(wide); err != nil {
		t.Fatalf("hashing a directory exactly at the bound: %v", err)
	}
}

// If a directory is moved while a walk is inside it, going back up would
// arrive somewhere else. The cursor notices and stops; it does not wander.
func TestCursorNoticesAMovedDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "top/a/b/c"), 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := openCursor(filepath.Join(dir, "top"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	for _, name := range []string{"a", "b", "c"} {
		if err := c.enter(name); err != nil {
			t.Fatal(err)
		}
	}
	// "c" is moved out of the tree altogether, beside "top".
	if err := os.Rename(filepath.Join(dir, "top/a/b/c"), filepath.Join(dir, "c")); err != nil {
		t.Fatal(err)
	}
	if err := c.leave(); err == nil {
		t.Fatal("the cursor went up from a directory that had been moved out of the tree")
	}
}

// A cursor does not enter a symbolic link, and refuses names that are not
// single entries.
func TestCursorDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside")
	os.MkdirAll(filepath.Join(outside, "secret"), 0o755)
	os.Mkdir(filepath.Join(dir, "tree"), 0o755)
	if err := os.Symlink(outside, filepath.Join(dir, "tree/link")); err != nil {
		t.Fatal(err)
	}
	c, err := openCursor(filepath.Join(dir, "tree"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.enter("link"); err == nil {
		t.Fatal("the cursor entered a symbolic link")
	}
	for _, name := range []string{"", ".", "..", "link/secret", "../outside"} {
		if err := c.enter(name); err == nil {
			t.Fatalf("the cursor entered %q", name)
		}
	}
	// A hash of the tree records the link, and nothing behind it.
	_, entries, err := hashTree(filepath.Join(dir, "tree"))
	if err != nil || entries != 2 {
		t.Fatalf("hash of a tree with a link out of it: %d entries, %v", entries, err)
	}
	// A copy copies the link, not what it points to.
	if err := copyTree(filepath.Join(dir, "tree"), filepath.Join(dir, "copy")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "copy/link")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link in the copy: %v %v", fi, err)
	}
}

func TestRemoveTree(t *testing.T) {
	base := t.TempDir()
	// A tree with one of everything, read-only directories included, and
	// more entries in one directory than are read at a time.
	dir := sample(t)
	many := filepath.Join(dir, "a/many")
	os.Mkdir(many, 0o755)
	for i := 0; i < 700; i++ {
		if i%7 == 0 {
			os.MkdirAll(filepath.Join(many, fmt.Sprintf("d%03d/sub", i)), 0o755)
			write(t, filepath.Join(many, fmt.Sprintf("d%03d/sub/f", i)), "x", 0o400)
		} else {
			write(t, filepath.Join(many, fmt.Sprintf("f%03d", i)), "x", 0o644)
		}
	}
	// Something beside the tree, and a link out of the tree to it, which
	// must both survive.
	keep := filepath.Join(base, "keep")
	os.Mkdir(keep, 0o755)
	write(t, filepath.Join(keep, "precious"), "still here", 0o644)
	if err := os.Symlink(keep, filepath.Join(dir, "a/escape")); err != nil {
		t.Fatal(err)
	}
	if err := removeTree(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("the tree is still there: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(keep, "precious")); err != nil || string(data) != "still here" {
		t.Fatalf("removing a tree followed a link out of it: %q %v", data, err)
	}
	// A single file, a link, and something that is not there.
	file := filepath.Join(base, "file")
	write(t, file, "x", 0o644)
	link := filepath.Join(base, "link")
	os.Symlink(keep, link)
	for _, p := range []string{file, link, filepath.Join(base, "missing"), filepath.Join(base, "no/such/parent")} {
		if err := removeTree(p); err != nil {
			t.Errorf("removeTree(%s): %v", p, err)
		}
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there", p)
		}
	}
	if _, err := os.Stat(filepath.Join(keep, "precious")); err != nil {
		t.Fatal("removing a link removed what it points to")
	}
	for _, bad := range []string{"/", ".", "..", "", "a/.."} {
		if err := removeTree(bad); err == nil {
			t.Errorf("removeTree(%q) was accepted", bad)
		}
	}
}
