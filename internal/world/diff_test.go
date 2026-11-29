package world

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConflicts(t *testing.T) {
	file := func(path, kind string) Change { return Change{Path: path, Kind: kind, covers: true} }
	dir := func(path, kind string) Change {
		return Change{Path: path, Kind: kind, isDir: true, covers: kind == Replaced || kind == Deleted}
	}
	cases := []struct {
		name   string
		fork   []Change
		parent []layerChange
		want   string
	}{
		{"nothing in common", []Change{file("/a/x", Added)}, []layerChange{{"/b/y", true}}, ""},
		{"same file", []Change{file("/a/x", Modified)}, []layerChange{{"/a/x", true}}, "/a/x"},
		{"same new directory, different files inside",
			[]Change{dir("/new", Added), file("/new/f", Added)},
			[]layerChange{{"/new", false}, {"/new/g", true}}, ""},
		{"same new directory, same file inside",
			[]Change{dir("/new", Added), file("/new/f", Added)},
			[]layerChange{{"/new", false}, {"/new/f", true}}, "/new/f"},
		{"fork deletes a directory the parent wrote into",
			[]Change{dir("/logs", Deleted)}, []layerChange{{"/logs", false}, {"/logs/today", true}}, "/logs"},
		{"fork replaces a directory the parent wrote into",
			[]Change{dir("/conf", Replaced), file("/conf/new", Added)}, []layerChange{{"/conf/old", true}}, "/conf"},
		{"parent deleted a directory the fork wrote into",
			[]Change{file("/data/sub/new", Added)}, []layerChange{{"/data", true}}, "/data/sub/new"},
		{"parent only adjusted a directory the fork wrote into",
			[]Change{file("/data/new", Added)}, []layerChange{{"/data", false}}, ""},
		{"a name that only shares a prefix is not below",
			[]Change{dir("/app", Deleted)}, []layerChange{{"/application/x", true}}, ""},
		{"several", []Change{file("/a", Modified), file("/b", Modified), file("/c", Modified)},
			[]layerChange{{"/c", true}, {"/a", true}}, "/a,/c"},
	}
	for _, c := range cases {
		if got := strings.Join(conflicts(c.fork, c.parent), ","); got != c.want {
			t.Errorf("%s: conflicts = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNamesAndReferences(t *testing.T) {
	for _, ok := range []string{"home", "a", "home-f1", "x9-y", "0abc"} {
		if !ValidName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "Home", "-x", "a/b", "a.b", "a b", "a:b", "a,b", strings.Repeat("a", 33), "..", "ä"} {
		if ValidName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"c1", "c42"} {
		if !validCheckpointID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "c", "1", "c-1", "c1/..", "d1", "c1a"} {
		if validCheckpointID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A merge writes into the parent's tree from the host. A symbolic link in
// the parent's tree must never carry such a write, or a removal, to a path
// outside it.
func TestApplyChangesStaysInsideTheParent(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	fork := filepath.Join(base, "fork")
	parent := filepath.Join(base, "parent")
	for _, d := range []string{outside, filepath.Join(outside, "sub"), filepath.Join(fork, "abs"), filepath.Join(fork, "rel"), filepath.Join(fork, "deep", "er"), parent} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(outside, "victim"), "untouched")
	put(filepath.Join(outside, "sub", "victim"), "untouched")
	for _, d := range []string{"abs", "rel", "deep/er"} {
		put(filepath.Join(fork, d, "victim"), "overwritten")
		put(filepath.Join(fork, d, "planted"), "planted")
	}
	// In the parent the same names are links that lead out of the tree: by
	// an absolute path, by a relative one, and one level further down.
	if err := os.Symlink(outside, filepath.Join(parent, "abs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(parent, "rel")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../outside/sub", filepath.Join(parent, "deep", "er")); err != nil {
		t.Fatal(err)
	}

	src, err := os.OpenRoot(fork)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	intact := func(when string) {
		t.Helper()
		for _, p := range []string{"victim", "sub/victim"} {
			if data, err := os.ReadFile(filepath.Join(outside, p)); err != nil || string(data) != "untouched" {
				t.Fatalf("%s: the file outside the tree is %q (%v)", when, data, err)
			}
		}
		for _, p := range []string{"planted", "sub/planted"} {
			if _, err := os.Lstat(filepath.Join(outside, p)); err == nil {
				t.Fatalf("%s: a file was created outside the tree", when)
			}
		}
	}
	for _, dir := range []string{"abs", "rel", "deep/er"} {
		for _, kind := range []string{Modified, Added, Replaced, Deleted} {
			for _, name := range []string{"victim", "planted"} {
				change := []Change{{Path: "/" + dir + "/" + name, Kind: kind, covers: true}}
				if err := applyChanges(src, dst, change); err == nil {
					t.Errorf("a change of kind %s to /%s/%s, below a link out of the tree, was applied", kind, dir, name)
				}
				intact(kind + " /" + dir + "/" + name)
			}
		}
		// The same for removal on its own, which a merge uses before it
		// writes.
		if err := removeInRoot(dst, dir+"/victim"); err == nil {
			t.Errorf("removeInRoot went through the link at /%s", dir)
		}
		intact("removeInRoot /" + dir + "/victim")
	}

	// Control: the same changes in a directory that is a directory are
	// applied, and replacing a link itself removes the link, not its target.
	if err := os.MkdirAll(filepath.Join(fork, "plain"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(filepath.Join(fork, "plain", "file"), "merged")
	if err := os.Mkdir(filepath.Join(parent, "plain"), 0o755); err != nil {
		t.Fatal(err)
	}
	changes := []Change{
		{Path: "/abs", Kind: Replaced, covers: true, isDir: true},
		{Path: "/abs/planted", Kind: Added, covers: true},
		{Path: "/abs/victim", Kind: Added, covers: true},
		{Path: "/plain/file", Kind: Added, covers: true},
	}
	if err := applyChanges(src, dst, changes); err != nil {
		t.Fatalf("control: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(parent, "plain", "file")); err != nil || string(data) != "merged" {
		t.Fatalf("control: the merged file reads %q (%v)", data, err)
	}
	if fi, err := os.Lstat(filepath.Join(parent, "abs")); err != nil || !fi.IsDir() {
		t.Fatalf("control: the replaced link is %v (%v), want a directory", fi, err)
	}
	if data, err := os.ReadFile(filepath.Join(parent, "abs", "victim")); err != nil || string(data) != "overwritten" {
		t.Fatalf("control: the file in the directory that replaced the link reads %q (%v)", data, err)
	}
	intact("replacing the link by a directory")
}
