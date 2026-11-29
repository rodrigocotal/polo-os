package world

import (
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
