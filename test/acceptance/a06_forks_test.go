package acceptance

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// A6 Forks. Fork changes are invisible to the parent until merge. Discard
// leaves the parent unchanged. A conflicting merge is refused with the paths
// listed.

type diffEntry struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

type forkInfo struct {
	Name       string `json:"name"`
	Parent     string `json:"parent"`
	Checkpoint string `json:"checkpoint"`
}

func diffOf(t *testing.T, entries []diffEntry) string {
	t.Helper()
	var out []string
	for _, e := range entries {
		out = append(out, e.Kind+" "+e.Path)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestA06_Forks_ChangesInvisibleUntilMerge(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	wsh(t, d, "home", `
set -e
mkdir -p /srv/data/keep /srv/data/drop
echo original > /srv/data/keep/a.txt
echo original > /srv/data/keep/b.txt
echo original > /srv/data/drop/c.txt
`)
	var fork forkInfo
	ownerJSON(t, d, &fork, "world", "fork", "home", "--name", "trial")
	if fork.Name != "trial" || fork.Parent != "home" || fork.Checkpoint == "" {
		t.Fatalf("fork returned %+v", fork)
	}
	polo(t, d, "world", "start", "trial")

	// The fork starts as a copy of the parent.
	if got := wsh(t, d, "trial", "cat /srv/data/keep/a.txt /srv/data/drop/c.txt"); got != "original\noriginal\n" {
		t.Fatalf("the fork does not start with the parent's files: %q", got)
	}

	// Change the fork: add, modify, delete, replace a directory, touch a base file.
	wsh(t, d, "trial", `
set -e
echo "changed in fork" > /srv/data/keep/a.txt
echo "new in fork" > /srv/data/keep/new.txt
rm -rf /srv/data/drop
mkdir -p /srv/data/tree/sub && echo leaf > /srv/data/tree/sub/leaf.txt
ln -s keep/a.txt /srv/data/link
echo "fork was here" >> /etc/issue
rm /etc/legal
`)
	// And change the parent somewhere else, after the fork.
	wsh(t, d, "home", "echo parent-only > /srv/data/parent.txt")

	// Nothing of the fork is visible in the parent, and the other way round.
	parentView := wsh(t, d, "home", "cat /srv/data/keep/a.txt; ls /srv/data/keep; ls /srv/data; cat /srv/data/drop/c.txt; tail -n1 /etc/issue; test -e /etc/legal && echo legal-present")
	wantParent := "original\na.txt\nb.txt\ndrop\nkeep\nparent.txt\noriginal\n"
	if !strings.HasPrefix(parentView, wantParent) || strings.Contains(parentView, "fork was here") || !strings.Contains(parentView, "legal-present") {
		t.Fatalf("fork changes leaked into the parent before merge:\n%s", parentView)
	}
	if res := wexec(t, d, "trial", "test -e /srv/data/parent.txt"); res.Code == 0 {
		t.Fatal("a parent change made after the fork is visible in the fork")
	}
	parentBefore, _ := treeHash(t, d, "home")

	// The diff lists exactly what the fork changed.
	var diff struct {
		Changes []diffEntry `json:"changes"`
	}
	ownerJSON(t, d, &diff, "world", "diff", "trial")
	gotDiff := diffOf(t, diff.Changes)
	wantDiff := strings.Join([]string{
		"added /srv/data/keep/new.txt",
		"added /srv/data/link",
		"added /srv/data/tree",
		"added /srv/data/tree/sub",
		"added /srv/data/tree/sub/leaf.txt",
		"deleted /etc/legal",
		"deleted /srv/data/drop",
		"modified /etc/issue",
		"modified /srv/data/keep/a.txt",
	}, "\n")
	if gotDiff != wantDiff {
		t.Fatalf("diff of the fork:\n%s\nwant:\n%s", gotDiff, wantDiff)
	}
	if again, _ := treeHash(t, d, "home"); again != parentBefore {
		t.Fatal("computing the diff changed the parent")
	}

	// Merge: now the parent has the fork's changes, and keeps its own.
	var merged struct {
		Applied int `json:"applied"`
	}
	ownerJSON(t, d, &merged, "world", "merge", "trial")
	if merged.Applied != len(diff.Changes) {
		t.Errorf("merge applied %d changes, the diff had %d", merged.Applied, len(diff.Changes))
	}
	after := wsh(t, d, "home", `
cat /srv/data/keep/a.txt /srv/data/keep/new.txt /srv/data/keep/b.txt /srv/data/tree/sub/leaf.txt /srv/data/parent.txt
readlink /srv/data/link
test ! -e /srv/data/drop && echo drop-gone
test ! -e /etc/legal && echo legal-gone
tail -n1 /etc/issue`)
	want := "changed in fork\nnew in fork\noriginal\nleaf\nparent-only\nkeep/a.txt\ndrop-gone\nlegal-gone\nfork was here\n"
	if after != want {
		t.Fatalf("parent after merge:\n%s\nwant:\n%s", after, want)
	}
	if n := len(findEntries(t, d, "world.merge", "home")); n != 1 {
		t.Errorf("the record has %d world.merge entries for home, want 1", n)
	}
	t.Logf("evidence: before merge the parent saw none of the fork's %d changes (and the fork none of the parent's); the diff listed them; after merge the parent has all of them and kept its own file", len(diff.Changes))
}

func TestA06_Forks_DiscardLeavesParentUnchanged(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	wsh(t, d, "home", "mkdir -p /srv/data && echo original > /srv/data/a.txt")
	before, entries := treeHash(t, d, "home")
	var daemonBefore struct {
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &daemonBefore, "world", "hash", "home")

	var fork forkInfo
	ownerJSON(t, d, &fork, "world", "fork", "home", "--name", "scratch")
	polo(t, d, "world", "start", "scratch")
	wsh(t, d, "scratch", "echo ruined > /srv/data/a.txt; rm -rf /etc /usr/share; dd if=/dev/zero of=/root/big bs=1M count=8 status=none; mkdir -p /a/b/c/d")
	if got, _ := treeHash(t, d, "home"); got != before {
		t.Fatal("changes in the fork changed the parent")
	}

	polo(t, d, "world", "discard", "scratch")
	var list struct {
		Worlds []struct {
			Name string `json:"name"`
		} `json:"worlds"`
	}
	ownerJSON(t, d, &list, "world", "list")
	for _, w := range list.Worlds {
		if w.Name == "scratch" {
			t.Fatal("the discarded fork is still listed")
		}
	}
	if res := d.Owner("world", "exec", "scratch", "--", "true"); res.Code == 0 {
		t.Fatal("a discarded fork still runs commands")
	}

	after, _ := treeHash(t, d, "home")
	var daemonAfter struct {
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &daemonAfter, "world", "hash", "home")
	if after != before || daemonAfter.TreeHash != daemonBefore.TreeHash {
		t.Fatalf("the parent changed across fork and discard: in-world %s -> %s, polod %s -> %s", before, after, daemonBefore.TreeHash, daemonAfter.TreeHash)
	}
	if got := wsh(t, d, "home", "cat /srv/data/a.txt"); got != "original\n" {
		t.Fatalf("parent file after discard: %q", got)
	}
	if n := len(findEntries(t, d, "world.discard", "scratch")); n != 1 {
		t.Errorf("the record has %d world.discard entries for the fork, want 1", n)
	}
	t.Logf("evidence: the fork overwrote a file, deleted /etc and wrote 8 MiB; after discard the parent's tree hash over %s entries is unchanged (%s) and the fork is gone", entries, before[:16])
}

func TestA06_Forks_ConflictingMergeRefusedWithPaths(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	wsh(t, d, "home", `
set -e
mkdir -p /srv/app/conf /srv/app/logs /srv/app/static
echo "port=80" > /srv/app/conf/app.conf
echo "level=info" > /srv/app/conf/log.conf
echo "old" > /srv/app/static/index.html
echo "x" > /srv/app/logs/today.log
`)
	var fork forkInfo
	ownerJSON(t, d, &fork, "world", "fork", "home", "--name", "feature")
	polo(t, d, "world", "start", "feature")

	// The fork: edits one file the parent will also edit, deletes a
	// directory the parent will write into, replaces a file the parent will
	// delete, and makes changes nobody else touches.
	wsh(t, d, "feature", `
set -e
echo "port=8080" > /srv/app/conf/app.conf
rm -rf /srv/app/logs
echo "new" > /srv/app/static/index.html
echo "only the fork" > /srv/app/fork-only.txt
echo "level=debug" > /srv/app/conf/log.conf
`)
	// The parent, after the fork point.
	wsh(t, d, "home", `
set -e
echo "port=443" > /srv/app/conf/app.conf
echo "y" > /srv/app/logs/tomorrow.log
rm /srv/app/static/index.html
echo "only the parent" > /srv/app/parent-only.txt
`)
	before, _ := treeHash(t, d, "home")

	res := d.Owner("--json", "world", "merge", "feature")
	if res.Code == 0 {
		t.Fatalf("a conflicting merge was accepted:\n%s", res.Stdout)
	}
	var refusal struct {
		Error  string `json:"error"`
		Detail struct {
			Conflicts []string `json:"conflicts"`
		} `json:"detail"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &refusal); err != nil {
		t.Fatalf("the refusal is not JSON: %v\n%s", err, res)
	}
	got := append([]string{}, refusal.Detail.Conflicts...)
	sort.Strings(got)
	want := []string{"/srv/app/conf/app.conf", "/srv/app/logs", "/srv/app/static/index.html"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("conflicting paths: %v, want %v (error: %s)", got, want, refusal.Error)
	}
	if !strings.Contains(refusal.Error, "conflict") {
		t.Errorf("refusal message does not say conflict: %q", refusal.Error)
	}
	// The plain-text form lists the paths too.
	plain := d.Owner("world", "merge", "feature")
	for _, p := range want {
		if plain.Code == 0 || !strings.Contains(plain.Stdout+plain.Stderr, p) {
			t.Errorf("plain merge output does not list %s:\n%s", p, plain)
		}
	}

	// A refused merge applies nothing, not even the changes that did not conflict.
	if after, _ := treeHash(t, d, "home"); after != before {
		t.Fatal("a refused merge changed the parent")
	}
	if res := wexec(t, d, "home", "test -e /srv/app/fork-only.txt"); res.Code == 0 {
		t.Fatal("a refused merge applied a non-conflicting change")
	}
	if got := wsh(t, d, "home", "cat /srv/app/conf/app.conf /srv/app/conf/log.conf"); got != "port=443\nlevel=info\n" {
		t.Fatalf("parent files after the refused merge: %q", got)
	}
	if n := len(findEntries(t, d, "world.merge.refused", "home")); n < 1 {
		t.Error("the refused merge is not in the record")
	}

	// Control: a fork whose changes do not overlap merges cleanly.
	ownerJSON(t, d, &fork, "world", "fork", "home", "--name", "clean")
	polo(t, d, "world", "start", "clean")
	wsh(t, d, "clean", "echo extra > /srv/app/extra.txt")
	wsh(t, d, "home", "echo more > /srv/app/more.txt")
	polo(t, d, "world", "merge", "clean")
	if got := wsh(t, d, "home", "cat /srv/app/extra.txt /srv/app/more.txt /srv/app/conf/app.conf"); got != "extra\nmore\nport=443\n" {
		t.Fatalf("parent after the clean merge: %q", got)
	}
	t.Logf("evidence: merge refused, listing %v; the parent's tree hash did not change and the non-conflicting fork file was not applied; a non-overlapping fork then merged cleanly", got)
}
