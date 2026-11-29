package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A world decides what its file tree looks like, and polod has to read that
// tree to checkpoint, hash, fork and roll back. A tree built to be awkward
// must not take those controls away: it was found in review that a chain of
// directories deeper than the system's path limit made checkpoints fail.

// deepChain builds, inside a world, a chain of nested directories far deeper
// than any path can be long, with a file at the bottom, and a second chain
// of directories with the longest names there are.
const deepChain = `
set -e
mkdir -p /root/deep /root/wide
cd /root/deep
perl -e 'for (1..25000) { mkdir "d" or die "mkdir $_: $!"; chdir "d" or die "chdir $_: $!" } open(F, ">", "bottom") or die "$!"; print F "deep one\n"; close F'
cd /root/wide
perl -e '$n = "n" x 255; for (1..40) { mkdir $n or die "mkdir $_: $!"; chdir $n or die "chdir $_: $!" } open(F, ">", "bottom") or die "$!"; print F "wide one\n"; close F; symlink("bottom", "link") or die "$!"; link("bottom", "hard") or die "$!"'
`

// readBottoms reads the two files back from inside the world, by walking
// down one directory at a time.
const readBottoms = `
cd /root/deep && perl -e 'for (1..25000) { chdir "d" or die "chdir $_: $!" } open(F, "<", "bottom") or die "$!"; print <F>'
cd /root/wide && perl -e '$n = "n" x 255; for (1..40) { chdir $n or die "chdir $_: $!" } open(F, "<", "link") or die "$!"; print <F>; @s = stat("hard"); print "links $s[3]\n"'
`

func TestA05_Rollback_DeepTreesDoNotBlockCheckpointOrRollback(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	wsh(t, d, "home", deepChain)
	const want = "deep one\nwide one\nlinks 2\n"
	if got := wsh(t, d, "home", readBottoms); got != want {
		t.Fatalf("control: the deep files read %q from inside the world", got)
	}

	// polod reads the whole tree for a hash. It must finish, and in time
	// that does not grow with the square of the depth.
	var hashed struct {
		TreeHash string `json:"tree_hash"`
	}
	began := time.Now()
	ownerJSON(t, d, &hashed, "world", "hash", "home")
	hashTook := time.Since(began)
	if hashTook > 20*time.Second {
		t.Fatalf("hashing a world with a 25000-deep chain took %s", hashTook)
	}

	// A checkpoint must succeed.
	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home")
	if cp.TreeHash != hashed.TreeHash {
		t.Fatalf("the checkpoint's hash %s differs from the hash just taken %s", cp.TreeHash, hashed.TreeHash)
	}

	// Change things at the bottom, then roll back.
	wsh(t, d, "home", `
cd /root/deep && perl -e 'for (1..25000) { chdir "d" or die } open(F, ">", "bottom") or die; print F "deep two\n"; close F; mkdir "more" or die; open(G, ">", "more/extra") or die; print G "x"; close G'
cd /root/wide && perl -e '$n = "n" x 255; for (1..40) { chdir $n or die } unlink("hard") or die; open(F, ">", "bottom") or die; print F "wide two\n"; close F'
`)
	var changed struct {
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &changed, "world", "hash", "home")
	if changed.TreeHash == cp.TreeHash {
		t.Fatal("control: the tree hash did not notice a change at the bottom of the deep chain")
	}
	var rb struct {
		Match    bool   `json:"tree_hash_matches"`
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", cp.ID)
	if !rb.Match || rb.TreeHash != cp.TreeHash {
		t.Fatalf("rollback of a world with deep chains: %+v, checkpoint hash %s", rb, cp.TreeHash)
	}
	if got := wsh(t, d, "home", readBottoms); got != want {
		t.Fatalf("after the rollback the deep files read %q, want %q", got, want)
	}
	if out := wexec(t, d, "home", `cd /root/deep && perl -e 'for (1..25000) { chdir "d" or die } exit(-e "more" ? 1 : 0)'`); out.Code != 0 {
		t.Fatal("a directory made after the checkpoint is still there after the rollback")
	}

	// A fork starts from a checkpoint of the parent; it must work too, and
	// see the files.
	polo(t, d, "world", "fork", "home", "--name", "side")
	polo(t, d, "world", "start", "side")
	if got := wsh(t, d, "side", readBottoms); got != want {
		t.Fatalf("in a fork the deep files read %q", got)
	}
	// A fork that changes something below the path limit can still be
	// diffed and merged. (The fork writes 3000 levels down, not at the very
	// bottom: the kernel's own work for a first write below a directory
	// grows with the square of its depth, and that time is the world's.)
	wsh(t, d, "side", `cd /root/deep && perl -e 'for (1..3000) { chdir "d" or die } open(F, ">", "note") or die; print F "from the fork\n"; close F'; echo shallow > /root/shallow.txt`)
	var diff struct {
		Changes []struct {
			Path string `json:"path"`
			Kind string `json:"kind"`
		} `json:"changes"`
	}
	ownerJSON(t, d, &diff, "world", "diff", "side")
	var deepChange, shallowChange bool
	for _, c := range diff.Changes {
		if c.Kind == "added" && strings.HasPrefix(c.Path, "/root/deep/d/d/") && strings.HasSuffix(c.Path, "/d/note") && len(c.Path) > 6000 {
			deepChange = true
		}
		if c.Kind == "added" && c.Path == "/root/shallow.txt" {
			shallowChange = true
		}
	}
	if !deepChange || !shallowChange || len(diff.Changes) != 2 {
		t.Fatalf("the diff of the fork has %d changes; deep one found: %v, shallow one found: %v", len(diff.Changes), deepChange, shallowChange)
	}
	polo(t, d, "world", "merge", "side")
	if got := wsh(t, d, "home", readBottoms+`cat /root/shallow.txt; cd /root/deep && perl -e 'for (1..3000) { chdir "d" or die } open(F, "<", "note") or die; print <F>'`); got != want+"shallow\nfrom the fork\n" {
		t.Fatalf("after the merge the parent reads %q", got)
	}

	// Everything can be removed again, and nothing is left behind.
	polo(t, d, "world", "discard", "side")
	polo(t, d, "world", "discard", "home")
	for _, world := range []string{"home", "side"} {
		if _, err := os.Stat(filepath.Join(d.StateDir, "worlds", world)); !os.IsNotExist(err) {
			t.Errorf("after discard, the state of world %s is still there (%v)", world, err)
		}
	}
	if out := polo(t, d, "log", "verify"); !strings.Contains(out, "OK") {
		t.Fatalf("the record:\n%s", out)
	}
	t.Logf("evidence: a world with a chain of 25000 nested directories (more than polod may have files open) and one of 40 directories with 255-byte names (both far beyond the 4096-byte path limit) was hashed in %s, checkpointed, changed at the bottom, rolled back with an equal tree hash, and forked; the files at the bottom read the same from inside before and after; a file a fork made 3000 levels down (a path of 6000 bytes) was listed by diff and applied by merge; both worlds were discarded without leftovers", hashTook.Round(time.Millisecond))
}
