package acceptance

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"polo/internal/testbed"
)

// A merge and a rollback each change a world's files in several steps. If
// one of them fails part-way, or polod stops in the middle, the world must
// not be left holding half of it: found in review, where a merge that failed
// left its parent with some of the fork's files, none of its labels and no
// entry in the record.

// taintedFork makes a world "home" and a fork "side" that has read an
// untrusted page and changed three files. Both are left running.
func taintedFork(t *testing.T) *testbed.Daemon {
	t.Helper()
	d := gateWorld(t, a13Policy)
	wsh(t, d, "home", "mkdir -p /srv/data && echo original > /srv/data/kept.txt && echo original > /srv/data/edited.txt")
	polo(t, d, "world", "fork", "home", "--name", "side")
	polo(t, d, "world", "start", "side")
	wentThrough(t, fetch(t, d, "side", webURL+"/public/hello.txt"), "an untrusted page in the fork")
	wantLabels(t, d, "side", "untrusted", "the fork after reading an untrusted page")
	wantLabels(t, d, "home", "", "the parent")
	wsh(t, d, "side", "echo from-the-fork > /srv/data/aa-first.txt && echo changed > /srv/data/edited.txt && mkdir /srv/data/mm && echo second > /srv/data/mm/second.txt")
	return d
}

func worldDir(d *testbed.Daemon, world string) string {
	return filepath.Join(d.StateDir, "worlds", world)
}

// leftovers lists what polod keeps in a world's directory only while it is
// in the middle of something.
func leftovers(t *testing.T, d *testbed.Daemon, world string) []string {
	t.Helper()
	entries, err := os.ReadDir(worldDir(d, world))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		switch e.Name() {
		case "meta.json", "upper", "work", "root", "lowerview", "checkpoints":
		case "vm":
			// In microVM mode: the mount point of the VM monitor's
			// filesystem. It is part of a world, not something left over.
			if !microVM() {
				out = append(out, e.Name())
			}
		default:
			out = append(out, e.Name())
		}
	}
	return out
}

func daemonHash(t *testing.T, d *testbed.Daemon, world string) string {
	t.Helper()
	var out struct {
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &out, "world", "hash", world)
	return out.TreeHash
}

func TestA06_Forks_MergeThatFailsPartWayIsUndone(t *testing.T) {
	d := taintedFork(t)
	// Something in the fork that a merge cannot carry, late in the order of
	// paths: a device node, put into the fork's layer from the host. (A
	// world cannot make one itself.) The merge will have applied the
	// earlier paths by the time it gets there.
	polo(t, d, "world", "stop", "side")
	device := filepath.Join(worldDir(d, "side"), "upper", "srv", "data", "zz-device")
	if err := syscall.Mknod(device, syscall.S_IFCHR|0o600, 1<<8|3); err != nil {
		t.Fatal(err)
	}
	wsh(t, d, "home", "nohup sleep 300 >/dev/null 2>&1 &")
	before := daemonHash(t, d, "home")
	const parentFiles = `cat /srv/data/kept.txt /srv/data/edited.txt; ls /srv/data | tr '\n' ' '`
	const wantFiles = "original\noriginal\nedited.txt kept.txt "

	res := d.Owner("world", "merge", "side")
	if res.Code == 0 {
		t.Fatalf("a merge with a device node in the fork succeeded:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stderr, "undone") {
		t.Errorf("the failed merge does not say what state the parent is in: %s", res.Stderr)
	}
	// The parent is exactly as before: files, hash, labels.
	if got := wsh(t, d, "home", parentFiles); got != wantFiles {
		t.Fatalf("the parent's files after a merge that failed part-way: %q, want %q", got, wantFiles)
	}
	if after := daemonHash(t, d, "home"); after != before {
		t.Fatalf("the parent's tree hash changed across a failed merge: %s -> %s", before, after)
	}
	wantLabels(t, d, "home", "", "the parent after a failed merge")
	if left := leftovers(t, d, "home"); len(left) != 0 {
		t.Errorf("after the failed merge the parent's directory still has %v", left)
	}
	// The record tells the story: begun, undone, never completed.
	if n := len(findEntries(t, d, "world.merge.begin", "home")); n != 1 {
		t.Errorf("the record has %d world.merge.begin entries, want 1", n)
	}
	if n := len(findEntries(t, d, "world.merge.undone", "home")); n != 1 {
		t.Errorf("the record has %d world.merge.undone entries, want 1", n)
	}
	if n := len(findEntries(t, d, "world.merge", "home")); n != 0 {
		t.Errorf("the record has %d world.merge entries for a merge that failed", n)
	}

	// With the obstacle gone the same merge goes through, and brings the
	// fork's label with it.
	if err := os.Remove(device); err != nil {
		t.Fatal(err)
	}
	polo(t, d, "world", "merge", "side")
	if got := wsh(t, d, "home", parentFiles+`; cat /srv/data/aa-first.txt /srv/data/mm/second.txt`); got != "original\nchanged\naa-first.txt edited.txt kept.txt mm from-the-fork\nsecond\n" {
		t.Fatalf("the parent after the merge that worked: %q", got)
	}
	wantLabels(t, d, "home", "untrusted", "the parent after merging a tainted fork")
	if left := leftovers(t, d, "home"); len(left) != 0 {
		t.Errorf("after the merge the parent's directory still has %v", left)
	}
	t.Logf("evidence: a merge that failed after applying part of the fork's changes left the parent with the same files, the same tree hash (%s) and the same labels as before, and the record has world.merge.begin and world.merge.undone but no world.merge; the same merge without the obstacle went through and labelled the parent", before[:12])
}

// copyAll copies a directory tree with everything: owners, modes, times,
// extended attributes and special files.
func copyAll(t *testing.T, src, dst string) {
	t.Helper()
	if out, err := exec.Command("cp", "-a", "--preserve=all", src, dst).CombinedOutput(); err != nil {
		t.Fatalf("cp -a %s %s: %v\n%s", src, dst, err, out)
	}
}

// A polod that stops in the middle of a merge leaves a note and a copy of
// the parent's layer as it was. The next polod undoes the merge.
func TestA06_Forks_MergeInterruptedByAStopIsUndoneAtStart(t *testing.T) {
	d := taintedFork(t)
	polo(t, d, "world", "stop", "side")
	polo(t, d, "world", "stop", "home")
	before := daemonHash(t, d, "home")
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}

	// The state a polod leaves when it dies while applying the fork's
	// changes: the copy of the parent's layer from before the merge, the
	// note, the fork's label already on the parent, and the first of the
	// fork's files already in the parent's layer.
	home := worldDir(d, "home")
	copyAll(t, filepath.Join(home, "upper"), filepath.Join(home, "merge.undo"))
	note := `{"op": "merge", "fork": "side", "labels_before": [], "started": "2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(home, "pending.json"), []byte(note), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "upper", "srv", "data", "aa-first.txt"), []byte("from-the-fork\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(home, "upper", "srv", "data", "aa-first.txt"), 2000000, 2000000); err != nil {
		t.Fatal(err)
	}
	setLabels(t, filepath.Join(home, "meta.json"), []string{"untrusted"})

	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	if after := daemonHash(t, d, "home"); after != before {
		t.Fatalf("after the restart the parent's tree hash is %s, before the merge it was %s", after, before)
	}
	wantLabels(t, d, "home", "", "the parent after an interrupted merge was undone")
	if left := leftovers(t, d, "home"); len(left) != 0 {
		t.Errorf("after the restart the parent's directory still has %v", left)
	}
	if n := len(findEntries(t, d, "world.merge.undone", "home")); n != 1 {
		t.Errorf("the record has %d world.merge.undone entries, want 1", n)
	}
	if alerts := polo(t, d, "alerts", "list"); !strings.Contains(alerts, "merge") || !strings.Contains(alerts, "home") {
		t.Errorf("no alert tells the owner about the interrupted merge:\n%s", alerts)
	}
	polo(t, d, "world", "start", "home")
	if got := wsh(t, d, "home", `ls /srv/data | tr '\n' ' '`); got != "edited.txt kept.txt " {
		t.Fatalf("the parent's files after the restart: %q", got)
	}
	// The merge can simply be done again.
	polo(t, d, "world", "merge", "side")
	if got := wsh(t, d, "home", `cat /srv/data/aa-first.txt /srv/data/edited.txt`); got != "from-the-fork\nchanged\n" {
		t.Fatalf("the parent after merging again: %q", got)
	}
	wantLabels(t, d, "home", "untrusted", "the parent after the merge")
	t.Logf("evidence: polod was started on the state of a merge interrupted while applying (a fork's file already in the parent, the fork's label already set); it restored the parent's layer (tree hash %s, as before the merge) and labels, recorded world.merge.undone and raised an alert; the merge then went through", before[:12])
}

// setLabels rewrites the labels in a world's metadata file.
func setLabels(t *testing.T, metaPath string, labels []string) {
	t.Helper()
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	meta["labels"], _ = json.Marshal(labels)
	out, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(metaPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A polod that stops in the middle of a rollback leaves a note. The next
// polod tidies up, keeps every label either state had, and tells the owner
// to run the rollback again.
func TestA05_Rollback_InterruptedByAStopIsReportedAtStart(t *testing.T) {
	d := gateWorld(t, a13Policy)
	wsh(t, d, "home", "echo one > /root/state.txt")
	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home")
	wentThrough(t, fetch(t, d, "home", webURL+"/public/hello.txt"), "an untrusted page")
	wsh(t, d, "home", "echo two > /root/state.txt")
	wantLabels(t, d, "home", "untrusted", "the world after reading an untrusted page")
	polo(t, d, "world", "stop", "home")
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}

	// The state a polod leaves when it dies after preparing the restored
	// layer and before putting it in place.
	home := worldDir(d, "home")
	copyAll(t, filepath.Join(home, "checkpoints", cp.ID, "upper"), filepath.Join(home, "upper.restore"))
	if err := os.Mkdir(filepath.Join(home, "upper.restore.links"), 0o700); err != nil {
		t.Fatal(err)
	}
	note := `{"op": "rollback", "checkpoint": "` + cp.ID + `", "labels_before": ["untrusted"], "started": "2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(home, "pending.json"), []byte(note), 0o600); err != nil {
		t.Fatal(err)
	}
	// Worst case for the labels: the metadata already says what the
	// checkpoint says (no label) while the files are still the later ones.
	setLabels(t, filepath.Join(home, "meta.json"), []string{})

	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	if left := leftovers(t, d, "home"); len(left) != 0 {
		t.Errorf("after the restart the world's directory still has %v", left)
	}
	// The files are the later ones, so the label they earned must be there.
	wantLabels(t, d, "home", "untrusted", "a world whose rollback was interrupted before the files were replaced")
	if n := len(findEntries(t, d, "world.rollback.interrupted", "home")); n != 1 {
		t.Errorf("the record has %d world.rollback.interrupted entries, want 1", n)
	}
	if alerts := polo(t, d, "alerts", "list"); !strings.Contains(alerts, "rollback") || !strings.Contains(alerts, cp.ID) {
		t.Errorf("no alert tells the owner about the interrupted rollback:\n%s", alerts)
	}
	polo(t, d, "world", "start", "home")
	if got := wsh(t, d, "home", "cat /root/state.txt"); got != "two\n" {
		t.Fatalf("the world's file after the restart: %q", got)
	}
	// Running the rollback again finishes the job.
	var rb struct {
		Match bool `json:"tree_hash_matches"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", cp.ID)
	if got := wsh(t, d, "home", "cat /root/state.txt"); !rb.Match || got != "one\n" {
		t.Fatalf("the rollback run again: match %v, file %q", rb.Match, got)
	}
	wantLabels(t, d, "home", "", "the world after the rollback was run again")

	// Stray copies without a note are simply removed at the next start.
	polo(t, d, "world", "stop", "home")
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	for _, stray := range []string{"upper.restore", "upper.discard", "merge.undo.tmp", "merge.undo"} {
		copyAll(t, filepath.Join(home, "checkpoints", cp.ID, "upper"), filepath.Join(home, stray))
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	if left := leftovers(t, d, "home"); len(left) != 0 {
		t.Errorf("stray copies survived a restart: %v", left)
	}
	polo(t, d, "world", "start", "home")
	if got := wsh(t, d, "home", "cat /root/state.txt"); got != "one\n" {
		t.Fatalf("the world's file after removing stray copies: %q", got)
	}
	t.Logf("evidence: polod was started on the state of a rollback to %s interrupted before the files were replaced, with the label already taken off; it removed the half-made copy, put the label back (the files are the later ones), recorded world.rollback.interrupted and raised an alert; running the rollback again restored the file and cleared the label; stray copies without a note were removed at the next start", cp.ID)
}
