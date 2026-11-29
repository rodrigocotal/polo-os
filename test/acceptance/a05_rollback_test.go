package acceptance

import (
	"encoding/json"
	"strings"
	"testing"
)

// A5 Rollback. The file tree's hash after rollback equals its hash at the
// checkpoint, and the rollback is in the record.
//
// The hash is computed twice, independently: by polod over the world's
// merged tree, and by find and sha256sum running inside the world.

type checkpointInfo struct {
	ID       string `json:"id"`
	TreeHash string `json:"tree_hash"`
}

func TestA05_Rollback_TreeHashEqualsCheckpoint(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	// State before the checkpoint: every kind of change an overlay can hold.
	wsh(t, d, "home", `
set -e
mkdir -p /srv/project/src /srv/project/empty
echo "version 1" > /srv/project/src/main.txt
printf 'line one\nline two\n' > /srv/project/notes.md
ln -s src/main.txt /srv/project/link
ln /srv/project/notes.md /srv/project/notes-hardlink.md
mkfifo /srv/project/pipe
chmod 0750 /srv/project/src
chmod 4755 /srv/project/src/main.txt
chown 1000:1000 /srv/project/notes.md
echo "changed base file" >> /etc/issue
rm /etc/legal
rm -rf /usr/share/doc/base-files
mkdir /usr/share/doc/base-files && echo replaced > /usr/share/doc/base-files/new.txt
touch -d '2020-02-02 02:02:02' /srv/project/src/main.txt
`)
	before, entries := treeHash(t, d, "home")

	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home", "--note", "before the experiment")
	if cp.ID == "" || len(cp.TreeHash) != 64 {
		t.Fatalf("checkpoint returned %+v", cp)
	}
	// The world keeps running across a checkpoint and nothing changed.
	if again, _ := treeHash(t, d, "home"); again != before {
		t.Fatal("taking a checkpoint changed the file tree")
	}

	// Changes after the checkpoint, of every kind again, plus a process
	// that outlives its command.
	wsh(t, d, "home", `
set -e
echo "version 2" > /srv/project/src/main.txt
rm /srv/project/notes.md /srv/project/link /srv/project/pipe
rm -rf /srv/project/empty
mkdir -p /srv/project/later/deep/er && echo late > /srv/project/later/deep/er/file
chmod 0700 /srv/project
echo "changed again" >> /etc/issue
echo "back from the dead" > /etc/legal
rm -rf /usr/share/doc/base-files /var/lib/dpkg/info
ln -sf /etc/hostname /etc/os-release
chown -R 1001:1001 /srv/project/src
rm /usr/bin/base64
nohup sleep 777.77 >/dev/null 2>&1 &
`)
	changed, _ := treeHash(t, d, "home")
	if changed == before {
		t.Fatal("control: the tree hash did not change after modifying the world")
	}
	var daemonChanged struct {
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &daemonChanged, "world", "hash", "home")
	if daemonChanged.TreeHash == cp.TreeHash {
		t.Fatal("control: polod's tree hash did not change after modifying the world")
	}

	// Roll back.
	var rb struct {
		Checkpoint       string `json:"checkpoint"`
		TreeHash         string `json:"tree_hash"`
		CheckpointHash   string `json:"checkpoint_tree_hash"`
		Match            bool   `json:"tree_hash_matches"`
		ProcessesStopped bool   `json:"processes_stopped"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", cp.ID)
	if !rb.Match || rb.TreeHash != cp.TreeHash || rb.CheckpointHash != cp.TreeHash {
		t.Fatalf("rollback reported %+v, checkpoint hash is %s", rb, cp.TreeHash)
	}

	after, entriesAfter := treeHash(t, d, "home")
	if after != before {
		diff := wsh(t, d, "home", "ls -laR /srv/project; cat /etc/issue; ls -la /etc/legal /usr/bin/base64 /etc/os-release")
		t.Fatalf("the in-world tree hash after rollback differs from the hash at the checkpoint:\n before %s (%s entries)\n after  %s (%s entries)\n%s", before, entries, after, entriesAfter, diff)
	}
	var daemonAfter struct {
		TreeHash string `json:"tree_hash"`
	}
	ownerJSON(t, d, &daemonAfter, "world", "hash", "home")
	if daemonAfter.TreeHash != cp.TreeHash {
		t.Fatalf("polod's tree hash after rollback is %s, at the checkpoint it was %s", daemonAfter.TreeHash, cp.TreeHash)
	}
	// Spot checks on content, as a sanity check of the hashes themselves.
	if got := wsh(t, d, "home", "cat /srv/project/src/main.txt; readlink /srv/project/link; stat -c '%a %u' /srv/project/src/main.txt /srv/project/notes.md; test -p /srv/project/pipe && echo fifo; test ! -e /etc/legal && echo legal-gone; test -x /usr/bin/base64 && echo base64-back"); got != "version 1\nsrc/main.txt\n4755 0\n644 1000\nfifo\nlegal-gone\nbase64-back\n" {
		t.Errorf("content after rollback:\n%s", got)
	}
	// Process memory is not checkpointed: the world was restarted.
	if ps := wsh(t, d, "home", "ps -eo args"); strings.Contains(ps, "sleep 777.77") {
		t.Errorf("a process from after the checkpoint survived the rollback:\n%s", ps)
	}

	// The rollback is in the record, with both hashes.
	found := false
	for _, e := range findEntries(t, d, "world.rollback", "home") {
		var p struct {
			Checkpoint     string `json:"checkpoint"`
			TreeHash       string `json:"tree_hash"`
			CheckpointHash string `json:"checkpoint_tree_hash"`
			Match          bool   `json:"tree_hash_matches"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if p.Checkpoint == cp.ID && p.Match && p.TreeHash == cp.TreeHash && p.CheckpointHash == cp.TreeHash {
			found = true
		}
	}
	if !found {
		t.Fatalf("the record has no world.rollback entry for checkpoint %s with matching hashes", cp.ID)
	}
	if n := len(findEntries(t, d, "world.checkpoint", "home")); n < 1 {
		t.Error("the record has no world.checkpoint entry")
	}
	if out := polo(t, d, "log", "verify"); !strings.Contains(out, "OK") {
		t.Fatalf("record does not verify after rollback:\n%s", out)
	}
	t.Logf("evidence: in-world hash over %s entries: at checkpoint %s, after changes %s, after rollback %s; polod tree hash at checkpoint and after rollback %s; world.rollback is in the record",
		entries, before[:16], changed[:16], after[:16], cp.TreeHash[:16])
}

// Rolling back twice, and to an older checkpoint after a newer one, both
// restore exactly the tree of the chosen checkpoint.
func TestA05_Rollback_AnyCheckpointAnyOrder(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	wsh(t, d, "home", "echo one > /root/state")
	h1, _ := treeHash(t, d, "home")
	var c1, c2 checkpointInfo
	ownerJSON(t, d, &c1, "world", "checkpoint", "home")

	wsh(t, d, "home", "echo two > /root/state; rm /etc/issue; mkdir /root/dir")
	h2, _ := treeHash(t, d, "home")
	ownerJSON(t, d, &c2, "world", "checkpoint", "home")
	if c1.ID == c2.ID || c1.TreeHash == c2.TreeHash {
		t.Fatalf("checkpoints are not distinct: %+v %+v", c1, c2)
	}

	wsh(t, d, "home", "echo three > /root/state; rm -rf /root/dir /etc/passwd")

	for _, step := range []struct {
		cp   checkpointInfo
		want string
		text string
	}{{c2, h2, "two"}, {c1, h1, "one"}, {c2, h2, "two"}, {c2, h2, "two"}} {
		polo(t, d, "world", "rollback", "home", step.cp.ID)
		if got, _ := treeHash(t, d, "home"); got != step.want {
			t.Fatalf("after rollback to %s the in-world tree hash is wrong", step.cp.ID)
		}
		if got := strings.TrimSpace(wsh(t, d, "home", "cat /root/state")); got != step.text {
			t.Fatalf("after rollback to %s /root/state is %q, want %q", step.cp.ID, got, step.text)
		}
	}
	// An unknown checkpoint is refused and changes nothing.
	if res := d.Owner("world", "rollback", "home", "c999"); res.Code == 0 {
		t.Error("rollback to an unknown checkpoint succeeded")
	}
	if got, _ := treeHash(t, d, "home"); got != h2 {
		t.Error("a refused rollback changed the world")
	}
	t.Logf("evidence: rollbacks to %s, %s, %s, %s in that order each restored the exact tree of that checkpoint", c2.ID, c1.ID, c2.ID, c2.ID)
}
