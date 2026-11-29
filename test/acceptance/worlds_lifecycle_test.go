package acceptance

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests are not acceptance criteria of their own. They cover what the
// criteria take for granted about a world's life: it does not outlive polod,
// and its files and checkpoints survive a restart of polod.

func processGone(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err == nil {
		// A zombie still answers signal 0; look at its state.
		data, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if rerr != nil {
			return true
		}
		fields := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+1:]))
		return len(fields) > 0 && fields[0] == "Z"
	}
	return true
}

func TestWorlds_DoNotOutliveTheDaemon(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	wsh(t, d, "home", "echo kept > /root/kept.txt; nohup sleep 4141.41 >/dev/null 2>&1 &")
	var show struct {
		InitPid int `json:"init_pid"`
	}
	ownerJSON(t, d, &show, "world", "show", "home")
	// Everything of the world that runs on the host: in namespace mode its
	// init and its processes, in microVM mode its VM monitor and its file
	// server.
	procs := worldHostProcs(t, d, "home")
	if len(procs) < 2 {
		t.Fatalf("control: the world has %d processes on the host", len(procs))
	}

	// polod dies without any chance to clean up.
	if err := d.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !processGone(show.InitPid) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !processGone(show.InitPid) {
		t.Fatalf("the world's init (pid %d) survived polod", show.InitPid)
	}
	for _, p := range procs {
		for !processGone(p.Pid) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !processGone(p.Pid) {
			t.Errorf("%s (pid %d), a process of the world, survived polod", p.Name, p.Pid)
		}
	}
	// A new polod finds the world stopped, cleans up, and can start it.
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	var after struct {
		Running bool `json:"running"`
	}
	ownerJSON(t, d, &after, "world", "show", "home")
	if after.Running {
		t.Fatal("the world is reported as running after polod was killed")
	}
	polo(t, d, "world", "start", "home")
	if got := wsh(t, d, "home", "cat /root/kept.txt; ps -eo args | grep -c '[s]leep 4141.41' || true"); got != "kept\n0\n" {
		t.Fatalf("after restart: %q", got)
	}
	if out := polo(t, d, "log", "verify"); !strings.Contains(out, "OK") {
		t.Fatalf("record after a killed polod:\n%s", out)
	}
}

func TestWorlds_FilesAndCheckpointsSurviveRestart(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	wsh(t, d, "home", "echo one > /root/state")
	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home")
	wsh(t, d, "home", "echo two > /root/state")
	var fork forkInfo
	ownerJSON(t, d, &fork, "world", "fork", "home", "--name", "side")

	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}

	var list struct {
		Worlds []struct {
			Name    string `json:"name"`
			Running bool   `json:"running"`
		} `json:"worlds"`
	}
	ownerJSON(t, d, &list, "world", "list")
	if len(list.Worlds) != 2 || list.Worlds[0].Name != "home" || list.Worlds[1].Name != "side" || list.Worlds[0].Running || list.Worlds[1].Running {
		t.Fatalf("worlds after restart: %+v", list.Worlds)
	}
	polo(t, d, "world", "start", "home")
	polo(t, d, "world", "start", "side")
	if got := wsh(t, d, "home", "cat /root/state"); got != "two\n" {
		t.Fatalf("home after restart: %q", got)
	}
	if got := wsh(t, d, "side", "cat /root/state"); got != "two\n" {
		t.Fatalf("fork after restart: %q", got)
	}
	polo(t, d, "world", "rollback", "home", cp.ID)
	if got := wsh(t, d, "home", "cat /root/state"); got != "one\n" {
		t.Fatalf("home after rollback to a checkpoint from before the restart: %q", got)
	}
	// A world with forks is not discarded from under them.
	if res := d.Owner("world", "discard", "home"); res.Code == 0 {
		t.Fatal("a world with a fork was discarded")
	}
	polo(t, d, "world", "discard", "side")
	polo(t, d, "world", "discard", "home")
}

func TestWorlds_ExecReportsExitStatusAndOutput(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")

	res := wexec(t, d, "home", "echo to-stdout; echo to-stderr >&2; exit 7")
	if res.Code != 7 || res.Stdout != "to-stdout\n" || res.Stderr != "to-stderr\n" {
		t.Fatalf("exec result: %+v", res)
	}
	// Plain mode: polo exits with the command's status.
	plain := d.Owner("world", "exec", "home", "--", "/bin/sh", "-c", "exit 3")
	if plain.Code != 3 {
		t.Fatalf("plain exec exit code %d, want 3", plain.Code)
	}
	// Standard input, environment and working directory reach the command.
	in := d.OwnerInput("hello from the owner\n", "--json", "world", "exec", "home", "--stdin", "--env", "GREETING=hi", "--dir", "/tmp", "--", "/bin/sh", "-c", "cat; echo $GREETING; pwd")
	if !strings.Contains(in.Stdout, `hello from the owner\nhi\n/tmp\n`) {
		t.Fatalf("stdin/env/dir: %s", in)
	}
	// A timeout kills the command.
	began := time.Now()
	slow := d.Owner("--json", "world", "exec", "home", "--timeout", "0.5", "--", "/bin/sleep", "60")
	if time.Since(began) > 20*time.Second || !strings.Contains(slow.Stdout, `"killed": true`) {
		t.Fatalf("timeout: took %s: %s", time.Since(began), slow)
	}
	// So does the owner going away: a command lasts no longer than the
	// owner's call. (There is no other default limit.)
	gone := exec.Command(bed.Bin("polo"), "world", "exec", "home", "--", "/bin/sleep", "678.9")
	gone.Env = []string{"PATH=" + os.Getenv("PATH"), "POLO_SOCKET=" + d.Socket}
	if err := gone.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the owner's command to run in the world", 10*time.Second, func() bool {
		return wexec(t, d, "home", "pgrep -f 'sleep 678[.]9' >/dev/null").Code == 0
	})
	gone.Process.Kill()
	gone.Wait()
	waitFor(t, "the command to end after the owner went away", 15*time.Second, func() bool {
		return wexec(t, d, "home", "pgrep -f 'sleep 678[.]9' >/dev/null").Code != 0
	})
	// A command that does not exist is an error, not a hang.
	if missing := d.Owner("world", "exec", "home", "--", "no-such-command"); missing.Code == 0 || !strings.Contains(missing.Stderr, "not found") {
		t.Fatalf("missing command: %s", missing)
	}
	// A stopped world runs nothing.
	polo(t, d, "world", "stop", "home")
	if stopped := d.Owner("world", "exec", "home", "--", "true"); stopped.Code == 0 {
		t.Fatal("a stopped world ran a command")
	}
}

// A world is its files, and the files are the same on the host whichever
// way the world is run. So a world made by a polod in one isolation mode is
// the same world to a polod in the other: every file with its owner, its
// checkpoints good to roll back to.
//
// In a run where worlds are VMs this test goes from namespace mode to
// microVM mode and back. In a run in namespace mode all three are namespace
// mode, and it says only that a world survives polod being restarted.
func TestWorlds_AWorldIsTheSameInBothModes(t *testing.T) {
	d, err := bed.NewDaemon()
	if err != nil {
		t.Fatal(err)
	}
	// The last setting of a variable is the one polod gets.
	namespace := []string{"POLO_ISOLATION=namespace"}
	d.Env = namespace
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if d.Running() {
			d.Stop()
		}
		if t.Failed() {
			t.Logf("polod log:\n%s", d.Log())
		}
	})
	mode := func() string {
		var st struct {
			Isolation string `json:"isolation"`
		}
		ownerJSON(t, d, &st, "status")
		return st.Isolation
	}
	if mode() != "namespace" {
		t.Fatalf("control: polod runs in %s mode", mode())
	}
	newWorld(t, d, "home")
	wsh(t, d, "home", `useradd -m alice
echo by-root > /srv/root.txt && chmod 640 /srv/root.txt
ln -s root.txt /srv/link && ln /srv/root.txt /srv/hard
mkdir -m 2775 /srv/shared && chgrp alice /srv/shared
su -s /bin/sh -c 'echo by-alice > /home/alice/note.txt && chmod 600 /home/alice/note.txt' alice`)
	const look = `stat -c '%n %U:%G %u:%g %a %h %F' /srv/root.txt /srv/link /srv/hard /srv/shared /home/alice /home/alice/note.txt
cat /srv/root.txt /home/alice/note.txt; id -u alice`
	before := wsh(t, d, "home", look)
	if !strings.Contains(before, "/home/alice/note.txt alice:alice") || !strings.Contains(before, "by-alice") {
		t.Fatalf("control: the world's files are not what was just made:\n%s", before)
	}
	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home")
	hash := daemonHash(t, d, "home")

	restart := func(env []string, want string) {
		t.Helper()
		if err := d.Stop(); err != nil {
			t.Fatal(err)
		}
		d.Env = env
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		if got := mode(); got != want {
			t.Fatalf("polod runs in %s mode, want %s", got, want)
		}
		polo(t, d, "world", "start", "home")
	}
	// The run's own mode: microVM mode when worlds are VMs.
	own := "namespace"
	if microVM() {
		own = "microvm"
	}
	restart(nil, own)
	if got := wsh(t, d, "home", look); got != before {
		t.Fatalf("in %s mode the world's files are not what they were in namespace mode:\n%s\nbefore:\n%s", own, got, before)
	}
	if got := daemonHash(t, d, "home"); got != hash {
		t.Fatalf("in %s mode the world's tree hash is %s; in namespace mode it was %s", own, got, hash)
	}
	// On the host the files have the same unprivileged owners in both
	// modes: alice is 2 000 000 plus her id inside.
	st, err := os.Lstat(d.StateDir + "/worlds/home/upper/home/alice/note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if sys := st.Sys().(*syscall.Stat_t); sys.Uid < 2000000+1000 || sys.Uid >= 2000000+65536 || sys.Gid != sys.Uid {
		t.Fatalf("alice's file is owned by %d:%d on the host", sys.Uid, sys.Gid)
	}
	// One thing does depend on how a world gets its files: whether a file
	// can be mapped into memory for shared writing, as databases do. In
	// namespace mode every file can. In microVM mode the guest keeps no copy
	// of the files on the world's root, so that it always sees what is on
	// the host, and such a mapping of them may be refused; files in the
	// guest's own memory (/dev/shm, /run) can be mapped in both modes.
	installAgent(t, d, "home")
	mapping := func(path string) string {
		var out struct {
			Result string `json:"shared_mapping"`
			Error  string `json:"error"`
		}
		res := wrun(t, d, "home", "/usr/local/bin/agent", "mmap", path)
		if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
			t.Fatalf("agent mmap %s: %s", path, res)
		}
		if out.Result != "ok" {
			return out.Result + " (" + out.Error + ")"
		}
		return "ok"
	}
	for _, path := range []string{"/dev/shm/probe.bin", "/run/probe.bin"} {
		if got := mapping(path); got != "ok" {
			t.Errorf("in %s mode a shared writable mapping of %s: %s", own, path, got)
		}
	}
	onRoot := mapping("/var/tmp/probe.bin")
	if own == "namespace" && onRoot != "ok" {
		t.Errorf("in namespace mode a shared writable mapping of a file on the world's root: %s", onRoot)
	}
	// (The probe and the agent stay where they are: the rollback below
	// takes them away with everything else that was done here.)
	// The world works here as it did there, as root and as alice, and the
	// checkpoint from the other mode is one this mode rolls back to.
	wsh(t, d, "home", `echo changed > /srv/root.txt; rm /srv/link
su -s /bin/sh -c 'echo more >> /home/alice/note.txt; echo new > /srv/shared/from-alice.txt' alice`)
	if got := wsh(t, d, "home", "stat -c '%U:%G' /srv/shared/from-alice.txt; cat /home/alice/note.txt"); got != "alice:alice\nby-alice\nmore\n" {
		t.Fatalf("in %s mode, files made by another user of the world: %q", own, got)
	}
	var rb struct {
		Match bool `json:"tree_hash_matches"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", cp.ID)
	if got := wsh(t, d, "home", look); !rb.Match || got != before {
		t.Fatalf("in %s mode, rolling back to the checkpoint made in namespace mode: hash matches %v, files:\n%s", own, rb.Match, got)
	}
	// And back.
	wsh(t, d, "home", "su -s /bin/sh -c 'echo from-the-other-mode > /srv/shared/kept.txt' alice")
	restart(namespace, "namespace")
	if got := wsh(t, d, "home", "stat -c '%U:%G %a' /srv/shared/kept.txt; cat /srv/shared/kept.txt; "+look); got != "alice:alice 664\nfrom-the-other-mode\n"+before {
		t.Fatalf("back in namespace mode, after %s mode:\n%s", own, got)
	}
	t.Logf("evidence: a world made in namespace mode was started by a polod in %s mode with every file, owner, mode and link as before and the same tree hash %s…; it was changed there as root and as another user, rolled back to the checkpoint from namespace mode with a matching hash, and started again in namespace mode with what was written in between. Shared writable mappings in %s mode: of files in /dev/shm and /run ok, of a file on the world's root %s", own, hash[:12], own, onRoot)
}

// polod writes to the files of a running world from the host: "world put"
// does, and so does a merge. What it writes must be what the world sees
// next. In namespace mode the world and polod use one file system. In
// microVM mode the guest's kernel stands in between, and it must keep no
// copy of a file, of a directory or of the fact that a name does not exist.
func TestWorlds_AWorldSeesAtOnceWhatTheHostWrites(t *testing.T) {
	d := startDaemon(t)
	newWorld(t, d, "home")
	dir := newDir(t)
	put := func(content, dest string) {
		t.Helper()
		src := filepath.Join(dir, "src")
		if err := os.WriteFile(src, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		polo(t, d, "world", "put", "home", src, dest)
	}
	put("first\n", "/srv/watch/a.txt")
	// The world reads a file, asks for a name that is not there, and lists
	// the directory: everything a kernel might remember.
	const look = "cat /srv/watch/a.txt; cat /srv/watch/b.txt 2>/dev/null || echo no-b; ls /srv/watch | tr '\\n' ' '"
	if got, want := wsh(t, d, "home", look), "first\nno-b\na.txt "; got != want {
		t.Fatalf("control: the world sees %q, want %q", got, want)
	}
	// The host changes all three and the world looks again, at once. The
	// rounds differ in one character, so neither the length of a file nor
	// the second it was written in gives the change away.
	names := "a.txt b.txt "
	for round := 0; round < 6; round++ {
		a, b := fmt.Sprintf("round %d of a\n", round), fmt.Sprintf("round %d of b\n", round)
		put(a, "/srv/watch/a.txt")
		put(b, "/srv/watch/b.txt")
		put("new\n", fmt.Sprintf("/srv/watch/c%d.txt", round))
		names += fmt.Sprintf("c%d.txt ", round)
		if got, want := wsh(t, d, "home", look), a+b+names; got != want {
			t.Fatalf("after the host wrote round %d the world sees %q, want %q", round, got, want)
		}
	}
	// The other way round: what the world writes or removes, the host has
	// at once.
	wsh(t, d, "home", "echo from-the-world > /srv/watch/w.txt; rm /srv/watch/c0.txt")
	onHost := filepath.Join(worldDir(d, "home"), "root", "srv", "watch")
	if got, err := os.ReadFile(filepath.Join(onHost, "w.txt")); err != nil || string(got) != "from-the-world\n" {
		t.Errorf("the host reads %q of what the world just wrote (%v)", got, err)
	}
	if _, err := os.Lstat(filepath.Join(onHost, "c0.txt")); err == nil {
		t.Errorf("the host still has the file the world just removed")
	}
	t.Logf("evidence: in 6 rounds the host rewrote one file, a second one that the world had just found missing, and added a third; each time the world's next look showed exactly that")
}
