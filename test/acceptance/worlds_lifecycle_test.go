package acceptance

import (
	"fmt"
	"os"
	"os/exec"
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
