package acceptance

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"polo/internal/testbed"
)

// execResult is what "polo --json world exec" prints.
type execResult struct {
	Code   int    `json:"exit_code"`
	Signal string `json:"signal"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

func (r execResult) String() string {
	return fmt.Sprintf("exit %d %s\nstdout:\n%s\nstderr:\n%s", r.Code, r.Signal, r.Stdout, r.Stderr)
}

// newWorld creates and starts a world.
func newWorld(t *testing.T, d *testbed.Daemon, name string) {
	t.Helper()
	polo(t, d, "world", "create", name)
	polo(t, d, "world", "start", name)
}

// wexec runs a bash script inside a world and returns what happened. It
// fails the test only if the command could not be run at all.
func wexec(t *testing.T, d *testbed.Daemon, world, script string) execResult {
	t.Helper()
	res := d.Owner("--json", "world", "exec", world, "--", "/bin/bash", "-c", script)
	var out execResult
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		t.Fatalf("world exec in %s could not run: %s", world, res)
	}
	return out
}

// wsh runs a bash script inside a world; it must exit 0. It returns stdout.
func wsh(t *testing.T, d *testbed.Daemon, world, script string) string {
	t.Helper()
	out := wexec(t, d, world, script)
	if out.Code != 0 {
		t.Fatalf("in world %s: %s\n%s", world, script, out)
	}
	return out.Stdout
}

// ownerJSON runs an owner command with --json and decodes its output.
func ownerJSON(t *testing.T, d *testbed.Daemon, v any, args ...string) {
	t.Helper()
	out := polo(t, d, append([]string{"--json"}, args...)...)
	if err := json.Unmarshal([]byte(out), v); err != nil {
		t.Fatalf("polo --json %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// treeHashScript computes a hash of the whole file tree from inside a world,
// with nothing but find, sort and sha256sum: every path with its type, mode,
// owner, group, size, modification time and link target, and the content of
// every regular file. The mount points that the world's init fills at start
// (/proc, /dev, /run, /sys) are left out. It does not use polod's own hash.
const treeHashScript = `
set -euo pipefail
cd /
prune='( -path ./proc -o -path ./dev -o -path ./run -o -path ./sys ) -prune -o'
meta=$(find . -xdev $prune -printf '%y %m %U %G %s %T@ %p -> %l\n' | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
data=$(find . -xdev $prune -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
count=$(find . -xdev $prune -print | wc -l)
echo "$meta $data $count"
`

// treeHash returns the in-world hash of a world's file tree and the number
// of entries it covered.
func treeHash(t *testing.T, d *testbed.Daemon, world string) (hash string, entries string) {
	t.Helper()
	fields := strings.Fields(wsh(t, d, world, treeHashScript))
	if len(fields) != 3 {
		t.Fatalf("unexpected tree hash output: %q", fields)
	}
	return fields[0] + ":" + fields[1], fields[2]
}

// recordEntries returns the last n entries of the live record.
func recordEntries(t *testing.T, d *testbed.Daemon, n int) []recordEntry {
	t.Helper()
	var out struct {
		Entries []recordEntry `json:"entries"`
	}
	ownerJSON(t, d, &out, "log", "tail", "-n", fmt.Sprint(n))
	return out.Entries
}

// findEntries returns the record entries of one type for one world.
func findEntries(t *testing.T, d *testbed.Daemon, typ, world string) []recordEntry {
	t.Helper()
	var out []recordEntry
	for _, e := range recordEntries(t, d, 100000) {
		if e.Type == typ && (world == "" || e.World == world) {
			out = append(out, e)
		}
	}
	return out
}
