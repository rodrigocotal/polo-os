package acceptance

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"polo/internal/sysx"
	"polo/internal/testbed"
	"polo/internal/world"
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

// hostProc is a process of a world as the host sees it.
type hostProc struct {
	Pid    int
	Name   string
	Status map[string]string // fields of /proc/<pid>/status, tabs made spaces
}

// ids returns the four ids of one kind ("Uid" or "Gid") of the process, which
// must all be the same.
func (p hostProc) ids(t *testing.T, field string) string {
	t.Helper()
	f := strings.Fields(p.Status[field])
	if len(f) != 4 || f[0] != f[1] || f[1] != f[2] || f[2] != f[3] {
		t.Fatalf("%s (pid %d) has mixed ids: %s %q", p.Name, p.Pid, field, p.Status[field])
	}
	return f[0]
}

// worldHostProcs lists the processes in a world's cgroup: everything of the
// world that runs on the host. In namespace mode that is every process of
// the world. In microVM mode it is the VM monitor and the file server, and
// nothing else: the world's own processes are the guest's.
func worldHostProcs(t *testing.T, d *testbed.Daemon, name string) []hostProc {
	t.Helper()
	mount, err := world.Cgroup2Mount()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(mount, testbed.CgroupPrefix(d.Bed.Dir)+filepath.Base(d.Dir), name)
	data, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		t.Fatalf("the world's cgroup: %v", err)
	}
	var out []hostProc
	for _, field := range strings.Fields(string(data)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 {
			t.Fatalf("cgroup.procs of %s holds %q", name, field)
		}
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue // it ended in between
		}
		p := hostProc{Pid: pid, Status: map[string]string{}}
		for _, line := range strings.Split(string(status), "\n") {
			if key, value, ok := strings.Cut(line, ":"); ok {
				p.Status[key] = strings.Join(strings.Fields(value), " ")
			}
		}
		p.Name = p.Status["Name"]
		out = append(out, p)
	}
	return out
}

// vmHostProcs returns the two host processes of a world that is a VM: its VM
// monitor and its file server. There must be exactly these two.
func vmHostProcs(t *testing.T, d *testbed.Daemon, name string) (monitor, fileServer hostProc) {
	t.Helper()
	procs := worldHostProcs(t, d, name)
	for _, p := range procs {
		switch p.Name {
		case "virtiofsd":
			fileServer = p
		default:
			monitor = p
		}
	}
	if len(procs) != 2 || fileServer.Pid == 0 || monitor.Pid == 0 {
		t.Fatalf("a world that is a VM has exactly a VM monitor and a file server on the host; found %+v", procs)
	}
	return monitor, fileServer
}

// nsMount is one mount of a mount namespace.
type nsMount struct {
	Type    string // the file system type
	Options string // the options of this mount, as in mountinfo
}

func (m nsMount) has(option string) bool {
	for _, o := range strings.Split(m.Options, ",") {
		if o == option {
			return true
		}
	}
	return false
}

// mountNamespaceOf describes the whole mount namespace of a process, seen
// from the root of the namespace itself: every mount by its mount point,
// and every path outside the directories in skip with its kind ("d" a
// directory, "f" a file, "o" anything else).
//
// /proc/<pid>/root is not that. It shows the root a process has given
// itself, which for a file server is the directory it serves; what the
// process would find if it left that directory is only visible from here.
func mountNamespaceOf(t *testing.T, pid int, skip ...string) (map[string]nsMount, map[string]string) {
	t.Helper()
	// More names than this is somebody's whole file tree.
	const tooMany = 2000
	type result struct {
		mounts map[string]nsMount
		tree   map[string]string
		err    error
	}
	// Where this test process is. It must still be there afterwards.
	before, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	res := result{mounts: map[string]nsMount{}, tree: map[string]string{}}
	// The thread that does this moves into the other namespace. It is used
	// for nothing else and ends with the function, and it is never the main
	// thread of this process, which would stay there for good.
	sysx.OnOwnThread(func() {
		task, err := os.Open(fmt.Sprintf("/proc/self/task/%d", syscall.Gettid()))
		if err != nil {
			res.err = err
			return
		}
		defer task.Close()
		ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/mnt", pid))
		if err != nil {
			res.err = err
			return
		}
		defer ns.Close()
		// A thread may change its mount namespace only if no other thread
		// shares its root and current directory.
		if err := syscall.Unshare(syscall.CLONE_FS); err != nil {
			res.err = fmt.Errorf("unshare: %w", err)
			return
		}
		// setns: package syscall's table has no name for it.
		setns := uintptr(308)
		if runtime.GOARCH == "arm64" {
			setns = 268
		}
		if _, _, errno := syscall.RawSyscall(setns, ns.Fd(), syscall.CLONE_NEWNS, 0); errno != 0 {
			res.err = fmt.Errorf("setns: %w", errno)
			return
		}
		// The root of this thread is now the root of that namespace, and
		// its mount table, read through the descriptor from before, is the
		// table of that namespace from its root.
		fd, err := syscall.Openat(int(task.Fd()), "mountinfo", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			res.err = fmt.Errorf("mountinfo: %w", err)
			return
		}
		table := os.NewFile(uintptr(fd), "mountinfo")
		data, err := io.ReadAll(table)
		table.Close()
		if err != nil {
			res.err = err
			return
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			// id parent major:minor root mount-point options ... - type source super-options
			left, right, ok := strings.Cut(line, " - ")
			f, g := strings.Fields(left), strings.Fields(right)
			if !ok || len(f) < 6 || len(g) < 1 {
				res.err = fmt.Errorf("mountinfo line %q", line)
				return
			}
			res.mounts[f[4]] = nsMount{Type: g[0], Options: f[5]}
		}
		res.err = filepath.WalkDir("/", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == "/" {
				return nil
			}
			if len(res.tree) >= tooMany {
				return fmt.Errorf("more than %d names: this is a whole file tree", tooMany)
			}
			switch {
			case d.IsDir():
				res.tree[path] = "d"
			case d.Type().IsRegular():
				res.tree[path] = "f"
			default:
				res.tree[path] = "o"
			}
			for _, s := range skip {
				if path == s && d.IsDir() {
					return filepath.SkipDir
				}
			}
			return nil
		})
	})
	if after, err := os.Readlink("/proc/self/ns/mnt"); err != nil || after != before {
		t.Fatalf("looking into the mount namespace of pid %d moved this test process: it was in %s and is in %s (%v)", pid, before, after, err)
	}
	if res.err != nil {
		names := make([]string, 0, 40)
		for path := range res.tree {
			if strings.Count(path, "/") == 1 {
				names = append(names, path)
			}
		}
		sort.Strings(names)
		t.Errorf("the mount namespace of pid %d, from its root: %v; its root holds %v", pid, res.err, names)
	}
	return res.mounts, res.tree
}
