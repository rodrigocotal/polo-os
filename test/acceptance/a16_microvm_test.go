// Package acceptance holds the end-to-end acceptance tests A3 to A16.
package acceptance

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"polo/internal/microvm"
	"polo/internal/testbed"
)

// TestA16_MicroVM covers the stretch goal S1: microVM mode passing A4 to A14.
//
// The brief allows exactly two good outcomes: PASS when S1 is built and the
// criteria hold in microVM mode, or SKIPPED when /dev/kvm is absent.
//
// With /dev/kvm present, this test runs the acceptance tests of A4 to A14
// once more, every one of them and unchanged, in a sandbox of their own in
// which every polod runs with POLO_ISOLATION=microvm: every world is a
// virtual machine. Where a test looks at what a world is on the host, it
// asserts what must hold in this mode (see microVM in main_test.go). The
// criterion passes only if every one of those tests passes; one that is
// skipped is not a pass.
func TestA16_MicroVM(t *testing.T) {
	if microVM() {
		t.Fatal("A16 is the run in microVM mode; it does not run inside itself")
	}
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skipf("SKIP-REASON: /dev/kvm is absent on this machine (%v), so microVM mode (stretch S1) cannot run", err)
	}
	root, err := testbed.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	// What will run as hypervisor and guest kernel: the pinned files, or
	// nothing.
	pins, err := microvm.LoadPins()
	if err != nil {
		t.Fatal(err)
	}
	assets, err := pins.Verify(filepath.Join(root, ".cache", "microvm", runtime.GOARCH), runtime.GOARCH)
	if err != nil {
		t.Fatalf("this machine has /dev/kvm, so A4 to A14 must pass in microVM mode, but: %v", err)
	}

	const selected = `^(TestA(0[4-9]|1[0-4])_|TestWorlds_)`
	cmd := exec.Command("/proc/self/exe", "-test.run", selected, "-test.count=1", "-test.v", "-test.timeout=45m")
	for _, kv := range os.Environ() {
		// The run gets a sandbox of its own, not this one.
		if strings.HasPrefix(kv, "POLO_TESTBED_") || strings.HasPrefix(kv, isolationEnv+"=") {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	// The same binaries this run tests, with every world a VM.
	cmd.Env = append(cmd.Env, isolationEnv+"=microvm", prebuiltEnv+"="+bed.BinDir)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	began := time.Now()
	runErr := cmd.Run()
	took := time.Since(began).Round(time.Second)

	// What happened to each test, by criterion.
	result := regexp.MustCompile(`(?m)^--- (PASS|FAIL|SKIP): (Test(?:A(\d\d)|Worlds)_\S*)`)
	passed := map[string]int{}
	var failed, skipped []string
	total := 0
	for _, m := range result.FindAllStringSubmatch(out.String(), -1) {
		total++
		switch m[1] {
		case "PASS":
			key := "lifecycle"
			if m[3] != "" {
				key = "A" + strings.TrimLeft(m[3], "0")
			}
			passed[key]++
		case "FAIL":
			failed = append(failed, m[2])
		case "SKIP":
			skipped = append(skipped, m[2])
		}
	}
	if runErr != nil || len(failed) > 0 {
		t.Fatalf("in microVM mode (%s) the run ended with %v after %s; failed: %v\n%s", assets.Version, runErr, took, failed, nestedOutput(out.String(), failed))
	}
	if len(skipped) > 0 {
		t.Fatalf("in microVM mode these tests were skipped, and a skipped test is not a pass: %v", skipped)
	}
	var counts []string
	for n := 4; n <= 14; n++ {
		key := fmt.Sprintf("A%d", n)
		if passed[key] == 0 {
			t.Errorf("in microVM mode no test of %s ran", key)
		}
		counts = append(counts, fmt.Sprintf("%s %d", key, passed[key]))
	}
	t.Logf("evidence: with every world a virtual machine (%s; file server virtiofsd), all %d tests of A4 to A14 and of a world's life passed in %s, none skipped: %s, lifecycle %d",
		assets.Version, total, took, strings.Join(counts, ", "), passed["lifecycle"])
	// What those tests saw in this mode, in their own words: the evidence
	// each one recorded. The lines are marked like the output of a failed
	// run, so that none can be taken for a result of this run.
	var seen []string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "evidence: ") {
			seen = append(seen, strings.TrimSpace(line))
		}
	}
	if len(seen) == 0 {
		t.Errorf("in microVM mode no test recorded any evidence")
	}
	t.Logf("recorded by those tests in microVM mode:\n%s", nestedOutput(strings.Join(seen, "\n"), nil))
}

// nestedOutput returns the output of the tests that failed in the run in
// microVM mode, or the end of all of it if the run ended some other way.
// Each line is marked, so that it cannot be taken for a result of this run.
func nestedOutput(text string, failed []string) string {
	if len(failed) > 0 {
		var b strings.Builder
		for _, name := range failed {
			end := strings.Index(text, "--- FAIL: "+name)
			if end < 0 {
				continue
			}
			if start := strings.LastIndex(text[:end], "=== RUN   "+name); start >= 0 {
				b.WriteString(text[start:end])
			}
		}
		text = b.String()
	}
	if len(text) > 60000 {
		text = text[len(text)-60000:]
	}
	return "  microvm| " + strings.ReplaceAll(strings.TrimRight(text, "\n"), "\n", "\n  microvm| ")
}
