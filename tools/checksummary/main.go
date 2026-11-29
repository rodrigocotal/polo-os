// Command checksummary runs a "go test -json" command, prints the test
// output as it arrives, and finishes with one line per acceptance criterion.
//
//	checksummary -- go test -count=1 -json ./...
//
// A criterion passes only if at least one test named TestA<nn>_... exists
// for it and every such test (and subtest) passed. A skipped test is not a
// pass. The only criterion that may be reported as SKIPPED is the microVM
// stretch goal, and only with the reason the test printed.
//
// The exit status is zero only if every required criterion passed and no
// test or package failed.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

type criterion struct {
	id      int
	name    string
	stretch bool
}

var criteria = []criterion{
	{1, "Repository", false},
	{2, "Build", false},
	{3, "Record", false},
	{4, "Isolation", false},
	{5, "Rollback", false},
	{6, "Forks", false},
	{7, "Default deny", false},
	{8, "Policy and TLS", false},
	{9, "Private addresses", false},
	{10, "Surrogates", false},
	{11, "Grants", false},
	{12, "Circuit breaker", false},
	{13, "Taint", false},
	{14, "Outbox and journal", false},
	{15, "Demo and docs", false},
	{16, "MicroVM (stretch)", true},
}

// event is one line of "go test -json" output.
type event struct {
	Action     string `json:"Action"`
	Package    string `json:"Package"`
	ImportPath string `json:"ImportPath"`
	Test       string `json:"Test"`
	Output     string `json:"Output"`
}

type tally struct {
	tests   map[string]string // top-level test name -> pass | fail | skip
	subSkip []string          // skipped subtests
	subFail []string
	reason  string // skip reason, when one was printed
}

var (
	testName   = regexp.MustCompile(`^TestA(\d{2})_`)
	skipReason = regexp.MustCompile(`SKIP-REASON: (.*)`)
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: checksummary -- go test -json ...")
		os.Exit(2)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "checksummary:", err)
		os.Exit(2)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "checksummary:", err)
		os.Exit(2)
	}

	tallies := map[int]*tally{}
	for _, c := range criteria {
		tallies[c.id] = &tally{tests: map[string]string{}}
	}
	var failures []string
	totalTests, totalPass := 0, 0

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		line := sc.Bytes()
		var ev event
		if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &ev) != nil {
			fmt.Println(string(line))
			continue
		}
		switch ev.Action {
		case "output", "build-output":
			fmt.Print(ev.Output)
		}
		pkg := ev.Package
		if pkg == "" {
			pkg = ev.ImportPath
		}
		if ev.Test == "" {
			if ev.Action == "fail" || ev.Action == "build-fail" {
				failures = append(failures, "package "+pkg)
			}
			continue
		}
		top, _, isSub := strings.Cut(ev.Test, "/")
		if !isSub {
			switch ev.Action {
			case "pass":
				totalTests++
				totalPass++
			case "fail":
				totalTests++
				failures = append(failures, pkg+" "+ev.Test)
			case "skip":
				totalTests++
			}
		}
		m := testName.FindStringSubmatch(top)
		if m == nil {
			continue
		}
		var id int
		fmt.Sscanf(m[1], "%d", &id)
		t, ok := tallies[id]
		if !ok {
			continue
		}
		switch ev.Action {
		case "output":
			if r := skipReason.FindStringSubmatch(ev.Output); r != nil {
				t.reason = strings.TrimSpace(r[1])
			}
		case "pass", "fail", "skip":
			if isSub {
				if ev.Action == "skip" {
					t.subSkip = append(t.subSkip, ev.Test)
				}
				if ev.Action == "fail" {
					t.subFail = append(t.subFail, ev.Test)
				}
			} else {
				t.tests[top] = ev.Action
			}
		}
	}
	scanErr := sc.Err()
	runErr := cmd.Wait()

	fmt.Println()
	fmt.Println("==================== acceptance summary ====================")
	required, requiredPass := 0, 0
	stretchLine := ""
	ok := true
	for _, c := range criteria {
		status, detail := judge(c, tallies[c.id])
		fmt.Printf("A%-3d %-20s %-8s %s\n", c.id, c.name, status, detail)
		if c.stretch {
			stretchLine = fmt.Sprintf("A%d %s", c.id, status)
			if status != "PASS" && status != "SKIPPED" {
				ok = false
			}
			continue
		}
		required++
		if status == "PASS" {
			requiredPass++
		} else {
			ok = false
		}
	}
	fmt.Println("============================================================")
	fmt.Printf("%d of %d required criteria PASS; %s; %d of %d tests passed\n",
		requiredPass, required, stretchLine, totalPass, totalTests)

	if len(failures) > 0 {
		sort.Strings(failures)
		fmt.Println("failures:")
		for _, f := range failures {
			fmt.Println("  " + f)
		}
		ok = false
	}
	if scanErr != nil {
		fmt.Println("checksummary: reading test output:", scanErr)
		ok = false
	}
	if runErr != nil {
		fmt.Println("checksummary: test command:", runErr)
		ok = false
	}
	if !ok {
		os.Exit(1)
	}
}

func judge(c criterion, t *tally) (status, detail string) {
	if len(t.tests) == 0 {
		return "FAIL", "no tests found for this criterion"
	}
	pass, fail, skip := 0, 0, 0
	for _, r := range t.tests {
		switch r {
		case "pass":
			pass++
		case "fail":
			fail++
		case "skip":
			skip++
		}
	}
	switch {
	case fail > 0 || len(t.subFail) > 0:
		return "FAIL", fmt.Sprintf("%d of %d tests failed", fail, len(t.tests))
	case c.stretch && skip == len(t.tests):
		reason := t.reason
		if reason == "" {
			reason = "no reason printed"
		}
		return "SKIPPED", reason
	case skip > 0 || len(t.subSkip) > 0:
		return "FAIL", fmt.Sprintf("%d tests and %d subtests were skipped; a skip is not a pass", skip, len(t.subSkip))
	}
	return "PASS", fmt.Sprintf("%d tests", pass)
}
