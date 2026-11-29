package repo

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A15 Demo and docs, the second half: the documents listed in M0 are
// complete. "Complete" is checked against what the brief asks of each one,
// and for the status file against what M9 asks: every milestone with what
// was built and what was cut, every acceptance criterion with its result,
// and every subagent with its model.

func read(t *testing.T, root, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(data)
}

// section returns the text of the markdown section whose heading line
// starts with heading, up to the next heading of the same or a higher level.
func section(doc, heading string) (string, bool) {
	level := strings.Index(heading, " ")
	lines := strings.Split(doc, "\n")
	start := -1
	for i, line := range lines {
		if start < 0 {
			if strings.HasPrefix(line, heading) {
				start = i + 1
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			if l := strings.Index(line, " "); l > 0 && l <= level && strings.Trim(line[:l], "#") == "" {
				return strings.Join(lines[start:i], "\n"), true
			}
		}
	}
	if start < 0 {
		return "", false
	}
	return strings.Join(lines[start:], "\n"), true
}

func wantAll(t *testing.T, name, text string, phrases ...string) {
	t.Helper()
	for _, p := range phrases {
		if !strings.Contains(text, p) {
			t.Errorf("%s does not contain %q", name, p)
		}
	}
}

func TestA15_Docs_Complete(t *testing.T) {
	root := repoRoot(t)

	// README: what it is and a quickstart.
	readme := read(t, root, "README.md")
	wantAll(t, "README.md", readme, "PoloOS", "## Quickstart", "make build", "make rootfs", "make check", "make demo",
		"development boundary", "microVM", "docs/DESIGN.md", "docs/THREAT_MODEL.md", "docs/ROADMAP.md", "docs/STATUS.md", "Apache-2.0")

	// LICENSE: Apache-2.0, the whole text.
	license := read(t, root, "LICENSE")
	wantAll(t, "LICENSE", license, "Apache License", "Version 2.0, January 2004", "END OF TERMS AND CONDITIONS")

	// CLAUDE.md: the commands, and the rules of section 3 of the brief.
	claude := read(t, root, "CLAUDE.md")
	wantAll(t, "CLAUDE.md", claude, "make build", "make test", "make check", "make demo", "make rootfs", "go vet",
		"**Platform.**", "**Overlay inside containers.**", "**Language and dependencies.**", "**Order.**",
		"**Security tests come first.**", "**Never weaken a control to get a pass.**", "**No real accounts or data.**",
		"**Stay in this folder.**", "**Downloads.**", "**Current specifications.**", "**The name.**", "**Trust boundaries.**",
		"## Models for subagents and workflows", "`haiku`", "`sonnet`", "## Report")

	// Makefile, dev container, workflow, .gitignore.
	makefile := read(t, root, "Makefile")
	for _, target := range []string{"build", "test", "check", "demo", "rootfs"} {
		if !regexp.MustCompile(`(?m)^` + target + `:`).MatchString(makefile) {
			t.Errorf("the Makefile has no %s target", target)
		}
	}
	wantAll(t, ".devcontainer/devcontainer.json", read(t, root, ".devcontainer/devcontainer.json"), "privileged")
	read(t, root, ".devcontainer/Dockerfile")
	wantAll(t, ".github/workflows/check.yml", read(t, root, ".github/workflows/check.yml"), "ubuntu", "make check")
	wantAll(t, ".gitignore", read(t, root, ".gitignore"), "/bin/", "/.cache/")

	// DESIGN: the v0.3 design, every part of the slice, the trust
	// boundaries, and the hard problems stated plainly.
	design := read(t, root, "docs/DESIGN.md")
	for _, heading := range []string{
		"## 1. The v0.3 design", "## 2. Trust boundaries", "## 3. Processes and channels", "## 4. Worlds",
		"## 5. The gatekeeper", "## 6. Vault and surrogates", "## 7. Approvals and grants", "## 8. Taint and quarantine",
		"## 9. Connectors, outbox, journal", "## 10. The agent API", "## 11. The record", "## 12. Known hard problems",
	} {
		body, ok := section(design, heading)
		if !ok || len(strings.Fields(body)) < 60 {
			t.Errorf("docs/DESIGN.md: section %q is missing or has only %d words", heading, len(strings.Fields(body)))
		}
	}
	hardProblems := []string{
		"Sent mail and payments stay final. The outbox only buys a delay.",
		"intercepting encrypted traffic",
		"tainted most of the time",
		"Prompt injection is contained, not solved.",
	}
	wantAll(t, "docs/DESIGN.md", strings.Join(strings.Fields(design), " "), hardProblems...)
	wantAll(t, "docs/DESIGN.md", design, "development boundary", "microVM", "gate.polo.internal")

	// THREAT_MODEL: for every control what it claims and what it does not.
	threat := read(t, root, "docs/THREAT_MODEL.md")
	for _, heading := range []string{
		"### 4.1 World isolation", "### 4.2 The gatekeeper", "### 4.3 Vault and surrogates", "### 4.4 Approvals and grants",
		"### 4.5 Taint and quarantine", "### 4.6 Connectors, outbox, journal and rollback", "### 4.7 The record",
	} {
		body, ok := section(threat, heading)
		if !ok || !strings.Contains(body, "**Claim.**") || !strings.Contains(body, "**Not claimed.**") {
			t.Errorf("docs/THREAT_MODEL.md: section %q is missing, or lacks its claim or what it does not claim", heading)
		}
	}
	wantAll(t, "docs/THREAT_MODEL.md", strings.Join(strings.Fields(threat), " "), append(hardProblems,
		"## 1. What is protected", "## 2. Who the adversary is", "## 3. Trust boundaries", "development boundary", "microVM", "The kernel is shared")...)

	// ROADMAP: everything the brief says is not in this slice.
	roadmap := strings.Join(strings.Fields(read(t, root, "docs/ROADMAP.md")), " ")
	wantAll(t, "docs/ROADMAP.md", roadmap,
		"Bootable immutable host image and its updates", "TPM-sealed keys and measured boot",
		"Enrolment and account linking by scanned code", "The approval app", "Agent identity certificates and fleet policy distribution",
		"Suspend and wake of idle worlds, and checkpoints of process memory", "Real mail, calendar or payment connectors",
		"Running a real agent harness or language model", "Confidential VMs", "S1", "S2")

	// STATUS: for each milestone what was built, what was cut and why.
	status := read(t, root, "docs/STATUS.md")
	for n := 0; n <= 9; n++ {
		body, ok := section(status, fmt.Sprintf("### M%d ", n))
		switch {
		case !ok:
			t.Errorf("docs/STATUS.md has no section for M%d", n)
		case !strings.Contains(body, "**Built.**") || !strings.Contains(body, "**Cut"):
			t.Errorf("docs/STATUS.md: the section for M%d does not say what was built and what was cut", n)
		case len(strings.Fields(body)) < 40:
			t.Errorf("docs/STATUS.md: the section for M%d has only %d words", n, len(strings.Fields(body)))
		}
		row := regexp.MustCompile(fmt.Sprintf(`(?m)^\| M%d [^|]*\| ([^|]*)\|`, n)).FindStringSubmatch(status)
		if row == nil || strings.TrimSpace(row[1]) != "done" {
			t.Errorf("docs/STATUS.md: the milestone table does not list M%d as done: %v", n, row)
		}
	}
	for _, stretch := range []string{"S1", "S2"} {
		if !regexp.MustCompile(`(?m)^\| ` + stretch + ` [^|]*\| (built|not built)[^|]*\|`).MatchString(status) {
			t.Errorf("docs/STATUS.md: the milestone table does not say whether %s was built", stretch)
		}
	}
	// Every acceptance criterion with its result.
	criteria, ok := section(status, "## Acceptance criteria")
	if !ok {
		t.Fatal("docs/STATUS.md has no section on the acceptance criteria")
	}
	for n := 1; n <= 16; n++ {
		row := regexp.MustCompile(fmt.Sprintf(`(?m)^\| A%d [^|]*\| ([^|]*)\|`, n)).FindStringSubmatch(criteria)
		if row == nil {
			t.Errorf("docs/STATUS.md: the acceptance table has no row for A%d", n)
			continue
		}
		result := strings.TrimSpace(row[1])
		if n <= 15 && !strings.HasPrefix(result, "PASS") {
			t.Errorf("docs/STATUS.md: A%d is listed as %q, not PASS", n, result)
		}
		if n == 16 && !strings.HasPrefix(result, "PASS") && !strings.HasPrefix(result, "SKIPPED") {
			t.Errorf("docs/STATUS.md: A16 is listed as %q, neither PASS nor SKIPPED", result)
		}
	}
	// Every subagent and workflow stage with its model, or the word none.
	delegation, ok := section(status, "## Delegation")
	if !ok {
		t.Fatal("docs/STATUS.md has no Delegation section")
	}
	entries := regexp.MustCompile(`(?m)^- \*\*`).FindAllStringIndex(delegation, -1)
	if len(entries) == 0 && !regexp.MustCompile(`(?i)\bnone\b`).MatchString(delegation) {
		t.Error("docs/STATUS.md: the Delegation section lists no subagent and does not say none")
	}
	for i, at := range entries {
		end := len(delegation)
		if i+1 < len(entries) {
			end = entries[i+1][0]
		}
		// Whatever way the lines are wrapped.
		entry := strings.Join(strings.Fields(delegation[at[0]:end]), " ")
		if !strings.Contains(entry, "Model asked for:") || !strings.Contains(entry, "Why:") || !strings.Contains(entry, "Task:") {
			t.Errorf("docs/STATUS.md: a Delegation entry lacks its task, its model or the reason:\n%s", entry)
		}
	}

	// Nothing left unfinished in any of them.
	for name, text := range map[string]string{
		"README.md": readme, "CLAUDE.md": claude, "docs/DESIGN.md": design, "docs/THREAT_MODEL.md": threat,
		"docs/ROADMAP.md": roadmap, "docs/STATUS.md": status,
	} {
		for _, mark := range []string{"TODO", "TBD", "FIXME", "XXX", "to be written", "not started", "in progress", "no tests yet"} {
			if strings.Contains(text, mark) {
				t.Errorf("%s still says %q", name, mark)
			}
		}
	}
	// A blockers file, if there is one, is linked from the status file.
	if _, err := os.Stat(filepath.Join(root, "docs", "BLOCKERS.md")); err == nil && !strings.Contains(status, "docs/BLOCKERS.md") {
		t.Error("docs/BLOCKERS.md exists but docs/STATUS.md does not point to it")
	}
	t.Logf("evidence: README, LICENSE, CLAUDE.md, Makefile, dev container, workflow and .gitignore are present with what the brief asks of each; DESIGN has its 12 sections; THREAT_MODEL states a claim and a non-claim for each of 7 controls; ROADMAP lists the 9 things left out and both stretch goals; STATUS has built and cut for M0 to M9, a result for A1 to A16 and %d delegation entries with task, model and reason", len(entries))
}
