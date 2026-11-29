// Package repo holds the acceptance tests that look at the repository itself
// (A1) and at the build (A2). They need no root and no sandbox.
package repo

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// briefSHA256 is the SHA-256 of POLOOS_BRIEF.md as it was handed over. The
// brief must stay in the repository root unchanged.
const briefSHA256 = "d46674e62488d94ec429da9a8478ca15ea943087d7a1d15f278e127bc6faf5f2"

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

func git(t *testing.T, root string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "safe.directory=*", "-C", root}, args...)
	cmd := exec.Command("git", full...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}

func TestA01_Repository_GitWorkTreeAndBranch(t *testing.T) {
	root := repoRoot(t)
	if got := strings.TrimSpace(git(t, root, "rev-parse", "--is-inside-work-tree")); got != "true" {
		t.Fatalf("not inside a git work tree: %q", got)
	}
	head := strings.TrimSpace(git(t, root, "rev-parse", "HEAD"))
	branch := strings.TrimSpace(git(t, root, "rev-parse", "--abbrev-ref", "HEAD"))
	if branch == "HEAD" {
		// Detached checkout, as CI makes for pull requests: take the branch
		// name the CI system reports.
		for _, env := range []string{"GITHUB_HEAD_REF", "GITHUB_REF_NAME"} {
			if v := os.Getenv(env); v != "" {
				branch = v
				break
			}
		}
	}
	// The repository lives on main, or on the working branch a session was
	// started on. Session branches are created under "claude/"; any other
	// working branch can be named with POLO_CHECK_BRANCH.
	okBranch := branch == "main" ||
		strings.HasPrefix(branch, "claude/") ||
		(os.Getenv("POLO_CHECK_BRANCH") != "" && branch == os.Getenv("POLO_CHECK_BRANCH")) ||
		strings.HasPrefix(os.Getenv("GITHUB_REF"), "refs/pull/")
	if !okBranch {
		t.Fatalf("branch %q is neither main nor a session working branch", branch)
	}
	t.Logf("evidence: git work tree at HEAD %s on branch %q", head[:12], branch)
}

func TestA01_Repository_RequiredFiles(t *testing.T) {
	root := repoRoot(t)
	required := []string{
		"POLOOS_BRIEF.md",
		"README.md",
		"LICENSE",
		"CLAUDE.md",
		"Makefile",
		".gitignore",
		".devcontainer/devcontainer.json",
		".github/workflows/check.yml",
		"docs/DESIGN.md",
		"docs/THREAT_MODEL.md",
		"docs/ROADMAP.md",
		"docs/STATUS.md",
	}
	tracked := map[string]bool{}
	for _, f := range strings.Split(git(t, root, "ls-files"), "\n") {
		tracked[f] = true
	}
	for _, f := range required {
		st, err := os.Stat(filepath.Join(root, f))
		if err != nil || st.Size() == 0 {
			t.Errorf("required file %s is missing or empty", f)
			continue
		}
		if !tracked[f] {
			t.Errorf("required file %s is not committed", f)
		}
	}

	brief, err := os.ReadFile(filepath.Join(root, "POLOOS_BRIEF.md"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(brief)
	if got := hex.EncodeToString(sum[:]); got != briefSHA256 {
		t.Errorf("POLOOS_BRIEF.md was changed: sha256 %s, want %s", got, briefSHA256)
	}

	license, _ := os.ReadFile(filepath.Join(root, "LICENSE"))
	if !bytes.Contains(license, []byte("Apache License")) || !bytes.Contains(license, []byte("Version 2.0, January 2004")) {
		t.Error("LICENSE is not the Apache License 2.0")
	}

	makefile, _ := os.ReadFile(filepath.Join(root, "Makefile"))
	for _, target := range []string{"build", "test", "check", "demo", "rootfs"} {
		if !regexp.MustCompile(`(?m)^` + target + `:`).Match(makefile) {
			t.Errorf("Makefile has no %q target", target)
		}
	}
	workflow, _ := os.ReadFile(filepath.Join(root, ".github/workflows/check.yml"))
	if !bytes.Contains(workflow, []byte("make check")) {
		t.Error(".github/workflows/check.yml does not run make check")
	}
	if !t.Failed() {
		t.Logf("evidence: %d required files present and committed; the brief is byte-identical to the original", len(required))
	}
}

func TestA01_Repository_WorkingTreeClean(t *testing.T) {
	root := repoRoot(t)
	status := git(t, root, "status", "--porcelain")
	if strings.TrimSpace(status) != "" {
		t.Fatalf("working tree is not clean:\n%s", status)
	}
	t.Log("evidence: git status --porcelain printed nothing")
}

// secretPatterns are things that must never be committed. The patterns are
// written so that this file does not match them itself.
func secretPatterns() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		"PEM private key":        regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		"OpenSSH private key":    regexp.MustCompile("b3BlbnNzaC1rZXkt" + "djEAAAAA"),
		"age secret key":         regexp.MustCompile(`AGE-SECRET-KEY-1[0-9A-Z]{20,}`),
		"generated test secret":  regexp.MustCompile(`s3cr3t-[0-9a-f]{32}`),
		"AWS access key":         regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		"GitHub token":           regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`),
		"GitHub fine-grained":    regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}\b`),
		"Slack token":            regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{20,}\b`),
		"Anthropic key":          regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{24,}\b`),
		"Google API key":         regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		"Stripe live key":        regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}\b`),
		"JSON web token":         regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`),
		"private key file field": regexp.MustCompile(`"private_key"\s*:\s*"[^"]{40,}"`),
	}
}

func scan(patterns map[string]*regexp.Regexp, where string, data []byte) []string {
	var hits []string
	for name, re := range patterns {
		if re.Match(data) {
			hits = append(hits, fmt.Sprintf("%s in %s", name, where))
		}
	}
	return hits
}

func TestA01_Repository_NoSecretsInTreeOrHistory(t *testing.T) {
	root := repoRoot(t)
	patterns := secretPatterns()

	// Self-test: the scanner must catch a planted key and a planted test
	// secret, or a clean result would mean nothing.
	plantedKey := "-----BEGIN " + "EC PRIVATE KEY-----\nMHcCAQEE\n"
	plantedSecret := "token=" + "s3cr3t-" + strings.Repeat("0a", 16)
	if len(scan(patterns, "self-test", []byte(plantedKey))) == 0 || len(scan(patterns, "self-test", []byte(plantedSecret))) == 0 {
		t.Fatal("the secret scanner does not detect planted material")
	}

	var hits []string

	// 1. The tree: every tracked file as it is on disk.
	files := strings.Split(strings.TrimSpace(git(t, root, "ls-files")), "\n")
	for _, f := range files {
		if f == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatalf("tracked file %s: %v", f, err)
		}
		hits = append(hits, scan(patterns, "tree:"+f, data)...)
	}

	// 2. The history: every blob reachable from any ref, and every commit message.
	objects := strings.Split(strings.TrimSpace(git(t, root, "rev-list", "--objects", "--all")), "\n")
	blobs := 0
	for _, line := range objects {
		id, path, _ := strings.Cut(line, " ")
		if id == "" {
			continue
		}
		if kind := strings.TrimSpace(git(t, root, "cat-file", "-t", id)); kind != "blob" {
			continue
		}
		blobs++
		data := git(t, root, "cat-file", "blob", id)
		hits = append(hits, scan(patterns, "history:"+id[:12]+":"+path, []byte(data))...)
	}
	messages := git(t, root, "log", "--all", "--format=%H%n%B")
	hits = append(hits, scan(patterns, "commit messages", []byte(messages))...)

	if len(hits) > 0 {
		t.Fatalf("secret material found:\n  %s", strings.Join(hits, "\n  "))
	}
	if blobs == 0 {
		t.Fatal("no blobs found in history; the scan did not run")
	}
	t.Logf("evidence: scanned %d tracked files, %d blobs in history and all commit messages; no private keys or test secrets", len(files), blobs)
}

// TestRepo_NameForms enforces section 1 of the brief: the working name
// appears only in five forms, so a rename is a plain search-and-replace.
func TestRepo_NameForms(t *testing.T) {
	root := repoRoot(t)
	// The patterns are assembled from the lower-case name so that this file
	// passes its own check and takes part in a rename like any other.
	name := "polo"
	upper := strings.ToUpper(name)
	title := upper[:1] + name[1:]
	// Remove every permitted form; whatever still contains the name is an error.
	permitted := regexp.MustCompile(strings.Join([]string{
		regexp.QuoteMeta(upper + "OS_BRIEF.md"),        // the brief's own file name
		regexp.QuoteMeta("gate." + name + ".internal"), // the address inside a world
		title + "OS",        // the product
		upper + "_",         // environment variables
		`\b` + name + `d\b`, // the daemon
		`\b` + name + `\b`,  // the owner's tool
	}, "|"))
	leftover := regexp.MustCompile(`(?i)[A-Za-z0-9_.-]*` + name + `[A-Za-z0-9_.-]*`)
	var bad []string
	for _, f := range strings.Split(strings.TrimSpace(git(t, root, "ls-files")), "\n") {
		if f == "" || f == "POLOOS_BRIEF.md" {
			continue
		}
		if permitted.ReplaceAllString(f, "") != f && leftover.MatchString(permitted.ReplaceAllString(f, "")) {
			bad = append(bad, "path "+f)
		}
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			continue // binary
		}
		for i, line := range strings.Split(string(data), "\n") {
			rest := permitted.ReplaceAllString(line, "")
			if m := leftover.FindString(rest); m != "" {
				bad = append(bad, fmt.Sprintf("%s:%d: %q", f, i+1, m))
			}
		}
	}
	if len(bad) > 0 {
		t.Fatalf("the working name appears outside its five permitted forms:\n  %s", strings.Join(bad, "\n  "))
	}
}

func goTool(t *testing.T, root string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestA02_Build_StaticBinaries(t *testing.T) {
	root := repoRoot(t)
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	for _, arch := range []string{"amd64", "arm64"} {
		out := t.TempDir()
		env := []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch}
		if msg, err := goTool(t, root, env, "build", "-trimpath", "-o", out+"/", "./cmd/polod", "./cmd/polo"); err != nil {
			t.Fatalf("build for linux/%s failed: %v\n%s", arch, err, msg)
		}
		for _, name := range []string{"polod", "polo"} {
			path := filepath.Join(out, name)
			f, err := elf.Open(path)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if f.Machine != machines[arch] {
				t.Errorf("%s for %s has machine %v", name, arch, f.Machine)
			}
			for _, p := range f.Progs {
				if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
					t.Errorf("%s for %s is not static: it has a %v segment", name, arch, p.Type)
				}
			}
			if libs, _ := f.ImportedLibraries(); len(libs) > 0 {
				t.Errorf("%s for %s links shared libraries: %v", name, arch, libs)
			}
			f.Close()
			st, _ := os.Stat(path)
			t.Logf("evidence: %s linux/%s is a static ELF (%v, no interpreter, no dynamic section), %d bytes", name, arch, machines[arch], st.Size())
		}
	}
}

func TestA02_Build_VetClean(t *testing.T) {
	root := repoRoot(t)
	for _, arch := range []string{"amd64", "arm64"} {
		out, err := goTool(t, root, []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch}, "vet", "./...")
		if err != nil || strings.TrimSpace(out) != "" {
			t.Fatalf("go vet for linux/%s is not clean: %v\n%s", arch, err, out)
		}
	}
	ver, _ := goTool(t, root, nil, "version")
	t.Logf("evidence: go vet ./... printed nothing for linux/amd64 and linux/arm64 (%s)", strings.TrimSpace(ver))
}

func TestA02_Build_StandardLibraryOnly(t *testing.T) {
	root := repoRoot(t)
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(gomod, []byte("require")) {
		t.Fatal("go.mod has a require directive; code inside polod uses the standard library only (see docs/DEPENDENCIES.md for the process)")
	}
	if _, err := os.Stat(filepath.Join(root, "go.sum")); err == nil {
		t.Fatal("go.sum exists; no third-party modules are expected")
	}
	t.Log("evidence: go.mod has no require directive and there is no go.sum")
}
