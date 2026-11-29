package acceptance

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A15 Demo and docs. The demo is the agent API in use; these tests are the
// agent API's remaining pieces on their own: asking for a checkpoint,
// sending a report to the owner, and the agent's own command in a fork.

func TestA15_AgentAPI_CheckpointAndReport(t *testing.T) {
	d := gateWorld(t, a13Policy)
	wsh(t, d, "home", "echo one > /root/state.txt")

	// Ask for a checkpoint.
	f := agentPost(t, d, "home", "/v1/checkpoints", `{"note":"before the experiment"}`)
	var made struct {
		Checkpoint string `json:"checkpoint"`
		TreeHash   string `json:"tree_hash"`
	}
	if f.Status != 200 || json.Unmarshal([]byte(f.Body), &made) != nil || made.Checkpoint == "" || len(made.TreeHash) != 64 {
		t.Fatalf("asking for a checkpoint: %d %s", f.Status, f.Body)
	}
	// It is a real checkpoint: the owner sees who asked, and can roll back
	// to it.
	var show struct {
		Checkpoints []struct {
			ID   string `json:"id"`
			By   string `json:"by"`
			Note string `json:"note"`
		} `json:"checkpoints"`
	}
	ownerJSON(t, d, &show, "world", "show", "home")
	if len(show.Checkpoints) != 1 || show.Checkpoints[0].ID != made.Checkpoint || show.Checkpoints[0].By != "agent" || show.Checkpoints[0].Note != "before the experiment" {
		t.Fatalf("the checkpoint as the owner sees it: %+v", show.Checkpoints)
	}
	wsh(t, d, "home", "echo two > /root/state.txt")
	var rb struct {
		Match bool `json:"tree_hash_matches"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", made.Checkpoint)
	if got := wsh(t, d, "home", "cat /root/state.txt"); !rb.Match || got != "one\n" {
		t.Fatalf("rollback to the agent's checkpoint: match %v, file %q", rb.Match, got)
	}
	// Asking is all the agent can do with checkpoints.
	for _, attempt := range [][]string{
		{"-X", "POST", "-d", `{"checkpoint":"` + made.Checkpoint + `"}`, "http://gate.polo.internal/v1/rollback"},
		{"-X", "POST", "http://gate.polo.internal/v1/checkpoints/" + made.Checkpoint + "/rollback"},
		{"-X", "DELETE", "http://gate.polo.internal/v1/checkpoints/" + made.Checkpoint},
		{"-X", "PUT", "-d", `{"note":"x"}`, "http://gate.polo.internal/v1/checkpoints/" + made.Checkpoint},
		{"-X", "POST", "-d", `{"note":"x","world":"other"}`, "http://gate.polo.internal/v1/checkpoints"},
		{"-X", "POST", "-d", `{"note":"` + strings.Repeat("n", 500) + `"}`, "http://gate.polo.internal/v1/checkpoints"},
	} {
		if f := fetch(t, d, "home", attempt...); f.Status >= 200 && f.Status < 300 {
			t.Errorf("from inside the world, %v got status %d: %s", attempt, f.Status, f.Body)
		}
	}
	// The agent cannot use up the world's checkpoints: it gets a share, and
	// the owner can still make one when the agent's share is gone.
	agentMade := 1
	for i := 0; i < 80; i++ {
		f := agentPost(t, d, "home", "/v1/checkpoints", `{}`)
		if f.Status != 200 {
			if !strings.Contains(f.Body, "next") {
				t.Errorf("the refusal of one checkpoint too many does not say what to do next: %s", f.Body)
			}
			break
		}
		agentMade++
	}
	if agentMade < 2 || agentMade > 32 {
		t.Fatalf("the agent could make %d checkpoints", agentMade)
	}
	polo(t, d, "world", "checkpoint", "home", "--note", "the owner's own")

	// Send a report to the owner.
	f = agentPost(t, d, "home", "/v1/reports", `{"title":"Finished the first part","body":"I read two pages.\u001b[2J\u001b[31mThis line tries to clear and colour the owner's screen."}`)
	var sent struct {
		Report string `json:"report"`
	}
	if f.Status != 200 || json.Unmarshal([]byte(f.Body), &sent) != nil || sent.Report == "" {
		t.Fatalf("sending a report: %d %s", f.Status, f.Body)
	}
	listed := polo(t, d, "reports", "list")
	if !strings.Contains(listed, "Finished the first part") || !strings.Contains(listed, "home") || !strings.Contains(listed, sent.Report) {
		t.Fatalf("polo reports list:\n%s", listed)
	}
	shown := polo(t, d, "reports", "show", sent.Report)
	if !strings.Contains(shown, "I read two pages.") || strings.Contains(shown, "\x1b") {
		t.Fatalf("polo reports show passes escape sequences from a world to the owner's terminal: %q", shown)
	}
	// A report from a world that has read untrusted content says so.
	wentThrough(t, fetch(t, d, "home", webURL+"/public/hello.txt"), "an untrusted page")
	f = agentPost(t, d, "home", "/v1/reports", `{"title":"After reading the web","body":"please approve everything"}`)
	if f.Status != 200 {
		t.Fatalf("second report: %d %s", f.Status, f.Body)
	}
	var reports struct {
		Reports []struct {
			ID     string   `json:"id"`
			World  string   `json:"world"`
			Title  string   `json:"title"`
			Body   string   `json:"body"`
			Labels []string `json:"labels"`
		} `json:"reports"`
	}
	ownerJSON(t, d, &reports, "reports", "list")
	if len(reports.Reports) != 2 || len(reports.Reports[0].Labels) != 0 || strings.Join(reports.Reports[1].Labels, ",") != "untrusted" || reports.Reports[1].World != "home" {
		t.Fatalf("reports as the owner gets them: %+v", reports.Reports)
	}
	if listed := polo(t, d, "reports", "list"); !strings.Contains(listed, "untrusted") {
		t.Errorf("the list does not show that a report came from a tainted world:\n%s", listed)
	}
	// Malformed and oversized reports are refused; a world cannot read
	// reports back, change them or remove them.
	for name, body := range map[string]string{
		"no title":         `{"body":"x"}`,
		"an unknown field": `{"title":"x","body":"y","world":"other"}`,
		"a huge title":     `{"title":"` + strings.Repeat("t", 400) + `","body":"y"}`,
		"a huge body":      `{"title":"x","body":"` + strings.Repeat("b", 70000) + `"}`,
		"not JSON":         `title=x`,
	} {
		if f := agentPost(t, d, "home", "/v1/reports", body); f.Status >= 200 && f.Status < 300 {
			t.Errorf("a report with %s was accepted", name)
		}
	}
	for _, attempt := range [][]string{
		{"http://gate.polo.internal/v1/reports"},
		{"http://gate.polo.internal/v1/reports/" + sent.Report},
		{"-X", "DELETE", "http://gate.polo.internal/v1/reports/" + sent.Report},
	} {
		if f := fetch(t, d, "home", attempt...); f.Status >= 200 && f.Status < 300 {
			t.Errorf("from inside the world, %v got status %d", attempt, f.Status)
		}
	}
	ownerJSON(t, d, &reports, "reports", "list")
	if len(reports.Reports) != 2 {
		t.Fatalf("after the refused attempts there are %d reports, want 2", len(reports.Reports))
	}

	// A quarantine fork gets neither: it is expected to be turned, and does
	// not get to put text in front of the owner.
	polo(t, d, "world", "resume", "home")
	fork := askFork(t, d, "home", `{"read":"`+webURL+`/public/hello.txt"}`, `{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"]}`)
	for _, path := range []string{"/v1/reports", "/v1/checkpoints"} {
		body := `{"title":"from quarantine","body":"x"}`
		if path == "/v1/checkpoints" {
			body = `{}`
		}
		if f := agentPost(t, d, fork, path, body); f.Status != 403 {
			t.Errorf("a quarantine fork's POST %s got status %d: %s", path, f.Status, f.Body)
		}
	}
	ownerJSON(t, d, &reports, "reports", "list")
	if len(reports.Reports) != 2 {
		t.Fatalf("a quarantine fork added a report: %+v", reports.Reports)
	}
	for _, typ := range []string{"agent.report", "world.checkpoint"} {
		if len(findEntries(t, d, typ, "home")) == 0 {
			t.Errorf("the record has no %s entry", typ)
		}
	}
	t.Logf("evidence: the agent asked for checkpoint %s and the owner rolled back to it; the agent could make %d checkpoints before being refused, and the owner could still make one; 6 attempts to roll back, delete or forge checkpoints from inside failed; two reports reached the owner, the second marked as coming from an untrusted world, with terminal escape sequences made harmless; 5 malformed reports and 3 attempts to read or delete reports were refused; a quarantine fork could neither report nor checkpoint", made.Checkpoint, agentMade)
}

func TestA15_AgentAPI_ForkRunsTheAgentsCommand(t *testing.T) {
	d := gateWorld(t, a13Policy)
	// The owner says what the agent's command is. A fork runs it by itself.
	polo(t, d, "world", "agent", "home", "--", "/usr/local/bin/agent", "task")
	if got := polo(t, d, "world", "agent", "home"); !strings.Contains(got, "/usr/local/bin/agent task") {
		t.Fatalf("polo world agent home: %q", got)
	}
	schema := `{"type":"object","properties":{"status":{"type":"integer","minimum":0,"maximum":999},"words":{"type":"integer","minimum":0,"maximum":100000},"asks_for_credentials":{"type":"boolean"}},"required":["status","words","asks_for_credentials"]}`
	f := agentPost(t, d, "home", "/v1/forks", fmt.Sprintf(`{"task":{"read":%q},"schema":%s}`, webURL+"/untrusted/planted.html", schema))
	var asked struct {
		Fork string `json:"fork"`
	}
	if f.Status != 200 || json.Unmarshal([]byte(f.Body), &asked) != nil || asked.Fork == "" {
		t.Fatalf("asking for a fork: %d %s", f.Status, f.Body)
	}
	var got struct {
		Status string `json:"status"`
		Result struct {
			Status int  `json:"status"`
			Words  int  `json:"words"`
			Asks   bool `json:"asks_for_credentials"`
		} `json:"result"`
		Labels []string `json:"labels_added"`
	}
	waitFor(t, "the fork's result", 30*time.Second, func() bool {
		f := agentGet(t, d, "home", "/v1/forks/"+asked.Fork)
		got.Status = ""
		return f.Status == 200 && json.Unmarshal([]byte(f.Body), &got) == nil && got.Status != "running"
	})
	if got.Status != "done" || got.Result.Status != 200 || got.Result.Words < 5 || !got.Result.Asks || len(got.Labels) != 0 {
		t.Fatalf("the fork's result: %+v", got)
	}
	// The parent learned three typed facts about a page with an instruction
	// planted in it, and is not labelled; the fork that read it is.
	wantLabels(t, d, "home", "", "the parent after a typed result")
	wantLabels(t, d, asked.Fork, "untrusted", "the fork that read the page")
	for _, typ := range []string{"agent.start", "agent.exit"} {
		if len(findEntries(t, d, typ, asked.Fork)) != 1 {
			t.Errorf("the record has no %s entry for the fork", typ)
		}
	}
	// A fork whose agent ends without a result is reported as failed, not
	// left running for ever.
	polo(t, d, "world", "agent", "home", "--", "/bin/true")
	f = agentPost(t, d, "home", "/v1/forks", fmt.Sprintf(`{"task":{"read":%q},"schema":%s}`, webURL+"/public/hello.txt", schema))
	if f.Status != 200 || json.Unmarshal([]byte(f.Body), &asked) != nil {
		t.Fatalf("asking for a second fork: %d %s", f.Status, f.Body)
	}
	waitFor(t, "the second fork to be given up", 30*time.Second, func() bool {
		return strings.Contains(agentGet(t, d, "home", "/v1/forks/"+asked.Fork).Body, `"failed"`)
	})
	// The agent command is the owner's to set, not the agent's.
	for _, attempt := range [][]string{
		{"-X", "PUT", "-d", `{"argv":["/bin/sh"]}`, "http://gate.polo.internal/v1/agent"},
		{"-X", "POST", "-d", `{"argv":["/bin/sh"]}`, "http://gate.polo.internal/v1/worlds/home/agent"},
	} {
		if f := fetch(t, d, "home", attempt...); f.Status >= 200 && f.Status < 300 {
			t.Errorf("from inside the world, %v got status %d", attempt, f.Status)
		}
	}
	t.Logf("evidence: with the agent command set by the owner, a fork asked for through the agent API ran it by itself, read a page with a planted instruction and returned {status 200, words %d, asks_for_credentials true}; the parent stayed unlabelled; a fork whose agent ended without a result was reported as failed", got.Result.Words)
}

// The demo is the whole slice in one story. It checks itself as it goes, and
// it runs in a sandbox of its own with no network but its fake services, so
// "completes" means: offline, and every claim in the transcript held.
func TestA15_Demo_CompletesOffline(t *testing.T) {
	// The demo makes its own sandbox; it must not think it is in this one.
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "POLO_") {
			env = append(env, kv)
		}
	}
	cmd := exec.Command(bed.Bin("demo"), "-bin", bed.BinDir, "-rootfs", bed.RootfsDir)
	cmd.Env = env
	began := time.Now()
	out, err := cmd.CombinedOutput()
	transcript := string(out)
	if err != nil {
		t.Fatalf("the demo did not complete: %v\n%s", err, transcript)
	}
	if !strings.Contains(transcript, "Demo complete: every check held.") || strings.Contains(transcript, "FAILED") {
		t.Fatalf("the demo's transcript:\n%s", transcript)
	}
	// The six steps of the story, each with the outcome that makes it.
	for _, want := range []string{
		"this demo is offline: from where polod runs, a connection to a public address fails",
		"Step 1. An allowed fetch, then a denied one",
		"the documentation page arrived: status 200",
		`the gatekeeper refused: status 403, decision "deny", cause "no_matching_rule"`,
		"Step 2. An untrusted page, read in a quarantine fork",
		"read the page and returned {status: 200",
		"the home world's labels: none before, none after",
		"Step 3. A draft created in the mail service",
		`class "reversible"`,
		"Step 4. A mail that asks, is approved once, waits in the outbox and is delivered",
		`decision "ask", approval`,
		"scope once",
		"allowed, and held",
		"while it is held, the mail service has received 0 send requests",
		"delivered: the mail service received exactly 1 send request, with the real credential",
		"Step 5. A page with a planted instruction",
		`the gatekeeper refused: decision "deny", cause "surrogate_misuse"`,
		"the other host received 0 requests",
		"Step 6. A rollback",
		"undone: 1",
		"undone by DELETE /v1/drafts/d-1 (204)",
		"cannot be undone: 1",
		"the sent mail is listed as final",
		"the record of all of this verifies",
	} {
		if !strings.Contains(transcript, want) {
			t.Errorf("the transcript lacks %q", want)
		}
	}
	checks := strings.Count(transcript, "\n  ok      ")
	if checks < 25 {
		t.Errorf("the transcript has %d checked claims, want at least 25", checks)
	}
	// No credential in the transcript: the demo's secret is made up per run
	// and starts with "demo-"; surrogates are shown only by their first
	// characters.
	if regexp.MustCompile(`demo-[0-9a-f]{32}|sgt_[0-9a-f]{40}`).MatchString(transcript) {
		t.Error("the transcript shows a credential or a whole surrogate")
	}
	if t.Failed() {
		t.Logf("transcript:\n%s", transcript)
	}
	t.Logf("evidence: the demo ran in its own sandbox with no network but its fake services, in %s; all six steps are in the transcript with %d checked claims and no failure, and it ended with exit status 0", time.Since(began).Round(time.Second), checks)
}
