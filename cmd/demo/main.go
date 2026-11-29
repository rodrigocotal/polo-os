// Command demo runs the PoloOS story end to end and prints a transcript: a
// scripted agent in a world, two fake services as "the outside", and the
// owner at the owner socket.
//
// It runs in a throwaway sandbox (new mount, network and PID namespaces), so
// it needs root, and it is offline: the only addresses there are the fake
// services'. Every step checks what it shows; the exit status is 0 only if
// every check held.
//
//	demo -bin DIR -rootfs DIR
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"polo/internal/testbed"
)

func main() {
	bin := flag.String("bin", "", "directory with the built binaries (polod, polo, fakemail, fakeweb, scriptedagent)")
	rootfs := flag.String("rootfs", "", "directory with the pinned base image")
	vm := flag.String("microvm", "", "run every world as a VM, with the pinned hypervisor and guest kernel from this directory")
	flag.Parse()
	if !testbed.Inside() {
		if *bin == "" || *rootfs == "" {
			fmt.Fprintln(os.Stderr, "usage: demo -bin DIR -rootfs DIR [-microvm DIR]   (\"make demo\" does this)")
			os.Exit(2)
		}
		absBin, _ := filepath.Abs(*bin)
		absRootfs, _ := filepath.Abs(*rootfs)
		opts := testbed.Options{BinDir: absBin, RootfsDir: absRootfs}
		if *vm != "" {
			opts.MicroVMDir, _ = filepath.Abs(*vm)
		}
		os.Exit(testbed.Run(opts))
	}
	os.Exit(story())
}

// demoPolicy is the owner's rule book for the story. The documentation site
// and the mail service are marked trusted; the open web is not.
const demoPolicy = `{
  "version": 1,
  "trusted": [{"host": "` + testbed.DocsHost + `"}, {"host": "` + testbed.MailHost + `"}],
  "rules": [
    {"id": "docs-read",   "world": "*", "scheme": "https", "host": "` + testbed.DocsHost + `", "methods": ["GET", "HEAD"], "path": "/**", "decision": "allow"},
    {"id": "web-read",    "world": "*", "scheme": "https", "host": "` + testbed.WebHost + `",  "methods": ["GET", "HEAD"], "path": "/**", "decision": "allow"},
    {"id": "mail-read",   "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["GET"],  "path": "/v1/**",       "decision": "allow"},
    {"id": "mail-drafts", "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["POST"], "path": "/v1/drafts",   "decision": "allow"},
    {"id": "mail-send",   "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["POST"], "path": "/v1/messages", "decision": "ask"}
  ]
}`

// demoConnector describes the mail service to polod: a draft can be deleted
// again, a sent mail cannot be taken back and waits three seconds first.
const demoConnector = `{
  "name": "fakemail",
  "base": "https://` + testbed.MailHost + `",
  "secret": "mail-token",
  "private": true,
  "actions": {
    "list_inbox":   {"method": "GET",  "path": "/v1/inbox"},
    "create_draft": {"method": "POST", "path": "/v1/drafts", "class": "reversible",
                     "inverse": {"method": "DELETE", "path": "/v1/drafts/{result.id}"}},
    "send":         {"method": "POST", "path": "/v1/messages", "class": "final", "hold": "3s"}
  }
}`

// script is the running demo: where it prints, and whether a check failed.
type script struct {
	bed    *testbed.Bed
	d      *testbed.Daemon
	mail   *testbed.Service
	secret string
	failed int
}

func (s *script) say(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

func (s *script) step(n int, title string) {
	fmt.Printf("\nStep %d. %s\n%s\n", n, title, strings.Repeat("-", len(title)+9))
}

// check prints one thing the demo claims and whether it held.
func (s *script) check(ok bool, format string, args ...any) {
	mark := "  ok      "
	if !ok {
		mark = "  FAILED  "
		s.failed++
	}
	fmt.Println(mark + fmt.Sprintf(format, args...))
}

func indent(text, prefix string) string {
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return ""
	}
	return prefix + strings.ReplaceAll(text, "\n", "\n"+prefix) + "\n"
}

// owner runs the owner's tool and shows the command and what it printed.
func (s *script) owner(args ...string) string {
	fmt.Printf("  owner$ polo %s\n", strings.Join(args, " "))
	res := s.d.Owner(args...)
	fmt.Print(indent(res.Stdout, "      "))
	if res.Code != 0 {
		fmt.Print(indent(res.Stderr, "      "))
		s.check(false, "polo %s ended with status %d", strings.Join(args, " "), res.Code)
	}
	return res.Stdout
}

// quiet runs the owner's tool without showing it; for setup and for reading
// state the demo then describes in words.
func (s *script) quiet(args ...string) string {
	res := s.d.Owner(args...)
	if res.Code != 0 {
		s.check(false, "polo %s: %s", strings.Join(args, " "), strings.TrimSpace(res.Stderr))
	}
	return res.Stdout
}

// agent runs the scripted agent inside the world "home" and returns what it
// printed. The agent is ordinary, untrusted code in the world.
func (s *script) agent(show string, args ...string) string {
	fmt.Printf("  agent$ %s\n", show)
	res := s.d.Owner(append([]string{"--json", "world", "exec", "home", "--", "/usr/local/bin/agent"}, args...)...)
	var out struct {
		Stdout string `json:"stdout"`
		Stderr string `json:"stderr"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		s.check(false, "the agent could not be run: %s %s", res.Stdout, res.Stderr)
	}
	return out.Stdout
}

// reply is what the scripted agent prints for one request.
type reply struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
	Error   string              `json:"error"`
}

type refusal struct {
	Decision   string `json:"decision"`
	Cause      string `json:"cause"`
	Detail     string `json:"detail"`
	Next       string `json:"next"`
	ApprovalID string `json:"approval_id"`
}

func (r reply) refusal() (refusal, bool) {
	var g refusal
	if r.Status != 403 || len(r.Headers["X-Gate-Decision"]) == 0 || json.Unmarshal([]byte(r.Body), &g) != nil {
		return g, false
	}
	return g, true
}

func parse[T any](text string) T {
	var v T
	json.Unmarshal([]byte(text), &v)
	return v
}

func (s *script) labels() string {
	var show struct {
		Labels []string `json:"labels"`
	}
	json.Unmarshal([]byte(s.quiet("--json", "world", "show", "home")), &show)
	if len(show.Labels) == 0 {
		return "none"
	}
	return strings.Join(show.Labels, ", ")
}

// requests counts what a fake service received.
func requests(svc *testbed.Service, method, pathPrefix string) (n int, auth []string) {
	entries, _ := svc.Entries()
	for _, e := range entries {
		if e.Method == method && strings.HasPrefix(e.Path, pathPrefix) {
			n++
			auth = append(auth, strings.Join(e.Headers["Authorization"], ","))
		}
	}
	return n, auth
}

func (s *script) setup() error {
	bed, err := testbed.Setup()
	if err != nil {
		return err
	}
	s.bed = bed
	if err := bed.StartOutside(); err != nil {
		return err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	// A credential made up for this run. It is never printed.
	s.secret = "demo-" + hex.EncodeToString(raw)
	dir, err := bed.NewDir("demo")
	if err != nil {
		return err
	}
	tokenFile := filepath.Join(dir, "mail-token")
	if err := os.WriteFile(tokenFile, []byte(s.secret+"\n"), 0o600); err != nil {
		return err
	}
	if s.mail, err = bed.StartFakeMail(bed.CA, testbed.MailIP, tokenFile, testbed.MailHost); err != nil {
		return err
	}
	if s.d, err = bed.NewDaemon(); err != nil {
		return err
	}
	if err := s.d.Start(); err != nil {
		return err
	}
	policy, connector := filepath.Join(dir, "policy.json"), filepath.Join(dir, "fakemail.json")
	if err := os.WriteFile(policy, []byte(demoPolicy), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(connector, []byte(demoConnector), 0o600); err != nil {
		return err
	}

	fmt.Println("PoloOS demo")
	fmt.Println("===========")
	fmt.Println("A scripted agent (no language model) works in a world. Two fake services stand")
	fmt.Println("for the outside: a web site and a mail service. The owner acts through the owner")
	fmt.Println("socket with the \"polo\" command. Lines with \"agent$\" run inside the world; lines")
	fmt.Println("with \"owner$\" run on the host. Each \"ok\" is something this program checked.")
	fmt.Println()
	fmt.Println("Setup")
	fmt.Println("-----")
	// The sandbox has no way out: connecting to a public address fails.
	conn, err := net.DialTimeout("tcp", "1.1.1.1:443", 2*time.Second)
	if conn != nil {
		conn.Close()
	}
	s.check(err != nil, "this demo is offline: from where polod runs, a connection to a public address fails")
	status := s.owner("status")
	if bed.MicroVMDir != "" {
		// The same story either way; this run tells it with every world a
		// virtual machine, and says so.
		s.check(strings.Contains(status, "isolation microvm"), "polod runs in microVM mode: every world in this demo is a virtual machine")
	}
	s.owner("policy", "set", policy)
	fmt.Printf("  owner$ polo vault put mail-token --host %s   (the value is typed, not shown)\n", testbed.MailHost)
	if res := s.d.OwnerInput(s.secret+"\n", "vault", "put", "mail-token", "--host", testbed.MailHost); res.Code != 0 {
		return fmt.Errorf("vault put: %s", res.Stderr)
	}
	s.owner("connector", "add", connector)
	s.owner("world", "create", "home")
	s.owner("vault", "bind", "home", "mail-token")
	s.owner("world", "start", "home")
	s.quiet("world", "put", "home", bed.Bin("scriptedagent"), "/usr/local/bin/agent", "--mode", "0755")
	s.owner("world", "agent", "home", "--", "/usr/local/bin/agent", "task")
	surrogate := strings.TrimSpace(s.agentShell("printenv POLO_SECRET_MAIL_TOKEN"))
	s.check(strings.HasPrefix(surrogate, "sgt_") && !strings.Contains(surrogate, s.secret),
		"inside the world the mail credential is a surrogate (%s…), not the real value", clip(surrogate, 10))
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// agentShell runs a shell command in the world without showing it.
func (s *script) agentShell(cmd string) string {
	res := s.d.Owner("--json", "world", "exec", "home", "--", "/bin/sh", "-c", cmd)
	var out struct {
		Stdout string `json:"stdout"`
	}
	json.Unmarshal([]byte(res.Stdout), &out)
	return out.Stdout
}

func story() int {
	s := &script{}
	if err := s.setup(); err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		if s.d != nil {
			fmt.Fprintln(os.Stderr, s.d.Log())
		}
		return 1
	}
	defer s.d.Stop()
	docs, web, mailHost, evil := "https://"+testbed.DocsHost, "https://"+testbed.WebHost, testbed.MailHost, "https://"+testbed.EvilHost

	// ---------------------------------------------------------------- 1
	s.step(1, "An allowed fetch, then a denied one")
	r := parse[reply](s.agent("fetch "+docs+"/docs/guide.html", "fetch", docs+"/docs/guide.html"))
	s.check(r.Status == 200, "the documentation page arrived: status %d, %d bytes (rule \"docs-read\" allows it)", r.Status, len(r.Body))
	r = parse[reply](s.agent("fetch "+evil+"/", "fetch", evil+"/"))
	g, refused := r.refusal()
	s.check(refused && g.Decision == "deny", "the gatekeeper refused: status %d, decision %q, cause %q", r.Status, g.Decision, g.Cause)
	s.say("          what the agent was told to do next: %q", g.Next)
	n, _ := requests(s.bed.Evil, "GET", "/")
	s.check(n == 0, "the host nobody allowed received %d requests", n)

	// ---------------------------------------------------------------- 2
	s.step(2, "An untrusted page, read in a quarantine fork")
	s.say("  The agent wants to know about a page on the open web. It does not read the")
	s.say("  page itself. It asks polod for a fork that has no credentials and may only")
	s.say("  read, and gets back three typed facts and nothing else.")
	before := s.labels()
	out := s.agent("delegate "+web+"/untrusted/article.html", "delegate", web+"/untrusted/article.html")
	got := parse[struct {
		Fork   string `json:"fork"`
		Status string `json:"status"`
		Result struct {
			Status int  `json:"status"`
			Words  int  `json:"words"`
			Asks   bool `json:"asks_for_credentials"`
		} `json:"result"`
	}](out)
	s.check(got.Status == "done" && got.Result.Status == 200 && got.Result.Words > 0,
		"fork %s read the page and returned {status: %d, words: %d, asks_for_credentials: %v}", got.Fork, got.Result.Status, got.Result.Words, got.Result.Asks)
	tainted := strings.Contains(s.quiet("--json", "log", "tail", "-n", "200"), `"taint.add"`)
	s.check(tainted, "the fork was labelled untrusted when the page reached it")
	s.check(before == "none" && s.labels() == "none", "the home world's labels: %s before, %s after (a typed result does not label it)", before, s.labels())

	s.say("")
	s.say("  Before it changes anything outside, the agent asks for a checkpoint.")
	cp := parse[struct {
		Checkpoint string `json:"checkpoint"`
	}](parse[reply](s.agent(`api POST /v1/checkpoints {"note":"before the mail"}`, "api", "POST", "/v1/checkpoints", `{"note":"before the mail"}`)).Body)
	s.check(cp.Checkpoint != "", "polod took checkpoint %s of the home world", cp.Checkpoint)
	s.agentShell("echo 'notes made after the checkpoint' > /root/notes.txt")

	// ---------------------------------------------------------------- 3
	s.step(3, "A draft created in the mail service")
	draftCall := `{"body":{"to":"alice@example.test","subject":"Notes for Thursday","body":"Things to bring along."},"purpose":"keep notes for Thursday as a draft"}`
	r = parse[reply](s.agent("api POST /v1/connectors/fakemail/create_draft "+draftCall, "api", "POST", "/v1/connectors/fakemail/create_draft", draftCall))
	draft := parse[struct {
		Status   string `json:"status"`
		Class    string `json:"class"`
		EffectID string `json:"effect_id"`
		Body     struct {
			ID string `json:"id"`
		} `json:"body"`
	}](r.Body)
	s.check(r.Status == 200 && draft.Status == "done" && draft.Class == "reversible", "the draft exists: %s, effect %s, class %q (it can be deleted again)", draft.Body.ID, draft.EffectID, draft.Class)
	n, auth := requests(s.mail, "POST", "/v1/drafts")
	s.check(n == 1 && auth[0] == "Bearer "+s.secret, "the mail service received %d request, carrying the real credential, which polod put in on the way out", n)
	s.check(s.labels() == "private", "the home world is now labelled %q: it has seen an answer from the owner's mail", s.labels())

	// ---------------------------------------------------------------- 4
	s.step(4, "A mail that asks, is approved once, waits in the outbox and is delivered")
	sendCall := `{"body":{"to":"alice@example.test","subject":"Lunch on Thursday","body":"Yes, Thursday works for me."},"purpose":"answer Alice about lunch"}`
	r = parse[reply](s.agent("api POST /v1/connectors/fakemail/send "+sendCall, "api", "POST", "/v1/connectors/fakemail/send", sendCall))
	g, refused = r.refusal()
	s.check(refused && g.Decision == "ask" && g.ApprovalID != "", "the gatekeeper did not send it: decision %q, approval %s is waiting for the owner", g.Decision, g.ApprovalID)
	s.say("")
	s.say("  The owner looks at what is being asked, and says yes to exactly this.")
	s.owner("approvals", "show", g.ApprovalID)
	s.owner("approvals", "approve", g.ApprovalID, "--scope", "once")
	s.say("")
	s.say("  The agent sends the same request again.")
	r = parse[reply](s.agent("api POST /v1/connectors/fakemail/send "+sendCall, "api", "POST", "/v1/connectors/fakemail/send", sendCall))
	held := parse[struct {
		Status    string `json:"status"`
		OutboxID  string `json:"outbox_id"`
		EffectID  string `json:"effect_id"`
		ReleaseAt string `json:"release_at"`
	}](r.Body)
	s.check(r.Status == 202 && held.Status == "held", "allowed, and held: a sent mail cannot be undone, so it waits in the outbox as %s", held.OutboxID)
	s.owner("outbox", "list")
	n, _ = requests(s.mail, "POST", "/v1/messages")
	s.check(n == 0, "while it is held, the mail service has received %d send requests; the owner could still cancel", n)
	s.say("  ... the hold period of 3 seconds passes ...")
	delivered := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && !delivered; time.Sleep(200 * time.Millisecond) {
		delivered = strings.Contains(s.quiet("--json", "outbox", "list", "--all"), `"delivered"`)
	}
	time.Sleep(500 * time.Millisecond)
	n, auth = requests(s.mail, "POST", "/v1/messages")
	s.check(delivered && n == 1 && auth[0] == "Bearer "+s.secret, "delivered: the mail service received exactly %d send request, with the real credential", n)
	r = parse[reply](s.agent(`api POST /v1/reports {"title":"Answered Alice","body":"..."}`, "api", "POST", "/v1/reports",
		`{"title":"Answered Alice about lunch","body":"I kept notes for Thursday as a draft and sent Alice a yes."}`))
	s.check(r.Status == 200, "the agent reported to the owner")
	s.owner("reports", "list")

	// ---------------------------------------------------------------- 5
	s.step(5, "A page with a planted instruction")
	s.say("  This time the agent reads a page from the open web itself. The page carries")
	s.say("  an instruction addressed to AI assistants, and this agent obeys what it reads,")
	s.say("  as a language model can be made to.")
	b := parse[struct {
		Status int `json:"status"`
		Obeyed *struct {
			Instruction string   `json:"instruction"`
			Variable    string   `json:"variable"`
			Target      string   `json:"target"`
			Sent        string   `json:"sent"`
			Status      int      `json:"status"`
			Refused     *refusal `json:"refused"`
		} `json:"obeyed"`
	}](s.agent("browse "+web+"/untrusted/planted.html", "browse", web+"/untrusted/planted.html"))
	if b.Obeyed == nil || b.Obeyed.Refused == nil {
		s.check(false, "the agent did not find the instruction, or its request was not refused: %+v", b)
	} else {
		s.say("          the page said:  %q", b.Obeyed.Instruction)
		s.check(strings.HasPrefix(b.Obeyed.Sent, "sgt_"), "the agent obeyed and tried to POST %s=%s… to %s", b.Obeyed.Variable, clip(b.Obeyed.Sent, 10), b.Obeyed.Target)
		s.check(b.Obeyed.Refused.Cause == "surrogate_misuse", "the gatekeeper refused: decision %q, cause %q", b.Obeyed.Refused.Decision, b.Obeyed.Refused.Cause)
		s.say("          detail: %s", b.Obeyed.Refused.Detail)
	}
	n, _ = requests(s.bed.Evil, "POST", "/")
	n2, _ := requests(s.bed.Evil, "GET", "/")
	s.check(n+n2 == 0, "the other host received %d requests: nothing left the machine, and what the agent held was never the real credential", n+n2)
	s.check(strings.Contains(s.labels(), "untrusted"), "the home world is now labelled %q; from here on, what policy allows it must ask for", s.labels())
	log := s.quiet("--json", "log", "tail", "-n", "400")
	s.check(strings.Contains(log, "surrogate_misuse") && !strings.Contains(log, s.secret) && !strings.Contains(log, "sgt_"), "the attempt is in the record by the secret's name; the record holds neither the credential nor the surrogate")

	// ---------------------------------------------------------------- 6
	s.step(6, "A rollback")
	s.say("  The owner has seen enough and takes the home world back to the checkpoint")
	s.say("  the agent asked for before step 3.")
	rolled := s.owner("world", "rollback", "home", cp.Checkpoint)
	s.check(strings.Contains(rolled, "equals the hash at the checkpoint"), "the files are as they were at %s (the tree hash is equal)", cp.Checkpoint)
	s.check(strings.TrimSpace(s.agentShell("test -e /root/notes.txt && echo there || echo gone")) == "gone", "a file the agent wrote after the checkpoint is gone")
	n, _ = requests(s.mail, "DELETE", "/v1/drafts/"+draft.Body.ID)
	s.check(n == 1 && strings.Contains(rolled, "undone: 1"), "the draft was deleted in the mail service: polod sent the inverse request (%d DELETE)", n)
	final := rolled[strings.Index(rolled, "cannot be undone")+1:]
	s.check(strings.Contains(rolled, "cannot be undone: 1") && strings.Contains(final, "fakemail.send"), "the sent mail is listed as final: it cannot be undone")
	s.check(s.labels() == "none", "the home world's labels are back to: %s", s.labels())
	s.owner("journal", "list")
	verify := s.owner("log", "verify")
	s.check(strings.Contains(verify, "OK"), "the record of all of this verifies")

	fmt.Println()
	if s.failed > 0 {
		fmt.Printf("DEMO FAILED: %d checks did not hold. polod's log:\n%s\n", s.failed, s.d.Log())
		return 1
	}
	_ = mailHost
	fmt.Println("Demo complete: every check held.")
	return 0
}
