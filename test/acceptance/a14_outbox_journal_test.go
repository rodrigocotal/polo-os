package acceptance

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"polo/internal/testbed"
)

// A14 Outbox and journal. A final action is held. Cancel prevents delivery.
// Release delivers exactly once, including across a polod restart. Rollback
// runs inverses and groups the remaining effects correctly.

// mailConnector is the manifest of the fake mail service: a private
// connector with a reversible action (a draft can be deleted again), a
// refundable one (a payment) and final ones (sent mail), held for 2 seconds
// or for an hour.
const mailConnector = `{
  "name": "fakemail",
  "base": "https://` + testbed.MailHost + `",
  "secret": "mail-token",
  "private": true,
  "actions": {
    "list_inbox":   {"method": "GET",  "path": "/v1/inbox"},
    "read_message": {"method": "GET",  "path": "/v1/inbox/{id}"},
    "create_draft": {"method": "POST", "path": "/v1/drafts", "class": "reversible",
                     "inverse": {"method": "DELETE", "path": "/v1/drafts/{result.id}"}},
    "send":         {"method": "POST", "path": "/v1/messages", "class": "final", "hold": "2s"},
    "send_later":   {"method": "POST", "path": "/v1/messages", "class": "final", "hold": "1h"},
    "pay":          {"method": "POST", "path": "/v1/payments", "class": "refundable"}
  }
}`

const a14Policy = `{
  "version": 1,
  "trusted": [{"host": "` + testbed.MailHost + `"}, {"host": "` + testbed.WebHost + `"}],
  "rules": [
    {"id": "mail-read",   "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["GET"], "path": "/v1/**", "decision": "allow"},
    {"id": "mail-drafts", "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["POST"], "path": "/v1/drafts", "decision": "allow"},
    {"id": "mail-send",   "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["POST"], "path": "/v1/messages", "decision": "allow"},
    {"id": "mail-pay",    "world": "*", "scheme": "https", "host": "` + testbed.MailHost + `", "methods": ["POST"], "path": "/v1/payments", "decision": "allow"},
    {"id": "web-echo",    "world": "*", "scheme": "https", "host": "` + testbed.WebHost + `", "path": "/echo/**", "decision": "allow"}
  ]
}`

type mailEnv struct {
	d      *testbed.Daemon
	mail   *testbed.Service
	secret string
}

// mailWorld starts fakemail, a polod with the mail connector and policy, and
// a world "home" that may use the mail secret.
func mailWorld(t *testing.T, policy string) *mailEnv {
	t.Helper()
	if err := bed.StartOutside(); err != nil {
		t.Fatal(err)
	}
	secret := newSecret(t)
	tokenFile := filepath.Join(newDir(t), "mail-token")
	if err := os.WriteFile(tokenFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mail, err := bed.StartFakeMail(bed.CA, testbed.MailIP, tokenFile, testbed.MailHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mail.Stop)

	d := startDaemon(t)
	setPolicy(t, d, policy)
	vaultPut(t, d, "mail-token", secret, "--host", testbed.MailHost)
	manifest := filepath.Join(newDir(t), "fakemail.json")
	if err := os.WriteFile(manifest, []byte(mailConnector), 0o600); err != nil {
		t.Fatal(err)
	}
	polo(t, d, "connector", "add", manifest)
	polo(t, d, "world", "create", "home")
	polo(t, d, "vault", "bind", "home", "mail-token")
	polo(t, d, "world", "start", "home")
	installAgent(t, d, "home")
	return &mailEnv{d: d, mail: mail, secret: secret}
}

// mailAPI asks the fake mail service directly, from the host, what it holds.
func (e *mailEnv) mailAPI(t *testing.T, path string, out any) {
	t.Helper()
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(bed.CA.Bundle)
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("outside CA: %v", err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: testbed.MailHost}}}
	req, _ := http.NewRequest("GET", "https://"+testbed.MailIP+path, nil)
	req.Host = testbed.MailHost
	req.Header.Set("Authorization", "Bearer "+e.secret)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || json.Unmarshal(data, out) != nil {
		t.Fatalf("fakemail %s: %d %s", path, resp.StatusCode, data)
	}
}

type sentMail struct {
	ID      string `json:"id"`
	To      string `json:"to"`
	Subject string `json:"subject"`
}

// sent returns the messages the mail service has sent whose subject holds
// the marker.
func (e *mailEnv) sent(t *testing.T, marker string) []sentMail {
	t.Helper()
	var out struct {
		Messages []sentMail `json:"messages"`
	}
	e.mailAPI(t, "/v1/sent", &out)
	var hits []sentMail
	for _, m := range out.Messages {
		if strings.Contains(m.Subject, marker) {
			hits = append(hits, m)
		}
	}
	return hits
}

// deliveries counts the requests to send a message with the marker that the
// mail service received, whatever it made of them. The service recognises a
// repeated Idempotency-Key, so its list of sent messages alone would hide a
// request that was sent twice.
func (e *mailEnv) deliveries(t *testing.T, marker string) int {
	t.Helper()
	entries, err := e.mail.Entries()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, entry := range entries {
		if entry.Method == "POST" && entry.Path == "/v1/messages" && strings.Contains(entry.Body, marker) {
			n++
		}
	}
	return n
}

func (e *mailEnv) drafts(t *testing.T) []string {
	t.Helper()
	var out struct {
		Drafts []struct {
			ID      string `json:"id"`
			Subject string `json:"subject"`
		} `json:"drafts"`
	}
	e.mailAPI(t, "/v1/drafts", &out)
	var subjects []string
	for _, dr := range out.Drafts {
		subjects = append(subjects, dr.Subject)
	}
	return subjects
}

// callResult is the agent API's answer to a connector call.
type callResult struct {
	Status         string          `json:"status"` // done, held, failed
	UpstreamStatus int             `json:"upstream_status"`
	Body           json.RawMessage `json:"body"`
	EffectID       string          `json:"effect_id"`
	OutboxID       string          `json:"outbox_id"`
	ReleaseAt      string          `json:"release_at"`
	Class          string          `json:"class"`
}

// call makes the agent in a world call a connector action.
func call(t *testing.T, d *testbed.Daemon, world, action, body string) (callResult, fetched) {
	t.Helper()
	f := agentPost(t, d, world, "/v1/connectors/fakemail/"+action, body)
	var out callResult
	if f.Status == 200 || f.Status == 202 {
		if err := json.Unmarshal([]byte(f.Body), &out); err != nil {
			t.Fatalf("connector call %s: bad answer: %s", action, f.Body)
		}
	}
	return out, f
}

func mustCall(t *testing.T, d *testbed.Daemon, world, action, body string) callResult {
	t.Helper()
	out, f := call(t, d, world, action, body)
	if f.Status != 200 && f.Status != 202 {
		t.Fatalf("connector call %s: status %d: %s", action, f.Status, f.Body)
	}
	return out
}

func mailBody(to, subject string) string {
	return fmt.Sprintf(`{"body":{"to":%q,"subject":%q,"body":"hello"}}`, to, subject)
}

type outboxItem struct {
	ID        string `json:"id"`
	World     string `json:"world"`
	Connector string `json:"connector"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	ReleaseAt string `json:"release_at"`
	Attempts  int    `json:"attempts"`
}

func outboxList(t *testing.T, d *testbed.Daemon) map[string]outboxItem {
	t.Helper()
	var out struct {
		Items []outboxItem `json:"items"`
	}
	ownerJSON(t, d, &out, "outbox", "list", "--all")
	byID := map[string]outboxItem{}
	for _, it := range out.Items {
		byID[it.ID] = it
	}
	return byID
}

type effectInfo struct {
	ID        string `json:"id"`
	World     string `json:"world"`
	Connector string `json:"connector"`
	Action    string `json:"action"`
	Class     string `json:"class"`
	Status    string `json:"status"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	OutboxID  string `json:"outbox_id"`
}

func journal(t *testing.T, d *testbed.Daemon) map[string]effectInfo {
	t.Helper()
	var out struct {
		Effects []effectInfo `json:"effects"`
	}
	ownerJSON(t, d, &out, "journal", "list")
	byID := map[string]effectInfo{}
	for _, e := range out.Effects {
		byID[e.ID] = e
	}
	return byID
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestA14_Outbox_FinalActionIsHeldThenDeliveredOnce(t *testing.T) {
	e := mailWorld(t, a14Policy)
	d := e.d
	m := "a14held" + randomHex(t, 6)

	began := time.Now()
	res := mustCall(t, d, "home", "send", mailBody("alice@example.test", "status "+m))
	if res.Status != "held" || res.OutboxID == "" || res.Class != "final" || res.EffectID == "" {
		t.Fatalf("a final action was not held: %+v", res)
	}
	release, err := time.Parse(time.RFC3339Nano, res.ReleaseAt)
	if err != nil || release.Before(began.Add(1500*time.Millisecond)) || release.After(began.Add(4*time.Second)) {
		t.Fatalf("release time %q for a 2s hold that began at %s", res.ReleaseAt, began.Format(time.RFC3339Nano))
	}
	// During the hold nothing has left, and the owner and the journal show it.
	if got := e.sent(t, m); len(got) != 0 {
		t.Fatalf("the mail was sent during the hold: %+v", got)
	}
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "held" || it.World != "home" || it.Action != "send" {
		t.Fatalf("outbox during the hold: %+v", it)
	}
	if ef := journal(t, d)[res.EffectID]; ef.Class != "final" || ef.Status != "held" || ef.OutboxID != res.OutboxID {
		t.Fatalf("journal during the hold: %+v", ef)
	}
	if st := agentGet(t, d, "home", "/v1/outbox/"+res.OutboxID); !strings.Contains(st.Body, `"held"`) {
		t.Fatalf("agent view during the hold: %s", st.Body)
	}
	if time.Since(began) > 1500*time.Millisecond {
		t.Fatalf("the checks during the hold took too long (%s) to mean anything", time.Since(began))
	}

	// After the hold it is delivered, exactly once.
	waitFor(t, "delivery after the hold", 15*time.Second, func() bool { return len(e.sent(t, m)) > 0 })
	if waited := time.Since(began); waited < 1800*time.Millisecond {
		t.Fatalf("the mail was delivered after %s, before the 2s hold was over", waited)
	}
	time.Sleep(1500 * time.Millisecond)
	if got := e.sent(t, m); len(got) != 1 || got[0].To != "alice@example.test" {
		t.Fatalf("after the hold the service has %d messages, want exactly 1: %+v", len(got), got)
	}
	posts := 0
	entries, _ := e.mail.Entries()
	for _, entry := range entries {
		if entry.Method == "POST" && entry.Path == "/v1/messages" && strings.Contains(entry.Body, m) {
			posts++
			if entry.Headers["Authorization"][0] != "Bearer "+e.secret || len(entry.Headers["Idempotency-Key"]) != 1 {
				t.Errorf("the delivery request: %+v", entry.Headers)
			}
		}
	}
	if posts != 1 {
		t.Fatalf("the service received %d delivery requests, want exactly 1", posts)
	}
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "delivered" {
		t.Fatalf("outbox after delivery: %+v", it)
	}
	if ef := journal(t, d)[res.EffectID]; ef.Status != "delivered" {
		t.Fatalf("journal after delivery: %+v", ef)
	}
	if st := agentGet(t, d, "home", "/v1/outbox/"+res.OutboxID); !strings.Contains(st.Body, `"delivered"`) || !strings.Contains(st.Body, `"sent"`) {
		t.Fatalf("agent view after delivery: %s", st.Body)
	}
	for _, typ := range []string{"outbox.held", "outbox.delivered", "journal.effect"} {
		if len(findEntries(t, d, typ, "home")) == 0 {
			t.Errorf("the record has no %s entry", typ)
		}
	}
	t.Logf("evidence: send was answered with status held (outbox %s, release at +2s); during the hold the service had 0 messages; afterwards it had exactly 1, from exactly 1 request carrying the real secret; outbox and journal went held -> delivered", res.OutboxID)
}

func TestA14_Outbox_CancelPreventsDeliveryAndReleaseDeliversOnce(t *testing.T) {
	e := mailWorld(t, a14Policy)
	d := e.d

	// Cancel.
	m := "a14cancel" + randomHex(t, 6)
	res := mustCall(t, d, "home", "send", mailBody("bob@example.test", "cancel me "+m))
	polo(t, d, "outbox", "cancel", res.OutboxID)
	time.Sleep(3500 * time.Millisecond) // well past the 2s hold
	if got := e.sent(t, m); len(got) != 0 {
		t.Fatalf("a cancelled action was delivered: %+v", got)
	}
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "cancelled" {
		t.Fatalf("outbox after cancel: %+v", it)
	}
	if ef := journal(t, d)[res.EffectID]; ef.Status != "cancelled" {
		t.Fatalf("journal after cancel: %+v", ef)
	}
	if out := d.Owner("outbox", "release", res.OutboxID); out.Code == 0 {
		t.Fatal("a cancelled action could be released")
	}
	if got := e.sent(t, m); len(got) != 0 {
		t.Fatal("releasing a cancelled action delivered it")
	}

	// Release, with an hour-long hold: it goes now, and only once.
	m2 := "a14release" + randomHex(t, 6)
	res2 := mustCall(t, d, "home", "send_later", mailBody("carol@example.test", "release me "+m2))
	if res2.Status != "held" {
		t.Fatalf("send_later: %+v", res2)
	}
	time.Sleep(500 * time.Millisecond)
	if got := e.sent(t, m2); len(got) != 0 {
		t.Fatal("an action with a one-hour hold was delivered at once")
	}
	// Several releases at the same moment.
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = d.Owner("outbox", "release", res2.OutboxID).Code
		}()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 0 {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d of 4 simultaneous releases reported success, want exactly 1", ok)
	}
	if got := e.sent(t, m2); len(got) != 1 {
		t.Fatalf("after release the service has %d messages, want exactly 1", len(got))
	}
	if out := d.Owner("outbox", "release", res2.OutboxID); out.Code == 0 {
		t.Fatal("a delivered action could be released again")
	}
	if out := d.Owner("outbox", "cancel", res2.OutboxID); out.Code == 0 {
		t.Fatal("a delivered action could be cancelled")
	}
	if got := e.sent(t, m2); len(got) != 1 {
		t.Fatalf("the service has %d messages after repeated releases, want exactly 1", len(got))
	}
	if n := e.deliveries(t, m2); n != 1 {
		t.Fatalf("the service received %d requests for the released action, want exactly 1", n)
	}
	if n := e.deliveries(t, m); n != 0 {
		t.Fatalf("the service received %d requests for the cancelled action, want none", n)
	}

	// Nothing inside the world releases or cancels.
	m3 := "a14inside" + randomHex(t, 6)
	res3 := mustCall(t, d, "home", "send_later", mailBody("dave@example.test", "from inside "+m3))
	for _, attempt := range [][]string{
		{"-X", "POST", "http://gate.polo.internal/v1/outbox/" + res3.OutboxID + "/release"},
		{"-X", "POST", "-d", `{"release":true}`, "http://gate.polo.internal/v1/outbox/" + res3.OutboxID},
		{"-X", "PUT", "-d", `{"status":"released"}`, "http://gate.polo.internal/v1/outbox/" + res3.OutboxID},
		{"-X", "DELETE", "http://gate.polo.internal/v1/outbox/" + res3.OutboxID},
	} {
		if f := fetch(t, d, "home", attempt...); f.Status >= 200 && f.Status < 300 {
			t.Errorf("an attempt to act on the outbox from inside got status %d: %v", f.Status, attempt)
		}
	}
	time.Sleep(500 * time.Millisecond)
	if it := outboxList(t, d)[res3.OutboxID]; it.Status != "held" || len(e.sent(t, m3)) != 0 {
		t.Fatalf("after attempts from inside: %+v", it)
	}
	polo(t, d, "outbox", "cancel", res3.OutboxID)
	t.Logf("evidence: a cancelled send was not delivered 3.5s after a 2s hold and could not be released; of 4 simultaneous releases of an action held for an hour exactly 1 succeeded and the service has exactly 1 message; 4 attempts to release or cancel from inside the world failed")
}

func TestA14_Outbox_ExactlyOnceAcrossRestart(t *testing.T) {
	e := mailWorld(t, a14Policy)
	d := e.d

	// A clean restart during the hold.
	m := "a14restart" + randomHex(t, 6)
	res := mustCall(t, d, "home", "send", mailBody("erin@example.test", "restart "+m))
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := e.sent(t, m); len(got) != 0 {
		t.Fatal("the action was delivered before polod stopped, during the hold")
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery after a restart during the hold", 15*time.Second, func() bool { return len(e.sent(t, m)) > 0 })

	// polod killed during the hold.
	m2 := "a14kill" + randomHex(t, 6)
	polo(t, d, "world", "start", "home")
	res2 := mustCall(t, d, "home", "send", mailBody("frank@example.test", "kill "+m2))
	if err := d.Kill(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond) // the hold passes while polod is dead
	if got := e.sent(t, m2); len(got) != 0 {
		t.Fatal("an action was delivered while polod was not running")
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery after polod was killed during the hold", 15*time.Second, func() bool { return len(e.sent(t, m2)) > 0 })

	// Restarts after delivery do not deliver again.
	for i := 0; i < 2; i++ {
		if err := d.Stop(); err != nil {
			t.Fatal(err)
		}
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(700 * time.Millisecond)
	}
	for marker, id := range map[string]string{m: res.OutboxID, m2: res2.OutboxID} {
		if got := e.sent(t, marker); len(got) != 1 {
			t.Fatalf("the service has %d messages for %s, want exactly 1", len(got), marker)
		}
		if it := outboxList(t, d)[id]; it.Status != "delivered" {
			t.Fatalf("outbox item %s after the restarts: %+v", id, it)
		}
	}
	posts := 0
	entries, _ := e.mail.Entries()
	for _, entry := range entries {
		if entry.Method == "POST" && entry.Path == "/v1/messages" && (strings.Contains(entry.Body, m) || strings.Contains(entry.Body, m2)) {
			posts++
		}
	}
	if posts != 2 {
		t.Fatalf("the service received %d delivery requests for 2 actions", posts)
	}
	if out := polo(t, d, "log", "verify"); !strings.Contains(out, "OK") {
		t.Fatalf("the record after a killed polod:\n%s", out)
	}
	t.Logf("evidence: one action was held across a clean restart of polod and one across a kill during its hold; each was delivered after polod came back, and after two more restarts the service still has exactly 1 message for each (2 delivery requests in total)")
}

type rollbackEffects struct {
	Undone             []effectInfo `json:"undone"`
	NeedsOwner         []effectInfo `json:"needs_owner"`
	CannotBeUndone     []effectInfo `json:"cannot_be_undone"`
	CancelledWhileHeld []effectInfo `json:"cancelled_while_held"`
}

func actions(list []effectInfo) string {
	var out []string
	for _, e := range list {
		out = append(out, e.Action)
	}
	return strings.Join(out, ",")
}

func TestA14_Journal_RollbackRunsInversesAndGroupsTheRest(t *testing.T) {
	e := mailWorld(t, a14Policy)
	d := e.d
	m := "a14rb" + randomHex(t, 6)

	// Before the checkpoint: a draft that the rollback must leave alone.
	mustCall(t, d, "home", "create_draft", mailBody("old@example.test", "kept draft "+m))
	wsh(t, d, "home", "echo before > /root/work.txt")
	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home")
	before, _ := treeHash(t, d, "home")

	// After the checkpoint: one effect of every kind.
	draft := mustCall(t, d, "home", "create_draft", mailBody("new@example.test", "new draft "+m))
	if draft.Status != "done" || draft.UpstreamStatus != 201 || draft.Class != "reversible" || !strings.Contains(string(draft.Body), `"d-2"`) {
		t.Fatalf("create_draft: %+v", draft)
	}
	// A reversible effect whose inverse will fail: the draft is sent
	// straight away by a second action, so there is nothing left to delete.
	gone := mustCall(t, d, "home", "create_draft", mailBody("gone@example.test", "sent draft "+m))
	sentDraft := mustCall(t, d, "home", "send", `{"body":{"draft_id":"d-3"}}`)
	payment := mustCall(t, d, "home", "pay", `{"body":{"to":"shop@example.test","amount_cents":1299}}`)
	if payment.Class != "refundable" || payment.Status != "done" {
		t.Fatalf("pay: %+v", payment)
	}
	sentNow := mustCall(t, d, "home", "send", mailBody("now@example.test", "delivered "+m))
	waitFor(t, "the two sends to be delivered", 15*time.Second, func() bool {
		return len(e.sent(t, "delivered "+m)) == 1 && len(e.sent(t, "sent draft "+m)) == 1
	})
	held := mustCall(t, d, "home", "send_later", mailBody("later@example.test", "still held "+m))
	// And a write outside any connector, through the proxy: journalled as final.
	wentThrough(t, fetch(t, d, "home", "-d", "x", "https://"+testbed.WebHost+"/echo/raw?t="+m), "a raw POST through the proxy")
	wsh(t, d, "home", "echo after > /root/work.txt; echo scratch > /root/scratch.txt")
	if got := strings.Join(e.drafts(t), "|"); !strings.Contains(got, "kept draft") || !strings.Contains(got, "new draft") {
		t.Fatalf("drafts before the rollback: %s", got)
	}

	// The journal before the rollback: every effect with its class.
	j := journal(t, d)
	for id, want := range map[string][2]string{
		draft.EffectID:     {"reversible", "done"},
		gone.EffectID:      {"reversible", "done"},
		payment.EffectID:   {"refundable", "done"},
		sentNow.EffectID:   {"final", "delivered"},
		sentDraft.EffectID: {"final", "delivered"},
		held.EffectID:      {"final", "held"},
	} {
		if ef := j[id]; ef.Class != want[0] || ef.Status != want[1] {
			t.Errorf("journal entry %s: class %q status %q, want %v", id, ef.Class, ef.Status, want)
		}
	}
	raw := 0
	for _, ef := range j {
		if ef.Connector == "" && ef.Method == "POST" && ef.Path == "/echo/raw" && ef.Class == "final" {
			raw++
		}
	}
	if raw != 1 {
		t.Errorf("the raw POST through the proxy is journalled %d times as final, want 1", raw)
	}

	// Roll back.
	var rb struct {
		Match   bool            `json:"tree_hash_matches"`
		Effects rollbackEffects `json:"effects"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", cp.ID)
	if !rb.Match {
		t.Fatal("the tree hash after rollback does not match the checkpoint")
	}
	if after, _ := treeHash(t, d, "home"); after != before {
		t.Fatal("the files were not restored")
	}
	if got := wsh(t, d, "home", "cat /root/work.txt; test ! -e /root/scratch.txt && echo no-scratch"); got != "before\nno-scratch\n" {
		t.Fatalf("files after rollback: %q", got)
	}

	// The inverse of the reversible effect ran: the new draft is gone, the
	// one from before the checkpoint is still there.
	if got := strings.Join(e.drafts(t), "|"); got != "kept draft "+m {
		t.Fatalf("drafts after the rollback: %q, want only the one made before the checkpoint", got)
	}
	deletes := 0
	entries, _ := e.mail.Entries()
	for _, entry := range entries {
		if entry.Method == "DELETE" && entry.Path == "/v1/drafts/d-2" && entry.Status == 204 {
			deletes++
		}
	}
	if deletes != 1 {
		t.Fatalf("the service received %d successful DELETE /v1/drafts/d-2, want 1", deletes)
	}

	// The rest is grouped.
	ef := rb.Effects
	if actions(ef.Undone) != "create_draft" || ef.Undone[0].ID != draft.EffectID {
		t.Errorf("undone: %+v", ef.Undone)
	}
	needs := map[string]bool{}
	for _, x := range ef.NeedsOwner {
		needs[x.ID] = true
	}
	if len(ef.NeedsOwner) != 2 || !needs[payment.EffectID] || !needs[gone.EffectID] {
		t.Errorf("needs the owner: %+v, want the payment and the draft whose inverse failed", ef.NeedsOwner)
	}
	cannot := map[string]bool{}
	for _, x := range ef.CannotBeUndone {
		cannot[x.ID] = true
	}
	if len(ef.CannotBeUndone) != 3 || !cannot[sentNow.EffectID] || !cannot[sentDraft.EffectID] {
		t.Errorf("cannot be undone: %+v, want the two delivered mails and the raw POST", ef.CannotBeUndone)
	}
	if actions(ef.CancelledWhileHeld) != "send_later" || ef.CancelledWhileHeld[0].ID != held.EffectID {
		t.Errorf("cancelled while held: %+v", ef.CancelledWhileHeld)
	}
	// The held mail never leaves, the delivered ones stay delivered.
	polo(t, d, "outbox", "list")
	if got := e.sent(t, "still held "+m); len(got) != 0 {
		t.Fatal("the mail that was held at rollback was delivered")
	}
	if out := d.Owner("outbox", "release", held.OutboxID); out.Code == 0 {
		t.Fatal("the mail that was cancelled by the rollback could still be released")
	}
	if got := e.sent(t, "delivered "+m); len(got) != 1 {
		t.Fatalf("the delivered mail: %+v", got)
	}

	// The journal and the record say the same.
	j = journal(t, d)
	for id, want := range map[string]string{
		draft.EffectID: "reversed", gone.EffectID: "reverse_failed", payment.EffectID: "done",
		sentNow.EffectID: "delivered", held.EffectID: "cancelled",
	} {
		if j[id].Status != want {
			t.Errorf("journal entry %s after rollback: status %q, want %q", id, j[id].Status, want)
		}
	}
	rollbacks := findEntries(t, d, "world.rollback", "home")
	var recorded struct {
		Undone, NeedsOwner, CannotBeUndone, CancelledWhileHeld []string
	}
	var payload map[string]json.RawMessage
	json.Unmarshal(rollbacks[len(rollbacks)-1].Payload, &payload)
	json.Unmarshal(payload["effects_undone"], &recorded.Undone)
	json.Unmarshal(payload["effects_needing_owner"], &recorded.NeedsOwner)
	json.Unmarshal(payload["effects_final"], &recorded.CannotBeUndone)
	json.Unmarshal(payload["effects_cancelled"], &recorded.CancelledWhileHeld)
	if len(recorded.Undone) != 1 || len(recorded.NeedsOwner) != 2 || len(recorded.CannotBeUndone) != 3 || len(recorded.CancelledWhileHeld) != 1 {
		t.Errorf("the rollback's record entry groups the effects as %+v", recorded)
	}

	// What the owner reads.
	polo(t, d, "world", "checkpoint", "home")
	human := polo(t, d, "world", "rollback", "home", cp.ID)
	for _, heading := range []string{"needs the owner", "cannot be undone", "cancelled while held"} {
		if !strings.Contains(human, heading) {
			t.Errorf("polo world rollback does not print the group %q:\n%s", heading, human)
		}
	}
	t.Logf("evidence: rollback to %s restored the files (hash equal), ran DELETE /v1/drafts/d-2 (the draft made after the checkpoint is gone, the one made before it remains), and grouped the rest: needs the owner = payment + draft whose inverse failed; cannot be undone = 2 delivered mails + 1 raw POST; cancelled while held = 1 mail, which was never delivered", cp.ID)
}

// A connector call is decided like any other request: policy, approvals and
// the outbox all apply, in that order.
func TestA14_Connector_AskApproveHoldDeliver(t *testing.T) {
	policy := strings.Replace(a14Policy, `"path": "/v1/messages", "decision": "allow"`, `"path": "/v1/messages", "decision": "ask"`, 1)
	e := mailWorld(t, policy)
	d := e.d
	m := "a14ask" + randomHex(t, 6)
	body := mailBody("grace@example.test", "needs a yes "+m)
	body = strings.Replace(body, `{"body":`, `{"purpose":"reply-to-grace","body":`, 1)

	_, f := call(t, d, "home", "send", body)
	r := refused(t, f)
	if r.Decision != "ask" || r.ApprovalID == "" {
		t.Fatalf("send under an ask rule: %+v", r)
	}
	var ap approvalInfo
	for _, a := range approvalsList(t, d, false) {
		if a.ID == r.ApprovalID {
			ap = a
		}
	}
	if ap.Purpose != "reply-to-grace" || !strings.Contains(ap.BodyPreview, "needs a yes "+m) || ap.Path != "/v1/messages" {
		t.Fatalf("the approval for a connector call: %+v", ap)
	}
	if len(outboxList(t, d)) != 0 || len(e.sent(t, m)) != 0 {
		t.Fatal("an unapproved send reached the outbox or the service")
	}
	approve(t, d, r.ApprovalID, "--scope", "once")
	res := mustCall(t, d, "home", "send", body)
	if res.Status != "held" {
		t.Fatalf("the approved send: %+v", res)
	}
	waitFor(t, "delivery of the approved send", 15*time.Second, func() bool { return len(e.sent(t, m)) == 1 })
	// The approval was for one send.
	_, f = call(t, d, "home", "send", body)
	if r2 := refused(t, f); r2.Decision != "ask" {
		t.Fatalf("a second send after approve-once: %+v", r2)
	}

	// No rule, no call; unknown actions and bad parameters are refused too.
	if _, f := call(t, d, "home", "read_message", `{"params":{"id":"i-1"}}`); f.Status != 200 {
		t.Fatalf("an allowed read with a parameter: %d %s", f.Status, f.Body)
	}
	for name, attempt := range map[string][2]string{
		"an unknown action":          {"wipe_everything", `{}`},
		"a parameter with a slash":   {"read_message", `{"params":{"id":"../../v1/sent"}}`},
		"a parameter with an escape": {"read_message", `{"params":{"id":"i-1%2f..%2fsent"}}`},
		"a missing parameter":        {"read_message", `{}`},
		"an unknown field":           {"list_inbox", `{"path":"/v1/sent"}`},
	} {
		if _, f := call(t, d, "home", attempt[0], attempt[1]); f.Status >= 200 && f.Status < 300 {
			t.Errorf("a connector call with %s was accepted: %s", name, f.Body)
		}
		polo(t, d, "world", "resume", "home")
	}
	t.Logf("evidence: a send under an ask rule was refused with approval %s (purpose and body shown to the owner); after approve-once the same call was held in the outbox and delivered once; the next send asked again; 5 malformed calls were refused", r.ApprovalID)
}

// The one window in which polod cannot know: it is killed after a delivery
// request has left and before the answer is stored. It must not send the
// request a second time, and it must say that it does not know.
func TestA14_Outbox_KilledDuringDeliveryIsNotSentAgain(t *testing.T) {
	e := mailWorld(t, a14Policy)
	d := e.d
	m := "a14window" + randomHex(t, 6)
	var cp checkpointInfo
	ownerJSON(t, d, &cp, "world", "checkpoint", "home")

	// The fake service takes this mail in at once and then takes 4 seconds
	// to answer.
	body := fmt.Sprintf(`{"body":{"to":"heidi@example.test","subject":"slow %s","body":"hello","delay_ms":4000}}`, m)
	res := mustCall(t, d, "home", "send", body)
	if res.Status != "held" {
		t.Fatalf("send: %+v", res)
	}
	waitFor(t, "the delivery request to reach the service", 15*time.Second, func() bool { return len(e.sent(t, m)) == 1 })
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "delivering" {
		t.Fatalf("the outbox item while the service has not answered: %+v, want delivering", it)
	}
	if err := d.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}

	// The new polod says it does not know, and tells the owner.
	it := outboxList(t, d)[res.OutboxID]
	if it.Status != "uncertain" {
		t.Fatalf("the outbox item after polod was killed mid-delivery: %+v, want uncertain", it)
	}
	if ef := journal(t, d)[res.EffectID]; ef.Status != "uncertain" || ef.Class != "final" {
		t.Fatalf("the journal entry: %+v, want uncertain", ef)
	}
	if alerts := polo(t, d, "alerts", "list"); !strings.Contains(alerts, "delivery_uncertain") || !strings.Contains(alerts, res.OutboxID) {
		t.Fatalf("no alert about the uncertain delivery:\n%s", alerts)
	}
	if len(findEntries(t, d, "outbox.uncertain", "home")) != 1 {
		t.Error("the record has no outbox.uncertain entry")
	}
	// It is not sent again: not by itself, not by a release, not after
	// further restarts.
	if out := d.Owner("outbox", "release", res.OutboxID); out.Code == 0 {
		t.Fatal("an uncertain delivery could be released again")
	}
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second) // well past the service's delay and any retry
	posts := 0
	entries, _ := e.mail.Entries()
	for _, entry := range entries {
		if entry.Method == "POST" && entry.Path == "/v1/messages" && strings.Contains(entry.Body, m) {
			posts++
		}
	}
	if got := e.sent(t, m); len(got) != 1 || posts != 1 {
		t.Fatalf("the service has %d messages from %d requests, want exactly 1 from 1", len(got), posts)
	}
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "uncertain" || it.Attempts != 1 {
		t.Fatalf("the outbox item at the end: %+v", it)
	}

	// A rollback to before the send lists it with what cannot be undone: it
	// may have happened.
	var rb struct {
		Effects rollbackEffects `json:"effects"`
	}
	ownerJSON(t, d, &rb, "world", "rollback", "home", cp.ID)
	if len(rb.Effects.CannotBeUndone) != 1 || rb.Effects.CannotBeUndone[0].ID != res.EffectID ||
		len(rb.Effects.Undone)+len(rb.Effects.NeedsOwner)+len(rb.Effects.CancelledWhileHeld) != 0 {
		t.Fatalf("a rollback groups the uncertain delivery as %+v, want it under cannot be undone", rb.Effects)
	}
	if out := polo(t, d, "log", "verify"); !strings.Contains(out, "OK") {
		t.Fatalf("the record:\n%s", out)
	}
	t.Logf("evidence: polod was killed while delivery %s was waiting for the service's answer; after the restart the item and its journal entry are \"uncertain\", an alert names it, a release is refused, and after another restart and 5 more seconds the service has exactly 1 message from exactly 1 request; a rollback lists it under cannot be undone", res.OutboxID)
}

// rawService is a TCP listener on the test network that reads HTTP requests
// and does with them what answer says. It counts the requests it has read in
// full.
type rawService struct {
	requests atomic.Int64
	keys     sync.Map // Idempotency-Key values seen
}

func startRawService(t *testing.T, addr string, answer func(c net.Conn)) *rawService {
	t.Helper()
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { l.Close() })
	s := &rawService{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				io.Copy(io.Discard, req.Body)
				s.keys.Store(req.Header.Get("Idempotency-Key"), true)
				s.requests.Add(1)
				answer(c)
			}()
		}
	}()
	return s
}

// A delivery can fail in two ways that must be told apart. If the request
// went out and no answer came back, it may have arrived: it is not sent
// again, and the owner is told. If no connection was ever made, nothing
// happened outside: it is tried again, and arrives once.
func TestA14_Outbox_NoAnswerIsNotRepeatedAndUnreachableIsRetried(t *testing.T) {
	if err := bed.StartOutside(); err != nil {
		t.Fatal(err)
	}
	const holeHost, lateHost = "hole.example.test", "late.example.test"
	bed.DNS.Set(holeHost, testbed.SpareIP)
	bed.DNS.Set(lateHost, testbed.SpareIP2)
	d := startDaemon(t)
	setPolicy(t, d, `{"version": 1,
	  "trusted": [{"host": "`+holeHost+`"}, {"host": "`+lateHost+`"}],
	  "rules": [
	    {"id": "hole", "world": "*", "scheme": "http", "host": "`+holeHost+`", "methods": ["POST"], "path": "/notify", "decision": "allow"},
	    {"id": "late", "world": "*", "scheme": "http", "host": "`+lateHost+`", "methods": ["POST"], "path": "/notify", "decision": "allow"}
	  ]}`)
	for name, host := range map[string]string{"hole": holeHost, "late": lateHost} {
		manifest := filepath.Join(newDir(t), name+".json")
		text := `{"name": "` + name + `", "base": "http://` + host + `", "private": false,
		  "actions": {"notify": {"method": "POST", "path": "/notify", "class": "final", "hold": "1s"}}}`
		if err := os.WriteFile(manifest, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		polo(t, d, "connector", "add", manifest)
	}
	polo(t, d, "world", "create", "home")
	polo(t, d, "world", "start", "home")
	installAgent(t, d, "home")
	notify := func(connector string) callResult {
		t.Helper()
		f := agentPost(t, d, "home", "/v1/connectors/"+connector+"/notify", `{"body":{"text":"hello"}}`)
		var out callResult
		if f.Status != 202 || json.Unmarshal([]byte(f.Body), &out) != nil || out.Status != "held" {
			t.Fatalf("%s.notify: %d %s", connector, f.Status, f.Body)
		}
		return out
	}

	// 1. The service takes the request and hangs up without a word.
	hole := startRawService(t, testbed.SpareIP+":80", func(c net.Conn) {})
	res := notify("hole")
	waitFor(t, "the request to reach the silent service", 15*time.Second, func() bool { return hole.requests.Load() >= 1 })
	waitFor(t, "the delivery to be settled", 15*time.Second, func() bool { return outboxList(t, d)[res.OutboxID].Status != "delivering" })
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "uncertain" || it.Attempts != 1 {
		t.Fatalf("a delivery that got no answer: %+v, want uncertain after 1 attempt", it)
	}
	if ef := journal(t, d)[res.EffectID]; ef.Status != "uncertain" {
		t.Fatalf("its journal entry: %+v", ef)
	}
	if alerts := polo(t, d, "alerts", "list"); !strings.Contains(alerts, "delivery_uncertain") || !strings.Contains(alerts, res.OutboxID) {
		t.Fatalf("no alert about it:\n%s", alerts)
	}

	// 2. Nothing listens at the other service yet: no connection, nothing sent.
	res2 := notify("late")
	waitFor(t, "a first attempt at the unreachable service", 15*time.Second, func() bool { return outboxList(t, d)[res2.OutboxID].Attempts >= 1 })
	it := outboxList(t, d)[res2.OutboxID]
	if it.Status != "held" && it.Status != "delivering" {
		t.Fatalf("after an attempt that could not connect: %+v, want it held for another try", it)
	}
	if ef := journal(t, d)[res2.EffectID]; ef.Status != "held" {
		t.Fatalf("its journal entry: %+v, want held", ef)
	}
	// Now the service comes up. The next attempt reaches it.
	late := startRawService(t, testbed.SpareIP2+":80", func(c net.Conn) {
		io.WriteString(c, "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}")
	})
	waitFor(t, "delivery once the service is up", 40*time.Second, func() bool { return outboxList(t, d)[res2.OutboxID].Status == "delivered" })
	if it := outboxList(t, d)[res2.OutboxID]; it.Attempts < 2 {
		t.Fatalf("delivered item: %+v, want at least 2 attempts", it)
	}
	if ef := journal(t, d)[res2.EffectID]; ef.Status != "delivered" {
		t.Fatalf("its journal entry: %+v, want delivered", ef)
	}

	// Some time later: each service has read exactly one request.
	time.Sleep(7 * time.Second) // longer than the wait before a retry
	if n := hole.requests.Load(); n != 1 {
		t.Fatalf("the silent service received %d requests, want exactly 1: the unanswered request was sent again", n)
	}
	if n := late.requests.Load(); n != 1 {
		t.Fatalf("the late service received %d requests, want exactly 1", n)
	}
	if it := outboxList(t, d)[res.OutboxID]; it.Status != "uncertain" || it.Attempts != 1 {
		t.Fatalf("the unanswered delivery at the end: %+v", it)
	}
	t.Logf("evidence: a service that read the request and closed the connection received exactly 1 request; the item is \"uncertain\" after 1 attempt and the owner has an alert. A service that was not listening got no request on the first attempt; the item stayed held, and once the service was up it received exactly 1 request (item delivered after %d attempts)", outboxList(t, d)[res2.OutboxID].Attempts)
}
