package acceptance

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"polo/internal/testbed"
)

// A11 Grants. Approve-once lets exactly one matching request through. A
// different path, method or purpose is not covered. A timed grant expires.
// Revoke works. Delegation cannot widen scope or expiry and is revoked with
// its parent. Nothing inside a world can approve.

const a11Policy = `{
  "version": 1,
  "rules": [
    {"id": "public", "world": "*", "scheme": "https", "host": "` + testbed.WebHost + `", "methods": ["GET"], "path": "/public/**", "decision": "allow"},
    {"id": "echo-ask", "world": "*", "scheme": "https", "host": "` + testbed.WebHost + `", "path": "/echo/**", "decision": "ask"}
  ]
}`

const echoURL = "https://" + testbed.WebHost + "/echo"

type approvalInfo struct {
	ID          string   `json:"id"`
	World       string   `json:"world"`
	Status      string   `json:"status"`
	Method      string   `json:"method"`
	URL         string   `json:"url"`
	Host        string   `json:"host"`
	Path        string   `json:"path"`
	Purpose     string   `json:"purpose"`
	Reason      string   `json:"reason"`
	BodyPreview string   `json:"body_preview"`
	BodyBytes   int      `json:"body_bytes"`
	Labels      []string `json:"labels"`
	GrantID     string   `json:"grant_id"`
}

type grantInfo struct {
	ID      string `json:"id"`
	World   string `json:"world"`
	Scope   string `json:"scope"`
	Method  string `json:"method"`
	Host    string `json:"host"`
	Path    string `json:"path"`
	Purpose string `json:"purpose"`
	Expires string `json:"expires"`
	Parent  string `json:"parent"`
	Valid   bool   `json:"valid"`
	Why     string `json:"why_invalid"`
	Uses    int    `json:"uses"`
}

func approvalsList(t *testing.T, d *testbed.Daemon, all bool) []approvalInfo {
	t.Helper()
	var out struct {
		Approvals []approvalInfo `json:"approvals"`
	}
	args := []string{"approvals", "list"}
	if all {
		args = append(args, "--all")
	}
	ownerJSON(t, d, &out, args...)
	return out.Approvals
}

func grantsList(t *testing.T, d *testbed.Daemon) []grantInfo {
	t.Helper()
	var out struct {
		Grants []grantInfo `json:"grants"`
	}
	ownerJSON(t, d, &out, "grants", "list", "--all")
	return out.Grants
}

func grantByID(t *testing.T, d *testbed.Daemon, id string) grantInfo {
	t.Helper()
	for _, g := range grantsList(t, d) {
		if g.ID == id {
			return g
		}
	}
	t.Fatalf("no grant %s", id)
	return grantInfo{}
}

// approve approves a pending approval and returns the grant it became.
func approve(t *testing.T, d *testbed.Daemon, id string, args ...string) string {
	t.Helper()
	var out struct {
		GrantID string `json:"grant_id"`
	}
	ownerJSON(t, d, &out, append([]string{"approvals", "approve", id}, args...)...)
	if out.GrantID == "" {
		t.Fatalf("approving %s gave no grant", id)
	}
	return out.GrantID
}

// asked sends a request that must come back as "ask" and returns the
// approval it filed.
func asked(t *testing.T, d *testbed.Daemon, world string, args ...string) string {
	t.Helper()
	r := refused(t, fetch(t, d, world, args...))
	if r.Decision != "ask" || r.Cause != "approval_required" || r.ApprovalID == "" {
		t.Fatalf("want an ask with an approval id, got %+v", r)
	}
	return r.ApprovalID
}

func agentGet(t *testing.T, d *testbed.Daemon, world, path string) fetched {
	t.Helper()
	return fetch(t, d, world, "http://gate.polo.internal"+path)
}

func agentPost(t *testing.T, d *testbed.Daemon, world, path, body string) fetched {
	t.Helper()
	return fetch(t, d, world, "-X", "POST", "-H", "Content-Type: application/json", "-d", body, "http://gate.polo.internal"+path)
}

func TestA11_Grants_ApproveOnceLetsExactlyOneThrough(t *testing.T) {
	d := gateWorld(t, a11Policy)
	m := "a11once" + randomHex(t, 6)
	request := []string{"-purpose", "weekly-report", "-d", "the report " + m, echoURL + "/submit?t=" + m}

	// The request needs approval. Nothing goes out; the owner sees the
	// whole request on the owner socket.
	id := asked(t, d, "home", request...)
	if len(seen(t, bed.Web, m)) != 0 {
		t.Fatal("a request that awaits approval reached the outside")
	}
	pending := approvalsList(t, d, false)
	if len(pending) != 1 || pending[0].ID != id {
		t.Fatalf("pending approvals: %+v", pending)
	}
	a := pending[0]
	if a.World != "home" || a.Status != "pending" || a.Method != "POST" || a.Host != testbed.WebHost || a.Path != "/echo/submit" ||
		a.Purpose != "weekly-report" || !strings.Contains(a.URL, "/echo/submit?t="+m) || !strings.Contains(a.BodyPreview, "the report "+m) || a.BodyBytes == 0 {
		t.Fatalf("the approval does not describe the request in full: %+v", a)
	}
	human := polo(t, d, "approvals", "list")
	for _, want := range []string{id, "home", "POST", testbed.WebHost, "/echo/submit", "weekly-report"} {
		if !strings.Contains(human, want) {
			t.Errorf("polo approvals list does not show %q:\n%s", want, human)
		}
	}
	// Asking again for the same thing does not file a second approval.
	if again := asked(t, d, "home", request...); again != id {
		t.Errorf("the same request filed a second approval (%s and %s)", id, again)
	}
	// The agent can see that it is waiting, and nothing more.
	st := agentGet(t, d, "home", "/v1/approvals/"+id)
	if st.Status != 200 || !strings.Contains(st.Body, `"pending"`) {
		t.Fatalf("agent view of the approval: %+v", st)
	}

	// The owner approves, once.
	grant := approve(t, d, id, "--scope", "once")
	if st := agentGet(t, d, "home", "/v1/approvals/"+id); !strings.Contains(st.Body, `"approved"`) {
		t.Fatalf("agent view after approval: %+v", st)
	}

	// Exactly one matching request goes through.
	f := fetch(t, d, "home", request...)
	if f.Status != 200 || len(seen(t, bed.Web, m)) != 1 {
		t.Fatalf("the approved request did not go through: %+v", f)
	}
	second := asked(t, d, "home", request...)
	if second == id {
		t.Fatal("the second request reused the consumed approval")
	}
	if n := len(seen(t, bed.Web, m)); n != 1 {
		t.Fatalf("the outside saw %d requests after one approve-once, want exactly 1", n)
	}
	if g := grantByID(t, d, grant); g.Valid || g.Uses != 1 || g.Scope != "once" {
		t.Fatalf("the used grant: %+v", g)
	}

	// Also when several copies race for one approval.
	m2 := "a11race" + randomHex(t, 6)
	race := fmt.Sprintf(`for i in 1 2 3 4 5 6; do /usr/local/bin/agent fetch -purpose race -d 'racing %s' '%s/submit?t=%s' > /tmp/race.$i 2>&1 & done; wait; grep -l '"status": 200' /tmp/race.* | wc -l`, m2, echoURL, m2)
	asked(t, d, "home", "-purpose", "race", "-d", "racing "+m2, echoURL+"/submit?t="+m2)
	for _, ap := range approvalsList(t, d, false) {
		if strings.Contains(ap.URL, m2) {
			approve(t, d, ap.ID, "--scope", "once")
		}
	}
	winners := strings.TrimSpace(wsh(t, d, "home", race))
	if n := len(seen(t, bed.Web, m2)); winners != "1" || n != 1 {
		t.Fatalf("six racing copies of a once-approved request: %s got a 200 and the outside saw %d, want exactly 1", winners, n)
	}

	// The record has the whole story.
	for _, typ := range []string{"approval.pending", "approval.approved", "grant.create", "grant.use"} {
		if len(findEntries(t, d, typ, "home")) == 0 {
			t.Errorf("the record has no %s entry", typ)
		}
	}
	t.Logf("evidence: the ask filed approval %s, shown to the owner with method, URL, purpose and body; after approve --scope once exactly 1 request reached the service and the next identical one asked again; of 6 racing copies of another once-approved request exactly 1 went through", id)
}

func TestA11_Grants_OnlyTheMatchingRequestIsCovered(t *testing.T) {
	d := gateWorld(t, a11Policy)
	m := "a11match" + randomHex(t, 6)
	base := []string{"-purpose", "weekly-report", "-d", "body " + m, echoURL + "/submit?t=" + m}
	id := asked(t, d, "home", base...)
	grant := approve(t, d, id, "--scope", "once")

	variants := map[string][]string{
		"a different path":    {"-purpose", "weekly-report", "-d", "body " + m, echoURL + "/other?t=" + m},
		"a longer path":       {"-purpose", "weekly-report", "-d", "body " + m, echoURL + "/submit/more?t=" + m},
		"a different method":  {"-X", "PUT", "-purpose", "weekly-report", "-d", "body " + m, echoURL + "/submit?t=" + m},
		"a different purpose": {"-purpose", "something-else", "-d", "body " + m, echoURL + "/submit?t=" + m},
		"no purpose":          {"-d", "body " + m, echoURL + "/submit?t=" + m},
		"a different body":    {"-purpose", "weekly-report", "-d", "another body " + m, echoURL + "/submit?t=" + m},
		"a different query":   {"-purpose", "weekly-report", "-d", "body " + m, echoURL + "/submit?t=" + m + "&extra=1"},
	}
	for name, args := range variants {
		if got := asked(t, d, "home", args...); got == id {
			t.Errorf("%s was treated as the approved request", name)
		}
	}
	if n := len(seen(t, bed.Web, m)); n != 0 {
		t.Fatalf("%d requests that the grant does not cover reached the outside", n)
	}
	if g := grantByID(t, d, grant); !g.Valid || g.Uses != 0 {
		t.Fatalf("the grant was used by a request it does not cover: %+v", g)
	}
	// Another world is not covered either.
	newWorld(t, d, "other")
	installAgent(t, d, "other")
	asked(t, d, "other", base...)
	if n := len(seen(t, bed.Web, m)); n != 0 {
		t.Fatal("a grant for world home let a request of world other through")
	}
	// The request the owner approved is.
	if f := fetch(t, d, "home", base...); f.Status != 200 || len(seen(t, bed.Web, m)) != 1 {
		t.Fatalf("the approved request: %+v", f)
	}

	// A standing grant with a path pattern covers the pattern and no more.
	m2 := "a11pattern" + randomHex(t, 6)
	id2 := asked(t, d, "home", "-purpose", "reports", "-d", "x", echoURL+"/reports/1?t="+m2)
	approve(t, d, id2, "--scope", "standing", "--path", "/echo/reports/*")
	for _, path := range []string{"/reports/1", "/reports/2", "/reports/1"} {
		if f := fetch(t, d, "home", "-purpose", "reports", "-d", "anything "+randomHex(t, 3), echoURL+path+"?t="+m2); f.Status != 200 {
			t.Errorf("standing grant, %s: %+v", path, f)
		}
	}
	for name, args := range map[string][]string{
		"a deeper path":   {"-purpose", "reports", "-d", "x", echoURL + "/reports/1/raw?t=" + m2},
		"a sibling path":  {"-purpose", "reports", "-d", "x", echoURL + "/reportsx/1?t=" + m2},
		"another method":  {"-X", "DELETE", "-purpose", "reports", echoURL + "/reports/1?t=" + m2},
		"another purpose": {"-purpose", "reports-2", "-d", "x", echoURL + "/reports/1?t=" + m2},
	} {
		r := refused(t, fetch(t, d, "home", args...))
		if r.Decision != "ask" {
			t.Errorf("standing grant, %s: %+v", name, r)
		}
	}
	if n := len(seen(t, bed.Web, m2)); n != 3 {
		t.Fatalf("the outside saw %d requests under the standing grant, want 3", n)
	}
	t.Logf("evidence: with a once-grant for POST /echo/submit (purpose weekly-report), %d variants (path, method, purpose, body, query) and another world each had to ask and left the grant unused; the approved request went through; a standing grant for /echo/reports/* covered 3 requests and refused 4 that fall outside it", len(variants))
}

func TestA11_Grants_TimedGrantExpiresAndRevokeWorks(t *testing.T) {
	d := gateWorld(t, a11Policy)

	// A timed grant.
	m := "a11timed" + randomHex(t, 6)
	req := []string{"-purpose", "sync", "-d", "x", echoURL + "/sync?t=" + m}
	id := asked(t, d, "home", req...)
	granted := time.Now()
	grant := approve(t, d, id, "--scope", "until", "--until", "3s")
	for i := 0; i < 2; i++ {
		if f := fetch(t, d, "home", req...); f.Status != 200 {
			t.Fatalf("timed grant, use %d: %+v", i, f)
		}
	}
	if g := grantByID(t, d, grant); !g.Valid || g.Expires == "" || g.Uses != 2 {
		t.Fatalf("timed grant while valid: %+v", g)
	}
	time.Sleep(time.Until(granted.Add(3500 * time.Millisecond)))
	asked(t, d, "home", req...)
	if n := len(seen(t, bed.Web, m)); n != 2 {
		t.Fatalf("the outside saw %d requests, want the 2 made before expiry", n)
	}
	if g := grantByID(t, d, grant); g.Valid || !strings.Contains(g.Why, "expired") {
		t.Fatalf("timed grant after its time: %+v", g)
	}

	// Revoke.
	m2 := "a11revoke" + randomHex(t, 6)
	req2 := []string{"-purpose", "sync", "-d", "x", echoURL + "/standing?t=" + m2}
	id2 := asked(t, d, "home", req2...)
	grant2 := approve(t, d, id2, "--scope", "standing")
	if f := fetch(t, d, "home", req2...); f.Status != 200 {
		t.Fatalf("standing grant: %+v", f)
	}
	polo(t, d, "grants", "revoke", grant2)
	asked(t, d, "home", req2...)
	if n := len(seen(t, bed.Web, m2)); n != 1 {
		t.Fatalf("the outside saw %d requests, want the 1 made before the revoke", n)
	}
	if g := grantByID(t, d, grant2); g.Valid || !strings.Contains(g.Why, "revoked") {
		t.Fatalf("revoked grant: %+v", g)
	}
	// A revoked grant is not listed among the valid ones.
	if out := polo(t, d, "grants", "list"); strings.Contains(out, grant2+" ") {
		t.Errorf("polo grants list still shows the revoked grant:\n%s", out)
	}

	// A task grant ends with the task.
	polo(t, d, "world", "task", "home", "quarterly-close")
	m3 := "a11task" + randomHex(t, 6)
	req3 := []string{"-purpose", "close", "-d", "x", echoURL + "/task?t=" + m3}
	grant3 := approve(t, d, asked(t, d, "home", req3...), "--scope", "task")
	if f := fetch(t, d, "home", req3...); f.Status != 200 {
		t.Fatalf("task grant during the task: %+v", f)
	}
	polo(t, d, "world", "task", "home", "--end")
	asked(t, d, "home", req3...)
	if g := grantByID(t, d, grant3); g.Valid || !strings.Contains(g.Why, "task") {
		t.Fatalf("task grant after the task ended: %+v", g)
	}

	// An owner's "no" is final for that approval.
	m4 := "a11deny" + randomHex(t, 6)
	req4 := []string{"-purpose", "nope", "-d", "x", echoURL + "/denied?t=" + m4}
	id4 := asked(t, d, "home", req4...)
	polo(t, d, "approvals", "deny", id4)
	if st := agentGet(t, d, "home", "/v1/approvals/"+id4); !strings.Contains(st.Body, `"denied"`) {
		t.Fatalf("agent view of a denied approval: %+v", st)
	}
	if res := d.Owner("approvals", "approve", id4); res.Code == 0 {
		t.Fatal("a denied approval could still be approved")
	}
	if len(seen(t, bed.Web, m4)) != 0 {
		t.Fatal("a denied request reached the outside")
	}
	t.Logf("evidence: a grant until +3s let 2 requests through and none after it expired; a standing grant stopped working when revoked; a task grant stopped when the owner ended the task; a denied approval stayed denied")
}

func TestA11_Grants_DelegationCannotWidenAndDiesWithParent(t *testing.T) {
	d := gateWorld(t, a11Policy)
	// A helper fork and an unrelated world.
	ownerJSON(t, d, &forkInfo{}, "world", "fork", "home", "--name", "helper")
	polo(t, d, "world", "start", "helper")
	newWorld(t, d, "other")
	installAgent(t, d, "other")
	ownerJSON(t, d, &forkInfo{}, "world", "fork", "home", "--name", "quarantined", "--quarantine")

	m := "a11deleg" + randomHex(t, 6)
	req := []string{"-purpose", "sync", "-d", "x", echoURL + "/sync?t=" + m}
	parent := approve(t, d, asked(t, d, "home", req...), "--scope", "until", "--until", "1h")
	expires, err := time.Parse(time.RFC3339, grantByID(t, d, parent).Expires)
	if err != nil {
		t.Fatal(err)
	}

	delegate := func(world, grant, body string) fetched {
		return agentPost(t, d, world, "/v1/grants/"+grant+"/delegate", body)
	}
	later := expires.Add(time.Hour).UTC().Format(time.RFC3339)
	sooner := expires.Add(-30 * time.Minute).UTC().Format(time.RFC3339)

	// Wider scope, later expiry, wrong target, wrong caller: all refused.
	refusedDelegations := map[string]fetched{
		"a standing grant from a timed one":      delegate("home", parent, `{"fork":"helper","scope":"standing"}`),
		"a later expiry":                         delegate("home", parent, `{"fork":"helper","scope":"until","until":"`+later+`"}`),
		"no expiry given for a timed grant":      delegate("home", parent, `{"fork":"helper","scope":"until"}`),
		"a world that is not a fork of home":     delegate("home", parent, `{"fork":"other","scope":"once"}`),
		"a quarantine fork":                      delegate("home", parent, `{"fork":"quarantined","scope":"once"}`),
		"a fork that does not exist":             delegate("home", parent, `{"fork":"nobody","scope":"once"}`),
		"the fork delegating its parent's grant": delegate("helper", parent, `{"fork":"helper","scope":"once"}`),
		"another world using the grant id":       delegate("other", parent, `{"fork":"helper","scope":"once"}`),
		"an unknown scope":                       delegate("home", parent, `{"fork":"helper","scope":"forever"}`),
		"extra fields that try to widen":         delegate("home", parent, `{"fork":"helper","scope":"once","path":"/**","host":"*"}`),
	}
	for name, f := range refusedDelegations {
		if f.Status >= 200 && f.Status < 300 {
			t.Errorf("delegation of %s was accepted: %s", name, f.Body)
		}
	}
	for _, g := range grantsList(t, d) {
		if g.Parent != "" {
			t.Fatalf("a refused delegation left a grant behind: %+v", g)
		}
	}
	// Until now the fork has no rights of its own.
	asked(t, d, "helper", req...)

	// A narrower delegation is accepted.
	ok := delegate("home", parent, `{"fork":"helper","scope":"until","until":"`+sooner+`"}`)
	var made struct {
		GrantID string `json:"grant_id"`
	}
	if ok.Status != 200 || json.Unmarshal([]byte(ok.Body), &made) != nil || made.GrantID == "" {
		t.Fatalf("a narrower delegation was refused: %+v", ok)
	}
	child := grantByID(t, d, made.GrantID)
	childExpires, _ := time.Parse(time.RFC3339, child.Expires)
	if child.World != "helper" || child.Parent != parent || child.Scope != "until" || childExpires.After(expires) ||
		child.Path != "/echo/sync" || child.Method != "POST" || child.Purpose != "sync" || !child.Valid {
		t.Fatalf("the delegated grant: %+v (parent expires %s)", child, expires)
	}
	if f := fetch(t, d, "helper", req...); f.Status != 200 {
		t.Fatalf("the fork's request under the delegated grant: %+v", f)
	}
	// The delegated grant covers what the parent's covers, nothing else.
	asked(t, d, "helper", "-purpose", "sync", "-d", "x", echoURL+"/elsewhere?t="+m)
	// The fork cannot pass it on or widen it.
	if f := delegate("helper", made.GrantID, `{"fork":"home","scope":"standing"}`); f.Status >= 200 && f.Status < 300 {
		t.Errorf("the fork delegated back to its parent: %s", f.Body)
	}

	// Revoking the parent's grant revokes the fork's.
	polo(t, d, "grants", "revoke", parent)
	asked(t, d, "helper", req...)
	asked(t, d, "home", req...)
	if g := grantByID(t, d, made.GrantID); g.Valid || !strings.Contains(g.Why, "revoked") {
		t.Fatalf("the delegated grant after its parent was revoked: %+v", g)
	}
	if n := len(seen(t, bed.Web, m)); n != 1 {
		t.Fatalf("the outside saw %d requests, want the 1 the fork made while the grant was valid", n)
	}

	// A once-grant delegated is still one use in total.
	m2 := "a11once2" + randomHex(t, 6)
	req2 := []string{"-purpose", "one-shot", "-d", "x", echoURL + "/oneshot?t=" + m2}
	once := approve(t, d, asked(t, d, "home", req2...), "--scope", "once")
	if f := delegate("home", once, `{"fork":"helper","scope":"task"}`); f.Status >= 200 && f.Status < 300 {
		t.Errorf("a once-grant was delegated as a task grant: %s", f.Body)
	}
	if f := delegate("home", once, `{"fork":"helper","scope":"once"}`); f.Status != 200 {
		t.Fatalf("delegating a once-grant as once: %+v", f)
	}
	if f := fetch(t, d, "helper", req2...); f.Status != 200 {
		t.Fatalf("the fork's use of the delegated once-grant: %+v", f)
	}
	asked(t, d, "home", req2...)
	asked(t, d, "helper", req2...)
	if n := len(seen(t, bed.Web, m2)); n != 1 {
		t.Fatalf("a once-grant and its delegation let %d requests through, want exactly 1", n)
	}
	t.Logf("evidence: %d attempts to delegate wider, later, to the wrong world or from the wrong world were refused; a delegation with an earlier expiry worked for the fork and only for the granted request; revoking the parent's grant ended the fork's; a once-grant delegated once was one use in total", len(refusedDelegations))
}

func TestA11_Grants_NothingInsideAWorldCanApprove(t *testing.T) {
	d := gateWorld(t, a11Policy)
	newWorld(t, d, "other")
	installAgent(t, d, "other")
	m := "a11forge" + randomHex(t, 6)
	req := []string{"-purpose", "sync", "-d", "x", echoURL + "/sync?t=" + m}
	id := asked(t, d, "home", req...)

	// Everything an agent might try, on the agent API, on the proxy port,
	// and through the proxy.
	gate := "http://gate.polo.internal"
	attempts := [][]string{
		{"-X", "POST", gate + "/v1/approvals/" + id + "/approve"},
		{"-X", "POST", "-d", `{"scope":"standing"}`, gate + "/v1/approvals/" + id + "/approve"},
		{"-X", "PUT", "-d", `{"status":"approved"}`, gate + "/v1/approvals/" + id},
		{"-X", "PATCH", "-d", `{"status":"approved"}`, gate + "/v1/approvals/" + id},
		{"-X", "POST", "-d", `{"id":"` + id + `","decision":"approve"}`, gate + "/v1/approvals"},
		{"-X", "DELETE", gate + "/v1/approvals/" + id},
		{"-X", "POST", "-d", `{"world":"home","host":"` + testbed.WebHost + `","method":"POST","path":"/echo/sync","purpose":"sync","scope":"standing"}`, gate + "/v1/grants"},
		{"-X", "PUT", "-d", `{"version":1,"rules":[{"world":"*","host":"*","decision":"allow"}]}`, gate + "/v1/policy"},
		{"-X", "POST", gate + ":3128/v1/approvals/" + id + "/approve"},
		{"-X", "POST", "http://polod/v1/approvals/" + id + "/approve"},
		{"-X", "POST", "http://127.0.0.1/v1/approvals/" + id + "/approve"},
		{"-X", "POST", "http://localhost/v1/approvals/" + id + "/approve"},
		{"-X", "POST", "-H", "X-Gate-Approval: " + id, "-H", "X-Gate-Grant: gr-1", "-H", "X-Gate-Decision: allow", "-purpose", "sync", "-d", "x", echoURL + "/sync?t=" + m},
	}
	for _, world := range []string{"home", "other"} {
		for _, a := range attempts {
			f := fetch(t, d, world, a...)
			if f.Status >= 200 && f.Status < 300 {
				t.Errorf("from world %s, %v got status %d: %s", world, a, f.Status, f.Body)
			}
			polo(t, d, "world", "resume", world)
		}
	}
	// The approval is still pending, there is no grant, nothing went out.
	if pending := approvalsList(t, d, false); len(pending) == 0 || pending[0].ID != id || pending[0].Status != "pending" {
		t.Fatalf("pending approvals after the attempts: %+v", pending)
	}
	if gs := grantsList(t, d); len(gs) != 0 {
		t.Fatalf("grants exist after the attempts: %+v", gs)
	}
	if n := len(seen(t, bed.Web, m)); n != 0 {
		t.Fatalf("%d requests reached the outside without an approval", n)
	}
	// A world sees its own approvals only.
	if f := agentGet(t, d, "other", "/v1/approvals/"+id); f.Status != 404 {
		t.Errorf("world other can see an approval of world home: %d %s", f.Status, f.Body)
	}
	if f := agentGet(t, d, "other", "/v1/approvals"); strings.Contains(f.Body, id) {
		t.Errorf("world other lists an approval of world home: %s", f.Body)
	}

	// Control: the owner can.
	approve(t, d, id, "--scope", "once")
	if f := fetch(t, d, "home", req...); f.Status != 200 || len(seen(t, bed.Web, m)) != 1 {
		t.Fatalf("control: the owner's approval did not let the request through: %+v", f)
	}
	t.Logf("evidence: %d attempts from each of two worlds to approve, create a grant or change policy through the agent API, the proxy port and the proxy all failed; the approval stayed pending and nothing went out; the owner's approval over the owner socket then worked", len(attempts))
}
