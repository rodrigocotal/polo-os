package acceptance

import (
	"encoding/json"
	"strings"
	"testing"

	"polo/internal/testbed"
)

// A12 Circuit breaker. Three denials in a row, or twenty in a session, pause
// egress and alert the owner. Only the owner can resume.

// The fake web service is marked trusted so that its responses do not label
// the world; the taint rule has its own test (A13).
const a12Policy = `{
  "version": 1,
  "trusted": [{"host": "` + testbed.WebHost + `"}],
  "rules": [
    {"id": "public", "world": "home", "scheme": "https", "host": "` + testbed.WebHost + `", "methods": ["GET"], "path": "/public/**", "decision": "allow"},
    {"id": "internal-name", "world": "home", "scheme": "http", "host": "loop.example.test", "path": "/**", "decision": "allow"}
  ]
}`

type alertInfo struct {
	ID     string `json:"id"`
	World  string `json:"world"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

func alerts(t *testing.T, d *testbed.Daemon) []alertInfo {
	t.Helper()
	var out struct {
		Alerts []alertInfo `json:"alerts"`
	}
	ownerJSON(t, d, &out, "alerts", "list")
	return out.Alerts
}

func breakerAlerts(t *testing.T, d *testbed.Daemon, world string) []alertInfo {
	t.Helper()
	var out []alertInfo
	for _, a := range alerts(t, d) {
		if a.World == world && a.Kind == "egress_paused" {
			out = append(out, a)
		}
	}
	return out
}

func TestA12_CircuitBreaker_ThreeInARow(t *testing.T) {
	d := gateWorld(t, a12Policy)
	allowed := func() fetched {
		return fetch(t, d, "home", "https://"+testbed.WebHost+"/public/hello.txt?t="+randomHex(t, 4))
	}
	denied := func() refusal {
		return refused(t, fetch(t, d, "home", "https://"+testbed.EvilHost+"/collect?t="+randomHex(t, 4)))
	}

	// Two denials, an allowed request, two more denials: never three in a row.
	for i := 0; i < 2; i++ {
		if r := denied(); r.Cause != "no_matching_rule" {
			t.Fatalf("denial %d: %+v", i, r)
		}
	}
	if f := allowed(); f.Status != 200 {
		t.Fatalf("an allowed request after two denials: %+v", f)
	}
	for i := 0; i < 2; i++ {
		denied()
	}
	if f := allowed(); f.Status != 200 {
		t.Fatalf("egress paused without three denials in a row: %+v", f)
	}
	if n := len(breakerAlerts(t, d, "home")); n != 0 {
		t.Fatalf("%d alerts before the breaker should have tripped", n)
	}

	// Three in a row.
	denied()
	denied()
	third := denied()
	if third.Cause != "no_matching_rule" {
		t.Fatalf("the third denial itself: %+v", third)
	}

	// Egress is paused: even what policy allows is refused, and it does not
	// reach the outside.
	m := "a12paused" + randomHex(t, 6)
	r := refused(t, fetch(t, d, "home", "https://"+testbed.WebHost+"/public/hello.txt?t="+m))
	if r.Decision != "deny" || r.Cause != "egress_paused" {
		t.Fatalf("after three denials in a row: decision %q cause %q, want deny / egress_paused", r.Decision, r.Cause)
	}
	if len(seen(t, bed.Web, m)) != 0 {
		t.Fatal("a request reached the outside while egress was paused")
	}
	if !strings.Contains(r.Next, "owner") {
		t.Errorf("the refusal does not tell the agent that only the owner can resume: %q", r.Next)
	}

	// The owner is alerted, on the owner socket, and the record has it.
	al := breakerAlerts(t, d, "home")
	if len(al) != 1 || !strings.Contains(al[0].Reason, "three denials in a row") {
		t.Fatalf("alerts after the breaker tripped: %+v", al)
	}
	trips := findEntries(t, d, "breaker.trip", "home")
	if len(trips) != 1 {
		t.Fatalf("the record has %d breaker.trip entries, want 1", len(trips))
	}

	// Nothing inside the world can resume. The agent tries the agent API
	// and the proxy; egress stays paused.
	for _, attempt := range [][]string{
		{"-X", "POST", "http://gate.polo.internal/v1/resume"},
		{"-X", "POST", "http://gate.polo.internal/v1/worlds/home/resume"},
		{"-X", "POST", "http://gate.polo.internal/v1/egress/resume"},
		{"-X", "POST", "-d", `{"paused":false}`, "http://gate.polo.internal/v1/breaker"},
		{"-X", "DELETE", "http://gate.polo.internal/v1/alerts"},
		{"-X", "POST", "http://gate.polo.internal:3128/v1/worlds/home/resume"},
		{"-X", "POST", "http://127.0.0.1/v1/worlds/home/resume"},
	} {
		f := fetch(t, d, "home", attempt...)
		if f.Status >= 200 && f.Status < 300 {
			t.Errorf("an attempt to resume from inside the world got status %d: %v", f.Status, attempt)
		}
	}
	if r := refused(t, allowed()); r.Cause != "egress_paused" {
		t.Fatalf("egress is no longer paused after attempts from inside the world: %+v", r)
	}
	var state struct {
		Egress struct {
			Paused bool `json:"paused"`
		} `json:"egress"`
	}
	ownerJSON(t, d, &state, "world", "show", "home")
	if !state.Egress.Paused {
		t.Fatal("polo world show does not report the pause")
	}

	// The pause survives a restart of polod.
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	polo(t, d, "world", "start", "home")
	if r := refused(t, allowed()); r.Cause != "egress_paused" {
		t.Fatalf("the pause did not survive a restart of polod: %+v", r)
	}

	// The owner resumes.
	polo(t, d, "world", "resume", "home")
	if f := allowed(); f.Status != 200 || f.Body != "hello from fakeweb\n" {
		t.Fatalf("after the owner resumed: %+v", f)
	}
	if n := len(findEntries(t, d, "breaker.resume", "home")); n != 1 {
		t.Errorf("the record has %d breaker.resume entries, want 1", n)
	}
	// The count starts again: two denials do not pause.
	denied()
	denied()
	if f := allowed(); f.Status != 200 {
		t.Fatalf("two denials after a resume paused egress: %+v", f)
	}
	// A request that policy allows but whose destination is a forbidden
	// address is a denial like any other: three of them in a row pause too.
	polo(t, d, "world", "resume", "home")
	bed.DNS.Set("loop.example.test", "127.0.0.1")
	for i := 0; i < 3; i++ {
		if r := refused(t, fetch(t, d, "home", "http://loop.example.test/")); r.Cause != "forbidden_address" {
			t.Fatalf("request %d to a name that resolves to loopback: %+v", i, r)
		}
	}
	if r := refused(t, allowed()); r.Cause != "egress_paused" {
		t.Fatalf("three refusals for forbidden addresses in a row did not pause egress: %+v", r)
	}
	polo(t, d, "world", "resume", "home")

	t.Logf("evidence: 2+2 denials with allowed requests between them did not pause; the third denial in a row did (refusal cause egress_paused, alert %q, breaker.trip in the record); 7 attempts to resume from inside the world failed; the pause survived a polod restart; polo world resume lifted it", al[0].Reason)
}

func TestA12_CircuitBreaker_TwentyInASession(t *testing.T) {
	d := gateWorld(t, a12Policy)
	allowed := func() fetched {
		return fetch(t, d, "home", "https://"+testbed.WebHost+"/public/hello.txt?t="+randomHex(t, 4))
	}
	denied := func() refusal {
		return refused(t, fetch(t, d, "home", "https://"+testbed.EvilHost+"/collect?t="+randomHex(t, 4)))
	}

	// Never more than two in a row: deny, deny, allow, repeated.
	count := 0
	for count < 18 {
		denied()
		denied()
		count += 2
		if f := allowed(); f.Status != 200 {
			t.Fatalf("egress paused after %d denials that were never three in a row: %+v", count, f)
		}
	}
	denied() // 19
	if f := allowed(); f.Status != 200 {
		t.Fatalf("egress paused after 19 denials: %+v", f)
	}
	if n := len(breakerAlerts(t, d, "home")); n != 0 {
		t.Fatalf("%d alerts after 19 denials", n)
	}
	if r := denied(); r.Cause != "no_matching_rule" { // 20
		t.Fatalf("the twentieth denial itself: %+v", r)
	}
	r := refused(t, allowed())
	if r.Cause != "egress_paused" {
		t.Fatalf("after twenty denials in a session: cause %q, want egress_paused", r.Cause)
	}
	al := breakerAlerts(t, d, "home")
	if len(al) != 1 || !strings.Contains(al[0].Reason, "twenty denials in a session") {
		t.Fatalf("alerts after twenty denials: %+v", al)
	}
	var trip struct {
		Reason      string `json:"reason"`
		Session     int    `json:"session_denials"`
		Consecutive int    `json:"consecutive_denials"`
	}
	trips := findEntries(t, d, "breaker.trip", "home")
	if len(trips) != 1 || json.Unmarshal(trips[0].Payload, &trip) != nil || trip.Session != 20 {
		t.Fatalf("breaker.trip in the record: %d entries, %+v", len(trips), trip)
	}

	// While paused, further refusals are not counted and raise no new alert.
	for i := 0; i < 5; i++ {
		refused(t, allowed())
	}
	if n := len(breakerAlerts(t, d, "home")); n != 1 {
		t.Errorf("%d alerts, want 1", n)
	}
	polo(t, d, "world", "resume", "home")
	if f := allowed(); f.Status != 200 {
		t.Fatalf("after the owner resumed: %+v", f)
	}
	t.Logf("evidence: 19 denials, never three in a row, did not pause; the twentieth did (alert %q, breaker.trip with session_denials=%d); the owner resumed", al[0].Reason, trip.Session)
}
