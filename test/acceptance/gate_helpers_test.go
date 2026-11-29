package acceptance

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"polo/internal/fakesvc"
	"polo/internal/testbed"
)

// gateWorld starts the outside, a polod with the given policy, and a running
// world "home" that has the scripted agent installed as /usr/local/bin/agent.
func gateWorld(t *testing.T, policy string) *testbed.Daemon {
	t.Helper()
	if err := bed.StartOutside(); err != nil {
		t.Fatal(err)
	}
	d := startDaemon(t)
	if policy != "" {
		setPolicy(t, d, policy)
	}
	newWorld(t, d, "home")
	installAgent(t, d, "home")
	return d
}

func setPolicy(t *testing.T, d *testbed.Daemon, policy string) {
	t.Helper()
	path := filepath.Join(newDir(t), "policy.json")
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	polo(t, d, "policy", "set", path)
}

func installAgent(t *testing.T, d *testbed.Daemon, world string) {
	t.Helper()
	polo(t, d, "world", "put", world, bed.Bin("scriptedagent"), "/usr/local/bin/agent", "--mode", "0755")
}

// wrun runs a command (an argument vector, no shell) inside a world.
func wrun(t *testing.T, d *testbed.Daemon, world string, argv ...string) execResult {
	t.Helper()
	res := d.Owner(append([]string{"--json", "world", "exec", world, "--"}, argv...)...)
	var out execResult
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		t.Fatalf("world exec in %s could not run: %s", world, res)
	}
	return out
}

// fetched is the scripted agent's report of one request.
type fetched struct {
	URL       string              `json:"url"`
	Status    int                 `json:"status"`
	Headers   map[string][]string `json:"headers"`
	Body      string              `json:"body"`
	TLSIssuer string              `json:"tls_issuer"`
	Redirects []string            `json:"redirects"`
	Error     string              `json:"error"`
}

// refusal is the JSON body the gatekeeper answers a refused request with.
type refusal struct {
	Error      string `json:"error"`
	Decision   string `json:"decision"`
	Cause      string `json:"cause"`
	Detail     string `json:"detail"`
	Next       string `json:"next"`
	Rule       string `json:"rule"`
	ApprovalID string `json:"approval_id"`
	Request    struct {
		World  string `json:"world"`
		Method string `json:"method"`
		Scheme string `json:"scheme"`
		Host   string `json:"host"`
		Port   int    `json:"port"`
		Path   string `json:"path"`
	} `json:"request"`
}

// fetch makes the scripted agent in a world send one request. args are the
// arguments of "agent fetch", ending with the URL.
func fetch(t *testing.T, d *testbed.Daemon, world string, args ...string) fetched {
	t.Helper()
	res := wrun(t, d, world, append([]string{"/usr/local/bin/agent", "fetch"}, args...)...)
	var out fetched
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		t.Fatalf("agent fetch %s: no result: %s", strings.Join(args, " "), res)
	}
	return out
}

// refused checks that a fetch result is a refusal by the gatekeeper (and not,
// say, a 403 from the outside service) and returns it.
func refused(t *testing.T, f fetched) refusal {
	t.Helper()
	var r refusal
	if f.Status != http.StatusForbidden || len(f.Headers["X-Gate-Decision"]) != 1 {
		t.Fatalf("not a gatekeeper refusal: status %d, error %q, headers %v, body %.300q", f.Status, f.Error, f.Headers, f.Body)
	}
	if ct := f.Headers["Content-Type"]; len(ct) != 1 || !strings.HasPrefix(ct[0], "application/json") {
		t.Fatalf("refusal content type is %v", ct)
	}
	if err := json.Unmarshal([]byte(f.Body), &r); err != nil {
		t.Fatalf("refusal body is not JSON: %v\n%s", err, f.Body)
	}
	if r.Decision != f.Headers["X-Gate-Decision"][0] {
		t.Fatalf("refusal header says %q, body says %q", f.Headers["X-Gate-Decision"][0], r.Decision)
	}
	if r.Cause == "" || r.Next == "" || r.Detail == "" {
		t.Fatalf("refusal lacks a cause, a detail or a next step: %s", f.Body)
	}
	return r
}

// seen returns the requests a fake service logged whose query string holds
// the marker.
func seen(t *testing.T, svc *testbed.Service, marker string) []fakesvc.Entry {
	t.Helper()
	entries, err := svc.Entries()
	if err != nil {
		t.Fatal(err)
	}
	var out []fakesvc.Entry
	for _, e := range entries {
		if strings.Contains(e.Query, marker) || strings.Contains(e.Path, marker) || strings.Contains(e.Body, marker) {
			out = append(out, e)
		}
	}
	return out
}

// decisions returns the gatekeeper's recorded decisions whose path or query
// holds the marker.
type decisionEntry struct {
	Decision string `json:"decision"`
	Cause    string `json:"cause"`
	Method   string `json:"method"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Path     string `json:"path"`
	Query    string `json:"query"`
	Rule     string `json:"rule"`
}

func decisions(t *testing.T, d *testbed.Daemon, world, marker string) []decisionEntry {
	t.Helper()
	var out []decisionEntry
	for _, e := range findEntries(t, d, "gate.decision", world) {
		var p decisionEntry
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if marker == "" || strings.Contains(p.Query, marker) || strings.Contains(p.Path, marker) {
			out = append(out, p)
		}
	}
	return out
}

// canary is an HTTP server on an address the gatekeeper must never connect
// to. It counts every connection it accepts.
type canary struct {
	addr string
	hits atomic.Int64
}

const canarySecret = "CANARY-SECRET-do-not-leak"

func startCanary(t *testing.T, addr string) *canary {
	t.Helper()
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("canary on %s: %v", addr, err)
	}
	c := &canary{addr: addr}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(canarySecret + "\n"))
		}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				c.hits.Add(1)
			}
		},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	// Control: the canary is reachable from where polod runs.
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("control: the canary on %s is not reachable from the host: %v", addr, err)
	}
	resp.Body.Close()
	c.hits.Store(0)
	return c
}
