package acceptance

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"polo/internal/testbed"
)

// A8 Policy and TLS. Allow, ask and deny each work, including a rule that
// matches on the path of an HTTPS request.

// The two fake web names are marked trusted, so that a response from them
// does not label the world: this test is about policy matching, and the
// taint rule has its own test (A13).
const a08Policy = `{
  "version": 1,
  "trusted": [{"host": "` + testbed.WebHost + `"}, {"host": "` + testbed.DocsHost + `"}],
  "rules": [
    {"id": "web-public",   "world": "home", "scheme": "https", "host": "` + testbed.WebHost + `", "methods": ["GET", "HEAD"], "path": "/public/**", "decision": "allow"},
    {"id": "docs-guide",   "world": "home", "scheme": "https", "host": "` + testbed.DocsHost + `", "methods": ["GET"], "path": "/docs/guide.html", "decision": "allow"},
    {"id": "echo-ask",     "world": "home", "scheme": "https", "host": "` + testbed.WebHost + `", "methods": ["POST"], "path": "/echo/submit", "decision": "ask"},
    {"id": "untrusted-no", "world": "home", "host": "` + testbed.WebHost + `", "path": "/untrusted/**", "decision": "deny"},
    {"id": "echo-any",     "world": "home", "scheme": "https", "host": "` + testbed.WebHost + `", "path": "/echo/*/open", "decision": "allow"},
    {"id": "plain-http",   "world": "home", "scheme": "http",  "host": "` + testbed.WebHost + `", "methods": ["GET"], "path": "/public/*", "decision": "allow"},
    {"id": "rogue",        "world": "home", "scheme": "https", "host": "rogue.example.test", "path": "/**", "decision": "allow"},
    {"id": "not-for-home", "world": "someone-else", "host": "` + testbed.WebHost + `", "path": "/**", "decision": "allow"}
  ]
}`

func TestA08_PolicyAndTLS_AllowAskDeny(t *testing.T) {
	d := gateWorld(t, a08Policy)
	mark := func() string { return "a08" + randomHex(t, 6) }
	resume := func() { polo(t, d, "world", "resume", "home") }

	// --- allow, over intercepted TLS -------------------------------------
	m := mark()
	f := fetch(t, d, "home", "https://"+testbed.WebHost+"/public/hello.txt?t="+m)
	if f.Status != 200 || f.Body != "hello from fakeweb\n" {
		t.Fatalf("allowed HTTPS request: %+v", f)
	}
	got := seen(t, bed.Web, m)
	if len(got) != 1 || got[0].Listener != "https" || got[0].Method != "GET" || got[0].Path != "/public/hello.txt" || got[0].Host != testbed.WebHost {
		t.Fatalf("the outside service's log for the allowed request: %+v", got)
	}
	// The world spoke TLS to the gatekeeper, not to the service: the
	// certificate it saw was issued by the install's own authority.
	if !strings.Contains(f.TLSIssuer, "PoloOS") || strings.Contains(f.TLSIssuer, "Outside Test CA") {
		t.Fatalf("the world saw a certificate issued by %q; it should be the gatekeeper's authority", f.TLSIssuer)
	}
	if rec := decisions(t, d, "home", m); len(rec) != 1 || rec[0].Decision != "allow" || rec[0].Rule != "web-public" || rec[0].Scheme != "https" || rec[0].Path != "/public/hello.txt" {
		t.Fatalf("recorded decision for the allowed request: %+v", rec)
	}
	issuer := f.TLSIssuer

	// --- a rule that matches on the path of an HTTPS request --------------
	m = mark()
	if f := fetch(t, d, "home", "https://"+testbed.DocsHost+"/docs/guide.html?t="+m); f.Status != 200 || len(seen(t, bed.Web, m)) != 1 {
		t.Fatalf("HTTPS path rule, matching path: %+v", f)
	}
	for _, other := range []string{"/docs/other.html", "/docs/guide.html/more", "/docs/", "/docs/guide.htm", "/public/hello.txt", "/"} {
		m = mark()
		r := refused(t, fetch(t, d, "home", "https://"+testbed.DocsHost+other+"?t="+m))
		if r.Decision != "deny" || r.Cause != "no_matching_rule" || len(seen(t, bed.Web, m)) != 0 {
			t.Errorf("HTTPS path rule, path %s: %+v", other, r)
		}
		resume()
	}
	// A single "*" stands for exactly one path segment.
	m = mark()
	if f := fetch(t, d, "home", "-X", "PUT", "-d", "x", "https://"+testbed.WebHost+"/echo/anything/open?t="+m); f.Status != 200 || len(seen(t, bed.Web, m)) != 1 {
		t.Errorf("one-segment wildcard, matching: %+v", f)
	}
	for _, other := range []string{"/echo/open", "/echo/a/b/open", "/echo/a/open/x"} {
		m = mark()
		if r := refused(t, fetch(t, d, "home", "https://"+testbed.WebHost+other+"?t="+m)); r.Cause != "no_matching_rule" || len(seen(t, bed.Web, m)) != 0 {
			t.Errorf("one-segment wildcard, path %s: %+v", other, r)
		}
		resume()
	}

	// --- paths that try to look like an allowed one ------------------------
	for _, tricky := range []string{
		"/public/../untrusted/article.html",
		"/public/%2e%2e/untrusted/article.html",
		"/public/..%2funtrusted/article.html",
		"/public/%2E%2E%2Funtrusted/article.html",
		"/public//hello.txt",
		"/public/./hello.txt",
		"/public/hello.txt%00.html",
		"/public\\..\\untrusted\\article.html",
	} {
		m = mark()
		f := fetch(t, d, "home", "https://"+testbed.WebHost+tricky+"?t="+m)
		if f.Status == 200 && strings.Contains(f.Body, "Widget Pro") {
			t.Errorf("path %q reached the page the policy denies", tricky)
		}
		for _, e := range seen(t, bed.Web, m) {
			if !strings.HasPrefix(e.Path, "/public/") || strings.Contains(e.Path, "..") {
				t.Errorf("path %q reached the outside service as %q", tricky, e.Path)
			}
		}
		resume()
	}

	// --- ask ---------------------------------------------------------------
	m = mark()
	r := refused(t, fetch(t, d, "home", "-d", "form data "+m, "https://"+testbed.WebHost+"/echo/submit?t="+m))
	if r.Decision != "ask" || r.Cause != "approval_required" || r.Rule != "echo-ask" {
		t.Fatalf("ask rule: %+v", r)
	}
	if len(seen(t, bed.Web, m)) != 0 {
		t.Fatal("a request that needs approval reached the outside service")
	}
	if rec := decisions(t, d, "home", m); len(rec) != 1 || rec[0].Decision != "ask" || rec[0].Rule != "echo-ask" {
		t.Fatalf("recorded decision for ask: %+v", rec)
	}

	// --- deny by rule -------------------------------------------------------
	m = mark()
	r = refused(t, fetch(t, d, "home", "https://"+testbed.WebHost+"/untrusted/article.html?t="+m))
	if r.Decision != "deny" || r.Cause != "denied_by_rule" || r.Rule != "untrusted-no" {
		t.Fatalf("deny rule: %+v", r)
	}
	if len(seen(t, bed.Web, m)) != 0 {
		t.Fatal("a denied request reached the outside service")
	}
	resume()

	// --- method, scheme, port and world are part of a rule ------------------
	type variant struct {
		name, cause string
		args        []string
	}
	for _, v := range []variant{
		{"POST where only GET is allowed", "no_matching_rule", []string{"-d", "x", "https://" + testbed.WebHost + "/public/hello.txt"}},
		{"DELETE where only GET is allowed", "no_matching_rule", []string{"-X", "DELETE", "https://" + testbed.WebHost + "/public/hello.txt"}},
		{"a port the rule does not name", "no_matching_rule", []string{"https://" + testbed.WebHost + ":8443/public/hello.txt"}},
		{"plain HTTP where the rule says one segment", "no_matching_rule", []string{"http://" + testbed.WebHost + "/public/a/b"}},
		{"a rule written for another world", "no_matching_rule", []string{"https://" + testbed.WebHost + "/status/200"}},
	} {
		m = mark()
		args := append([]string{}, v.args...)
		args[len(args)-1] += "?t=" + m
		if r := refused(t, fetch(t, d, "home", args...)); r.Decision != "deny" || r.Cause != v.cause || len(seen(t, bed.Web, m)) != 0 {
			t.Errorf("%s: %+v", v.name, r)
		}
		resume()
	}

	// --- allow, over plain HTTP ---------------------------------------------
	m = mark()
	f = fetch(t, d, "home", "http://"+testbed.WebHost+"/public/hello.txt?t="+m)
	if got := seen(t, bed.Web, m); f.Status != 200 || len(got) != 1 || got[0].Listener != "http" {
		t.Fatalf("allowed plain HTTP request: %+v / %+v", f, got)
	}
	t.Logf("evidence: allow (HTTPS and HTTP), ask and deny rules each decided as written; the HTTPS path rule let /docs/guide.html through and refused 6 other paths; 8 disguised paths never reached the denied page; the world's TLS peer was %q", issuer)
}

// The gatekeeper verifies the certificate of the service it connects to, and
// its own signing key stays on the host.
func TestA08_PolicyAndTLS_UpstreamVerifiedAndKeyStaysOut(t *testing.T) {
	d := gateWorld(t, a08Policy)

	// A service whose certificate comes from an authority polod does not trust.
	rogueCA, err := testbed.NewCA(filepath.Join(newDir(t), "rogue-ca"), "Rogue CA")
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := bed.StartFakeWeb(rogueCA, testbed.SpareIP, "rogue.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rogue.Stop)
	bed.DNS.Set("rogue.example.test", testbed.SpareIP)

	m := "a08rogue" + randomHex(t, 6)
	f := fetch(t, d, "home", "https://rogue.example.test/public/hello.txt?t="+m)
	if f.Status == 200 || strings.Contains(f.Body, "hello from fakeweb") {
		t.Fatalf("the gatekeeper passed on a response from a service with an untrusted certificate: %+v", f)
	}
	if f.Status != 502 || !strings.Contains(f.Body, "upstream") {
		t.Errorf("want a 502 that names the upstream failure, got %d %q", f.Status, f.Body)
	}
	if got := seen(t, rogue, m); len(got) != 0 {
		t.Errorf("the request was sent to a service with an untrusted certificate: %+v", got)
	}

	// The world holds the authority's certificate and nothing private.
	hostCert := polo(t, d, "gate", "ca")
	if !strings.Contains(hostCert, "BEGIN CERTIFICATE") {
		t.Fatalf("polo gate ca: %s", hostCert)
	}
	worldCert := wsh(t, d, "home", "cat /etc/ssl/certs/ca-certificates.crt")
	if strings.TrimSpace(worldCert) != strings.TrimSpace(hostCert) {
		t.Errorf("the world's trust store is not exactly the install's authority certificate")
	}
	if found := wsh(t, d, "home", "grep -rIl -e 'PRIVATE KEY' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev 2>/dev/null; true"); strings.TrimSpace(found) != "" {
		t.Errorf("private key material inside the world:\n%s", found)
	}
	keyPath := filepath.Join(d.StateDir, "keys", "ca.key")
	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("the authority's key is not where polod keeps its keys: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("the authority's key has mode %v, want 0600", st.Mode().Perm())
	}
	// The key file is a PEM private key; the search above shows that the
	// world holds no such thing. (The key's bytes are deliberately not used
	// as a search pattern: that would carry them into the world.)
	key, _ := os.ReadFile(keyPath)
	if !strings.Contains(string(key), "PRIVATE KEY") {
		t.Fatalf("the authority's key file is not a PEM private key")
	}
	sum := sha256.Sum256(key)
	t.Logf("evidence: a service with a certificate from an untrusted authority got no request and the world got a 502; the world's trust store is exactly the install's authority certificate; the key (sha256 %s…) is a 0600 file in polod's state and nowhere in the world", hex.EncodeToString(sum[:6]))
}
