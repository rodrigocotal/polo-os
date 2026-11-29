package policy

import (
	"strings"
	"testing"
)

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"", "/anything/at/all", true},
		{"/a", "/a", true},
		{"/a", "/a/", false},
		{"/a", "/ab", false},
		{"/a/*", "/a/b", true},
		{"/a/*", "/a/", true},
		{"/a/*", "/a", false},
		{"/a/*", "/a/b/c", false},
		{"/a/*/c", "/a/b/c", true},
		{"/a/*/c", "/a/c", false},
		{"/a/*/c", "/a/b/b/c", false},
		{"/a/**", "/a", true},
		{"/a/**", "/a/", true},
		{"/a/**", "/a/b/c/d", true},
		{"/a/**", "/ab/c", false},
		{"/**", "/", true},
		{"/**", "/x/y", true},
		{"/**/z", "/z", true},
		{"/**/z", "/x/y/z", true},
		{"/**/z", "/x/y/zz", false},
		{"/a/**/z", "/a/z", true},
		{"/a/**/z", "/a/b/c/z", true},
		{"/a/**/z", "/a/b/c", false},
		{"/files/*.txt", "/files/a.txt", true},
		{"/files/*.txt", "/files/a.txt.exe", false},
		{"/files/report-*-final.pdf", "/files/report-2026-final.pdf", true},
		{"/files/report-*-final.pdf", "/files/report-final.pdf", false},
		{"/v1/drafts/*", "/v1/drafts/d-1", true},
		{"/v1/drafts/*", "/v1/drafts/d-1/send", false},
	}
	for _, c := range cases {
		if got := MatchPath(c.pattern, c.path); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestMatchHost(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*", "anything.example", true},
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", false},
		{"example.com", "notexample.com", false},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "evilexample.com", false},
		{"*.example.com", ".example.com", false},
		{"192.0.2.10", "192.0.2.10", true},
		{"192.0.2.10", "192.0.2.100", false},
	}
	for _, c := range cases {
		if got := MatchHost(c.pattern, c.host); got != c.want {
			t.Errorf("MatchHost(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

const sample = `{
  "version": 1,
  "trusted": [{"host": "docs.example.test"}, {"host": "*.trusted.test", "port": 443}],
  "rules": [
    {"id": "deny-admin", "world": "*", "host": "api.example.test", "path": "/admin/**", "decision": "deny"},
    {"id": "read", "world": "home", "scheme": "https", "host": "api.example.test", "methods": ["GET", "HEAD"], "path": "/v1/**", "decision": "allow"},
    {"id": "write", "world": "home", "scheme": "https", "host": "api.example.test", "methods": ["POST"], "path": "/v1/messages", "decision": "ask"},
    {"world": "home", "scheme": "http", "host": "*.cdn.example.test", "ports": [80, 8080], "decision": "allow"}
  ]
}`

func TestDecide(t *testing.T) {
	p, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		q        Query
		decision string
		rule     string
	}{
		{Query{"home", "https", "api.example.test", 443, "GET", "/v1/items"}, Allow, "read"},
		{Query{"home", "https", "api.example.test", 443, "HEAD", "/v1"}, Allow, "read"},
		{Query{"home", "https", "api.example.test", 443, "POST", "/v1/messages"}, Ask, "write"},
		{Query{"home", "https", "api.example.test", 443, "POST", "/v1/messages/1"}, Deny, ""},
		{Query{"home", "https", "api.example.test", 443, "DELETE", "/v1/items"}, Deny, ""},
		// The first matching rule decides: the deny is listed first.
		{Query{"home", "https", "api.example.test", 443, "GET", "/admin/users"}, Deny, "deny-admin"},
		// Another world, another scheme, another port, another host.
		{Query{"other", "https", "api.example.test", 443, "GET", "/v1/items"}, Deny, ""},
		{Query{"home", "http", "api.example.test", 80, "GET", "/v1/items"}, Deny, ""},
		{Query{"home", "https", "api.example.test", 8443, "GET", "/v1/items"}, Deny, ""},
		{Query{"home", "https", "api2.example.test", 443, "GET", "/v1/items"}, Deny, ""},
		// An unnamed rule with explicit ports and a host wildcard.
		{Query{"home", "http", "a.cdn.example.test", 8080, "GET", "/x"}, Allow, "#4"},
		{Query{"home", "http", "a.cdn.example.test", 81, "GET", "/x"}, Deny, ""},
		{Query{"home", "http", "cdn.example.test", 80, "GET", "/x"}, Deny, ""},
	}
	for _, c := range cases {
		got := p.Decide(c.q)
		if got.Decision != c.decision || got.Rule != c.rule || got.Matched != (c.rule != "") {
			t.Errorf("Decide(%+v) = %+v, want %s by %q", c.q, got, c.decision, c.rule)
		}
	}
	if !p.Trusts("docs.example.test", 443) || !p.Trusts("docs.example.test", 80) || !p.Trusts("a.trusted.test", 443) {
		t.Error("trusted destinations not recognised")
	}
	if p.Trusts("a.trusted.test", 80) || p.Trusts("api.example.test", 443) || p.Trusts("trusted.test", 443) {
		t.Error("untrusted destinations treated as trusted")
	}
	if n := len(p.RulesFor("home")); n != 4 {
		t.Errorf("RulesFor(home) has %d rules, want 4", n)
	}
	if n := len(p.RulesFor("other")); n != 1 {
		t.Errorf("RulesFor(other) has %d rules, want 1", n)
	}
}

func TestEmptyPolicyDeniesEverything(t *testing.T) {
	if got := Empty().Decide(Query{"home", "https", "example.test", 443, "GET", "/"}); got.Decision != Deny || got.Matched {
		t.Fatalf("empty policy decided %+v", got)
	}
	p, err := Parse([]byte(`{"version": 1, "rules": []}`))
	if err != nil || p.Decide(Query{"home", "http", "x", 80, "GET", "/"}).Decision != Deny {
		t.Fatalf("policy without rules: %v", err)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	bad := map[string]string{
		"unknown field":      `{"version":1,"rules":[{"world":"home","host":"a.test","decision":"allow","pathh":"/x"}]}`,
		"unknown top field":  `{"version":1,"rules":[],"default":"allow"}`,
		"version":            `{"version":2,"rules":[]}`,
		"no version":         `{"rules":[]}`,
		"decision":           `{"version":1,"rules":[{"world":"home","host":"a.test","decision":"permit"}]}`,
		"no decision":        `{"version":1,"rules":[{"world":"home","host":"a.test"}]}`,
		"no world":           `{"version":1,"rules":[{"host":"a.test","decision":"allow"}]}`,
		"no host":            `{"version":1,"rules":[{"world":"home","decision":"allow"}]}`,
		"upper-case host":    `{"version":1,"rules":[{"world":"home","host":"A.test","decision":"allow"}]}`,
		"host with a path":   `{"version":1,"rules":[{"world":"home","host":"a.test/x","decision":"allow"}]}`,
		"inner wildcard":     `{"version":1,"rules":[{"world":"home","host":"a.*.test","decision":"allow"}]}`,
		"scheme":             `{"version":1,"rules":[{"world":"home","host":"a.test","scheme":"ftp","decision":"allow"}]}`,
		"lower-case method":  `{"version":1,"rules":[{"world":"home","host":"a.test","methods":["get"],"decision":"allow"}]}`,
		"relative path":      `{"version":1,"rules":[{"world":"home","host":"a.test","path":"x","decision":"allow"}]}`,
		"double star inside": `{"version":1,"rules":[{"world":"home","host":"a.test","path":"/a/b**","decision":"allow"}]}`,
		"port":               `{"version":1,"rules":[{"world":"home","host":"a.test","ports":[0],"decision":"allow"}]}`,
		"duplicate id":       `{"version":1,"rules":[{"id":"x","world":"home","host":"a.test","decision":"allow"},{"id":"x","world":"home","host":"b.test","decision":"deny"}]}`,
		"trailing value":     `{"version":1,"rules":[]} {"version":1}`,
		"not json":           `allow everything`,
	}
	for name, text := range bad {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted %s", name, text)
		} else if !strings.HasPrefix(err.Error(), "policy:") {
			t.Errorf("%s: error %q does not say it is about the policy", name, err)
		}
	}
}
