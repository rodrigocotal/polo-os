package connector

import (
	"strings"
	"testing"
	"time"
)

const good = `{
  "name": "mail",
  "base": "https://mail.example.test",
  "secret": "mail-token",
  "private": true,
  "actions": {
    "list":   {"method": "GET",  "path": "/v1/inbox"},
    "read":   {"method": "GET",  "path": "/v1/inbox/{id}"},
    "draft":  {"method": "POST", "path": "/v1/drafts", "class": "reversible",
               "inverse": {"method": "DELETE", "path": "/v1/drafts/{result.id}"}},
    "label":  {"method": "PUT",  "path": "/v1/inbox/{id}/labels/{label}", "class": "reversible",
               "inverse": {"method": "DELETE", "path": "/v1/inbox/{id}/labels/{label}"}},
    "pay":    {"method": "POST", "path": "/v1/payments", "class": "refundable"},
    "send":   {"method": "POST", "path": "/v1/messages", "class": "final", "hold": "30s"}
  }
}`

func TestParse(t *testing.T) {
	m, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "mail" || m.Scheme() != "https" || m.Host() != "mail.example.test" || m.Port() != 443 || !m.Private || m.Secret != "mail-token" {
		t.Fatalf("manifest: %+v", m)
	}
	send := m.Actions["send"]
	if send.Class != Final || send.HoldPeriod() != 30*time.Second || send.Reads() {
		t.Fatalf("send: %+v", send)
	}
	if list := m.Actions["list"]; !list.Reads() || list.Class != "" {
		t.Fatalf("list: %+v", list)
	}
	other, err := Parse([]byte(`{"name":"web","base":"http://Web.Example.Test:8080/","private":false,"actions":{"get":{"method":"GET","path":"/"}}}`))
	if err != nil || other.Scheme() != "http" || other.Host() != "web.example.test" || other.Port() != 8080 {
		t.Fatalf("http connector: %+v %v", other, err)
	}
}

func TestParseRefuses(t *testing.T) {
	change := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("test is out of date: %q not in the manifest", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	cases := map[string]string{
		"not JSON":                         `{`,
		"two values":                       good + good,
		"an unknown field":                 change(`"private": true,`, `"private": true, "trusted": true,`),
		"an unknown action field":          change(`"class": "refundable"`, `"class": "refundable", "retry": 3`),
		"an auth scheme with a line break": change(`"private": true,`, `"private": true, "auth_scheme": "Bearer\r\nX-Injected: 1",`),
		"an auth scheme with a space":      change(`"private": true,`, `"private": true, "auth_scheme": "Bearer x",`),
		"a bad name":                       change(`"name": "mail"`, `"name": "Mail Service"`),
		"a base with a path":               change(`https://mail.example.test`, `https://mail.example.test/api`),
		"a base with a query":              change(`https://mail.example.test`, `https://mail.example.test?x=1`),
		"a base with credentials":          change(`https://mail.example.test`, `https://user:pw@mail.example.test`),
		"a base that is not http":          change(`https://mail.example.test`, `ftp://mail.example.test`),
		"a bad port":                       change(`https://mail.example.test`, `https://mail.example.test:99999`),
		"a secret over plain http":         change(`https://mail.example.test`, `http://mail.example.test`),
		"no actions":                       `{"name":"mail","base":"https://mail.example.test","private":false,"actions":{}}`,
		"a bad action name":                change(`"pay":`, `"Pay!":`),
		"a bad method":                     change(`"method": "PUT"`, `"method": "CONNECT"`),
		"a write without a class":          change(`, "class": "refundable"`, ``),
		"an unknown class":                 change(`"class": "refundable"`, `"class": "harmless"`),
		"a read with a class":              change(`{"method": "GET",  "path": "/v1/inbox"}`, `{"method": "GET",  "path": "/v1/inbox", "class": "final", "hold": "1s"}`),
		"a reversible without an inverse": change(`"class": "reversible",
               "inverse": {"method": "DELETE", "path": "/v1/drafts/{result.id}"}`, `"class": "reversible"`),
		"a refundable with an inverse":     change(`"class": "refundable"`, `"class": "refundable", "inverse": {"method": "DELETE", "path": "/v1/payments/{result.id}"}`),
		"a final without a hold":           change(`, "hold": "30s"`, ``),
		"a final with a bad hold":          change(`"hold": "30s"`, `"hold": "soon"`),
		"a final with a negative hold":     change(`"hold": "30s"`, `"hold": "-5s"`),
		"a final with an inverse":          change(`"hold": "30s"`, `"hold": "30s", "inverse": {"method": "DELETE", "path": "/v1/messages/{result.id}"}`),
		"a refundable with a hold":         change(`"class": "refundable"`, `"class": "refundable", "hold": "5s"`),
		"a relative path":                  change(`"path": "/v1/payments"`, `"path": "v1/payments"`),
		"a path with a query":              change(`"path": "/v1/payments"`, `"path": "/v1/payments?admin=1"`),
		"a path with dots":                 change(`"path": "/v1/payments"`, `"path": "/v1/../admin"`),
		"a path with an empty segment":     change(`"path": "/v1/payments"`, `"path": "/v1//payments"`),
		"a parameter inside a segment":     change(`"path": "/v1/inbox/{id}"}`, `"path": "/v1/inbox/msg-{id}"}`),
		"two parameters in a segment":      change(`"path": "/v1/inbox/{id}"}`, `"path": "/v1/inbox/{id}{x}"}`),
		"an unclosed parameter":            change(`"path": "/v1/inbox/{id}"}`, `"path": "/v1/inbox/{id"}`),
		"a result field in an action path": change(`"path": "/v1/inbox/{id}"}`, `"path": "/v1/inbox/{result.id}"}`),
		"a bad inverse method":             change(`"inverse": {"method": "DELETE", "path": "/v1/drafts/{result.id}"}`, `"inverse": {"method": "BREW", "path": "/v1/drafts/{result.id}"}`),
		"a bad inverse path":               change(`"path": "/v1/drafts/{result.id}"`, `"path": "/v1/drafts/{result.id}/../.."`),
	}
	for name, text := range cases {
		if m, err := Parse([]byte(text)); err == nil {
			t.Errorf("a manifest with %s was accepted: %+v", name, m)
		}
	}
}

func TestBuildPath(t *testing.T) {
	m, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	read, label, list := m.Actions["read"], m.Actions["label"], m.Actions["list"]
	if p, err := read.BuildPath(map[string]string{"id": "i-1"}); err != nil || p != "/v1/inbox/i-1" {
		t.Fatalf("read: %q %v", p, err)
	}
	if p, err := label.BuildPath(map[string]string{"id": "i-1", "label": "work_2.0~x@y"}); err != nil || p != "/v1/inbox/i-1/labels/work_2.0~x@y" {
		t.Fatalf("label: %q %v", p, err)
	}
	if p, err := list.BuildPath(nil); err != nil || p != "/v1/inbox" {
		t.Fatalf("list: %q %v", p, err)
	}
	// A parameter value is one plain path segment, or the call is refused.
	for _, bad := range []string{"", ".", "..", "a/b", "../sent", "a%2fb", "a%2Fb", "%2e%2e", "a b", "a?b", "a#b", "a\\b", "a;b", "a\x00b", "a\nb", "é", strings.Repeat("a", 129)} {
		if p, err := read.BuildPath(map[string]string{"id": bad}); err == nil {
			t.Errorf("the value %q was accepted as a path segment: %q", bad, p)
		}
	}
	if _, err := read.BuildPath(nil); err == nil {
		t.Error("a missing parameter was accepted")
	}
	if _, err := read.BuildPath(map[string]string{"id": "i-1", "extra": "x"}); err == nil {
		t.Error("a parameter the action does not have was accepted")
	}
	if _, err := list.BuildPath(map[string]string{"id": "i-1"}); err == nil {
		t.Error("a parameter for an action without parameters was accepted")
	}
}

func TestBuildInverse(t *testing.T) {
	m, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	draft, label, pay := m.Actions["draft"], m.Actions["label"], m.Actions["pay"]
	inv, ok := draft.BuildInverse(nil, []byte(`{"id":"d-7","to":"a@example.test"}`))
	if !ok || inv.Method != "DELETE" || inv.Path != "/v1/drafts/d-7" {
		t.Fatalf("inverse from a string id: %+v %v", inv, ok)
	}
	if inv, ok := draft.BuildInverse(nil, []byte(`{"id":42}`)); !ok || inv.Path != "/v1/drafts/42" {
		t.Fatalf("inverse from a numeric id: %+v %v", inv, ok)
	}
	if inv, ok := label.BuildInverse(map[string]string{"id": "i-1", "label": "work"}, []byte(`{}`)); !ok || inv.Path != "/v1/inbox/i-1/labels/work" {
		t.Fatalf("inverse from the call's parameters: %+v %v", inv, ok)
	}
	// What the service answered is untrusted too: it does not get to steer
	// the inverse request anywhere else.
	for _, response := range []string{``, `not json`, `[]`, `{}`, `{"id":null}`, `{"id":{"x":1}}`, `{"id":""}`, `{"id":"../../v1/messages"}`, `{"id":"d-1/../../x"}`, `{"id":"d%2f1"}`, `{"id":".."}`, `{"id":1.5e300}`, `{"id":true}`} {
		if inv, ok := draft.BuildInverse(nil, []byte(response)); ok {
			t.Errorf("an inverse was built from the response %q: %+v", response, inv)
		}
	}
	if _, ok := pay.BuildInverse(nil, []byte(`{"id":"p-1"}`)); ok {
		t.Error("an action without an inverse produced one")
	}
}

func TestAuth(t *testing.T) {
	m, _ := Parse([]byte(good))
	if got := m.Auth("Authorization", "tok"); got != "Bearer tok" {
		t.Errorf("Authorization: %q", got)
	}
	if got := m.Auth("authorization", "tok"); got != "Bearer tok" {
		t.Errorf("authorization: %q", got)
	}
	if got := m.Auth("X-Api-Key", "tok"); got != "tok" {
		t.Errorf("X-Api-Key: %q", got)
	}
	with, err := Parse([]byte(strings.Replace(good, `"private": true,`, `"private": true, "auth_scheme": "Token",`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := with.Auth("Authorization", "tok"); got != "Token tok" {
		t.Errorf("auth_scheme Token: %q", got)
	}
	none, err := Parse([]byte(strings.Replace(good, `"private": true,`, `"private": true, "auth_scheme": "",`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := none.Auth("Authorization", "tok"); got != "tok" {
		t.Errorf("empty auth_scheme: %q", got)
	}
}
