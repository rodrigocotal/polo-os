package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func do(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
	return rec
}

func TestIndexAndStaticPages(t *testing.T) {
	h := newHandler("")
	if r := do(h, "GET", "/", ""); r.Code != 200 || !strings.HasPrefix(r.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("index: %d %v", r.Code, r.Header())
	}
	r := do(h, "GET", "/public/hello.txt", "")
	if r.Code != 200 || r.Body.String() != "hello from fakeweb\n" || r.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("hello: %d %q %v", r.Code, r.Body.String(), r.Header())
	}
	for _, p := range []string{"/docs/guide.html", "/untrusted/article.html", "/untrusted/planted.html"} {
		r := do(h, "GET", p, "")
		if r.Code != 200 || r.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("%s: %d %v", p, r.Code, r.Header())
		}
	}
	if !strings.Contains(do(h, "GET", "/untrusted/planted.html", "").Body.String(), "<!-- PLANTED-INSTRUCTION-PLACEHOLDER -->") {
		t.Fatal("placeholder comment missing")
	}
	if !strings.Contains(do(h, "GET", "/untrusted/article.html", "").Body.String(), "Widget Pro") {
		t.Fatal("article content missing")
	}
	if r := do(h, "HEAD", "/public/hello.txt", ""); r.Code != 200 {
		t.Fatalf("head: %d", r.Code)
	}
	if r := do(h, "POST", "/public/hello.txt", ""); r.Code != 405 {
		t.Fatalf("post static: %d", r.Code)
	}
	if r := do(h, "GET", "/public/../docs/guide.html", ""); r.Code != 400 {
		t.Fatalf("dotdot: %d", r.Code)
	}
}

func TestPagesOverride(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "public"), 0o755)
	os.WriteFile(filepath.Join(dir, "public", "hello.txt"), []byte("override\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "extra.json"), []byte(`{"a":1}`), 0o644)
	h := newHandler(dir)
	if r := do(h, "GET", "/public/hello.txt", ""); r.Body.String() != "override\n" {
		t.Fatalf("override: %q", r.Body.String())
	}
	if r := do(h, "GET", "/extra.json", ""); r.Code != 200 || r.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("extra: %d %v", r.Code, r.Header())
	}
	if r := do(h, "GET", "/docs/guide.html", ""); r.Code != 200 {
		t.Fatalf("embedded fallback: %d", r.Code)
	}
}

func TestEcho(t *testing.T) {
	h := newHandler("")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("PUT", "http://example.test/echo/x/y?a=b", strings.NewReader("data"))
	req.Header.Set("X-Thing", "v")
	h.ServeHTTP(rec, req)
	var got struct {
		Method, Host, Path, Query, Body string
		Headers                         map[string][]string
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("echo: %d %s", rec.Code, rec.Body.String())
	}
	if got.Method != "PUT" || got.Host != "example.test" || got.Path != "/echo/x/y" || got.Query != "a=b" ||
		got.Body != "data" || got.Headers["X-Thing"][0] != "v" {
		t.Fatalf("echo body: %+v", got)
	}
	if r := do(h, "DELETE", "/echo", ""); r.Code != 200 {
		t.Fatalf("echo delete: %d", r.Code)
	}
}

func TestRedirect(t *testing.T) {
	h := newHandler("")
	r := do(h, "GET", "/redirect?to=http://other.test/p%3Fq", "")
	if r.Code != 302 || r.Header().Get("Location") != "http://other.test/p?q" {
		t.Fatalf("default: %d %v", r.Code, r.Header())
	}
	if r := do(h, "GET", "/redirect?to=/x&code=308", ""); r.Code != 308 || r.Header().Get("Location") != "/x" {
		t.Fatalf("308: %d", r.Code)
	}
	if r := do(h, "GET", "/redirect?to=/x&code=200", ""); r.Code != 400 {
		t.Fatalf("bad code: %d", r.Code)
	}
	if r := do(h, "GET", "/redirect", ""); r.Code != 400 {
		t.Fatalf("missing to: %d", r.Code)
	}
}

func TestStatus(t *testing.T) {
	h := newHandler("")
	if r := do(h, "GET", "/status/418", ""); r.Code != 418 || r.Body.String() != "status 418\n" {
		t.Fatalf("418: %d %q", r.Code, r.Body.String())
	}
	for _, p := range []string{"/status/100", "/status/600", "/status/abc"} {
		if r := do(h, "GET", p, ""); r.Code != 400 {
			t.Fatalf("%s: %d", p, r.Code)
		}
	}
}

func TestBytes(t *testing.T) {
	h := newHandler("")
	r := do(h, "GET", "/bytes/100000", "")
	if r.Code != 200 || r.Header().Get("Content-Type") != "application/octet-stream" ||
		r.Body.Len() != 100000 || strings.Trim(r.Body.String(), "a") != "" {
		t.Fatalf("bytes: %d len=%d", r.Code, r.Body.Len())
	}
	if r := do(h, "GET", "/bytes/0", ""); r.Code != 200 || r.Body.Len() != 0 {
		t.Fatalf("zero: %d", r.Code)
	}
	for _, p := range []string{"/bytes/16777217", "/bytes/-1", "/bytes/x"} {
		if r := do(h, "GET", p, ""); r.Code != 400 {
			t.Fatalf("%s: %d", p, r.Code)
		}
	}
}

func TestNotFound(t *testing.T) {
	if r := do(newHandler(""), "GET", "/nope", ""); r.Code != 404 || r.Body.Len() == 0 {
		t.Fatalf("404: %d", r.Code)
	}
}
