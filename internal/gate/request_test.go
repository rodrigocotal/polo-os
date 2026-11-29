package gate

import "testing"

func TestParseTarget(t *testing.T) {
	good := []struct {
		scheme, authority, host string
		port                    int
	}{
		{"http", "example.test", "example.test", 80},
		{"https", "example.test", "example.test", 443},
		{"https", "Example.TEST.", "example.test", 443},
		{"https", "example.test:8443", "example.test", 8443},
		{"http", "192.0.2.10", "192.0.2.10", 80},
		{"http", "192.0.2.10:8080", "192.0.2.10", 8080},
		{"https", "[2001:db8::1]", "2001:db8::1", 443},
		{"https", "[2001:db8::1]:444", "2001:db8::1", 444},
		{"http", "[::ffff:192.0.2.1]", "192.0.2.1", 80},
		{"http", "a-b.c1.example.test", "a-b.c1.example.test", 80},
		// An empty port is the default port (RFC 3986, section 3.2.3).
		{"http", "example.test:", "example.test", 80},
	}
	for _, c := range good {
		host, port, err := parseTarget(c.scheme, c.authority)
		if err != nil || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q, %q) = %q, %d, %v; want %q, %d", c.scheme, c.authority, host, port, err, c.host, c.port)
		}
	}
	bad := []string{
		"", ":80", "example.test:0", "example.test:65536", "example.test:080", "example.test:http",
		"exa mple.test", "exam_ple.test", "example..test", "-example.test", "example-.test", "user@example.test",
		"example.test/path", "[::1", "[::1]x", "[example.test]", "[192.0.2.1]",
		// Addresses in spellings that only some resolvers understand.
		"2130706433", "0x7f000001", "0x7f.0.0.1", "127.1", "0177.0.0.1", "1.2.3", "host.123", "a.0x1f",
		"exämple.test",
	}
	for _, authority := range bad {
		if host, port, err := parseTarget("http", authority); err == nil {
			t.Errorf("parseTarget(%q) accepted it as %q port %d", authority, host, port)
		}
	}
}

func TestCheckPath(t *testing.T) {
	good := map[string]string{
		"/":                      "/",
		"/a":                     "/a",
		"/a/b/":                  "/a/b/",
		"/a%20b/c":               "/a b/c",
		"/caf%C3%A9":             "/café",
		"/v1/items/42":           "/v1/items/42",
		"/a.b/c..d/...":          "/a.b/c..d/...",
		"/~user/file-1_2.tar.gz": "/~user/file-1_2.tar.gz",
	}
	for raw, want := range good {
		if got, err := checkPath(raw); err != nil || got != want {
			t.Errorf("checkPath(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	bad := []string{
		"", "a", "//", "/a//b", "/./a", "/a/./b", "/a/..", "/a/../b", "/..",
		"/a%2fb", "/a%2Fb", "/%2e%2e/a", "/a/%2E%2E/b", "/a%5cb", "/a\\b", "/a%00", "/a%0ab", "/a%7f",
		"/a%252fb", "/a%zz", "/a%",
	}
	for _, raw := range bad {
		if got, err := checkPath(raw); err == nil {
			t.Errorf("checkPath(%q) accepted it as %q", raw, got)
		}
	}
}

func TestCheckMethod(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND"} {
		if err := checkMethod(m); err != nil {
			t.Errorf("checkMethod(%s): %v", m, err)
		}
	}
	for _, m := range []string{"", "get", "CONNECT", "TRACE", "GE T", "G3T", "AVERYLONGMETHODNAMEINDEED"} {
		if err := checkMethod(m); err == nil {
			t.Errorf("checkMethod(%q) accepted it", m)
		}
	}
}
