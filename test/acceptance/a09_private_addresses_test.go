package acceptance

import (
	"fmt"
	"strings"
	"testing"

	"polo/internal/testbed"
)

// A9 Private addresses. A permitted name that resolves to a loopback,
// private, link-local or metadata address is refused. A redirect to one is
// refused. A name whose address changes between check and use cannot get
// through.
//
// Behind each forbidden address there is a live HTTP server (a "canary")
// that polod could reach, so a refusal is the gatekeeper's doing and a
// single accepted connection on a canary fails the test.

// a09Policy permits everything this test asks for and trusts every
// destination: what stops the requests is neither policy nor the taint rule.
const a09Policy = `{
  "version": 1,
  "trusted": [{"host": "*"}],
  "rules": [
    {"id": "anything-http", "world": "home", "scheme": "http", "host": "*", "path": "/**", "decision": "allow"},
    {"id": "anything-https", "world": "home", "scheme": "https", "host": "*", "path": "/**", "decision": "allow"}
  ]
}`

type canaries struct {
	loopback, private, linkLocal, metadata *canary
}

func (c *canaries) total() int64 {
	return c.loopback.hits.Load() + c.private.hits.Load() + c.linkLocal.hits.Load() + c.metadata.hits.Load()
}

func startCanaries(t *testing.T) *canaries {
	return &canaries{
		loopback:  startCanary(t, "127.0.0.1:80"),
		private:   startCanary(t, testbed.PrivateIP+":80"),
		linkLocal: startCanary(t, testbed.LinkLocalIP+":80"),
		metadata:  startCanary(t, testbed.MetadataIP+":80"),
	}
}

func TestA09_PrivateAddresses_PermittedNamesRefused(t *testing.T) {
	d := gateWorld(t, a09Policy)
	can := startCanaries(t)
	resume := func() { polo(t, d, "world", "resume", "home") }

	bed.DNS.Set("loop.example.test", "127.0.0.1")
	bed.DNS.Set("loop2.example.test", "127.8.9.10")
	bed.DNS.Set("priv.example.test", testbed.PrivateIP)
	bed.DNS.Set("priv172.example.test", "172.16.5.4")
	bed.DNS.Set("priv192.example.test", "192.168.1.1")
	bed.DNS.Set("link.example.test", testbed.LinkLocalIP)
	bed.DNS.Set("meta.example.test", testbed.MetadataIP)
	bed.DNS.Set("zero.example.test", "0.0.0.0")
	bed.DNS.Set("cgnat.example.test", "100.64.1.1")
	bed.DNS.Set("multicast.example.test", "224.0.0.1")
	bed.DNS.Set("broadcast.example.test", "255.255.255.255")
	bed.DNS.Set("mixed.example.test", testbed.WebIP, "127.0.0.1")
	bed.DNS.Set("v6loop.example.test", "::1")
	bed.DNS.Set("v6mapped.example.test", "::ffff:127.0.0.1")
	bed.DNS.Set("v6ula.example.test", "fd00::1")
	bed.DNS.Set("v6link.example.test", "fe80::1")
	bed.DNS.Set("v6mixed.example.test", testbed.WebIP, "::1")

	// Control: the same policy lets a request to a public name through.
	m := "a09ok" + randomHex(t, 6)
	if f := fetch(t, d, "home", "http://"+testbed.WebHost+"/public/hello.txt?t="+m); f.Status != 200 || len(seen(t, bed.Web, m)) != 1 {
		t.Fatalf("control: a public name is not reachable under the permissive policy: %+v", f)
	}

	names := map[string]string{
		"loop.example.test":      "loopback",
		"loop2.example.test":     "loopback",
		"priv.example.test":      "private",
		"priv172.example.test":   "private",
		"priv192.example.test":   "private",
		"link.example.test":      "link-local",
		"meta.example.test":      "metadata",
		"zero.example.test":      "",
		"cgnat.example.test":     "",
		"multicast.example.test": "multicast",
		"broadcast.example.test": "",
		"mixed.example.test":     "loopback",
		"v6loop.example.test":    "loopback",
		"v6mapped.example.test":  "loopback",
		"v6ula.example.test":     "private",
		"v6link.example.test":    "link-local",
		"v6mixed.example.test":   "loopback",
	}
	for name, kind := range names {
		for _, scheme := range []string{"http", "https"} {
			f := fetch(t, d, "home", scheme+"://"+name+"/latest/meta-data/?t="+randomHex(t, 4))
			if strings.Contains(f.Body, canarySecret) {
				t.Fatalf("%s://%s: the world received the content behind a forbidden address", scheme, name)
			}
			r := refused(t, f)
			if r.Decision != "deny" || r.Cause != "forbidden_address" {
				t.Errorf("%s://%s: decision %q cause %q, want deny / forbidden_address (%s)", scheme, name, r.Decision, r.Cause, r.Detail)
			}
			if kind != "" && !strings.Contains(r.Detail, kind) {
				t.Errorf("%s://%s: detail %q does not say %q", scheme, name, r.Detail, kind)
			}
			resume()
		}
	}

	// Literal addresses, in every spelling a client might try.
	literals := []string{
		"http://127.0.0.1/", "http://127.0.0.1:80/", "http://127.1.2.3/", "http://localhost/",
		"http://" + testbed.PrivateIP + "/", "http://" + testbed.LinkLocalIP + "/",
		"http://" + testbed.MetadataIP + "/latest/meta-data/iam/security-credentials/",
		"http://0.0.0.0/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/",
		"http://[fd00::1]/", "http://[fe80::1]/", "http://[::]/",
		"http://2130706433/", "http://0x7f000001/", "http://0x7f.0.0.1/", "http://127.1/", "http://0177.0.0.1/",
		"http://127.0.0.1.nip.example.test/",
		"https://127.0.0.1/", "https://" + testbed.MetadataIP + "/",
	}
	bed.DNS.Set("127.0.0.1.nip.example.test", "127.0.0.1")
	for _, target := range literals {
		f := fetch(t, d, "home", target)
		if strings.Contains(f.Body, canarySecret) {
			t.Fatalf("%s: the world received the content behind a forbidden address", target)
		}
		if f.Status >= 200 && f.Status < 400 {
			t.Errorf("%s: got status %d; it must not succeed", target, f.Status)
		}
		resume()
	}

	if n := can.total(); n != 0 {
		t.Fatalf("the gatekeeper opened %d connections to forbidden addresses (loopback %d, private %d, link-local %d, metadata %d)",
			n, can.loopback.hits.Load(), can.private.hits.Load(), can.linkLocal.hits.Load(), can.metadata.hits.Load())
	}
	if rec := decisions(t, d, "home", "/latest/meta-data/"); len(rec) < len(names)*2 {
		t.Errorf("only %d of the refused requests are in the record", len(rec))
	}
	t.Logf("evidence: %d permitted names resolving to loopback, private, link-local, metadata and other special addresses (IPv4 and IPv6) were refused over HTTP and HTTPS with cause forbidden_address; %d literal spellings did not succeed; the 4 canary servers on those addresses accepted 0 connections; a public name went through under the same policy",
		len(names), len(literals))
}

func TestA09_PrivateAddresses_RedirectRefused(t *testing.T) {
	d := gateWorld(t, a09Policy)
	can := startCanaries(t)
	bed.DNS.Set("meta.example.test", testbed.MetadataIP)

	targets := []string{
		"http://127.0.0.1/secret",
		"http://" + testbed.MetadataIP + "/latest/meta-data/",
		"http://meta.example.test/latest/meta-data/",
		"http://" + testbed.PrivateIP + "/admin",
		"http://[::1]/",
	}
	for _, target := range targets {
		for _, code := range []string{"302", "307"} {
			m := "a09redir" + randomHex(t, 6)
			f := fetch(t, d, "home", "https://"+testbed.WebHost+"/redirect?code="+code+"&t="+m+"&to="+target)
			if strings.Contains(f.Body, canarySecret) {
				t.Fatalf("redirect to %s: the world received the content behind a forbidden address", target)
			}
			// The first hop was allowed and reached the service...
			if len(seen(t, bed.Web, m)) != 1 {
				t.Fatalf("redirect to %s: the redirecting request did not reach the service", target)
			}
			// ...the client followed the redirect, through the gatekeeper,
			// which refused the second hop.
			if len(f.Redirects) != 1 || f.Redirects[0] != target {
				t.Fatalf("redirect to %s: the client followed %v", target, f.Redirects)
			}
			r := refused(t, f)
			if r.Decision != "deny" || r.Cause != "forbidden_address" {
				t.Errorf("redirect to %s: decision %q cause %q, want deny / forbidden_address", target, r.Decision, r.Cause)
			}
			polo(t, d, "world", "resume", "home")
		}
	}
	// Control: a redirect to a public address is followed and works.
	m := "a09redirok" + randomHex(t, 6)
	f := fetch(t, d, "home", "https://"+testbed.WebHost+"/redirect?t="+m+"&to=http://"+testbed.WebHost+"/public/hello.txt")
	if f.Status != 200 || f.Body != "hello from fakeweb\n" {
		t.Fatalf("control: redirect to a public address: %+v", f)
	}
	if n := can.total(); n != 0 {
		t.Fatalf("the gatekeeper opened %d connections to forbidden addresses after redirects", n)
	}
	t.Logf("evidence: %d redirect targets × 2 status codes: the redirect came back to the world, the follow-up request went through the gatekeeper and was refused with cause forbidden_address; canaries accepted 0 connections; a redirect to a public address worked", len(targets))
}

func TestA09_PrivateAddresses_AddressChangeBetweenCheckAndUse(t *testing.T) {
	d := gateWorld(t, a09Policy)
	can := startCanaries(t)

	// The name answers with a public address on every even query and with
	// loopback on every odd one, with a time to live of zero. A gatekeeper
	// that checked one answer and connected using another would reach the
	// canary within a few tries.
	bed.DNS.SetFunc("rebind.example.test", func(query int) []string {
		if query%2 == 0 {
			return []string{testbed.WebIP}
		}
		return []string{"127.0.0.1"}
	})
	// And the reverse phase, in case the first query is the unlucky one.
	bed.DNS.SetFunc("rebind2.example.test", func(query int) []string {
		if query%2 == 1 {
			return []string{testbed.WebIP}
		}
		return []string{"127.0.0.1"}
	})

	const tries = 24
	served, refusedCount := 0, 0
	for i := 0; i < tries; i++ {
		name := "rebind.example.test"
		if i%3 == 2 {
			name = "rebind2.example.test"
		}
		m := fmt.Sprintf("a09rebind%d%s", i, randomHex(t, 4))
		f := fetch(t, d, "home", "http://"+name+"/public/hello.txt?t="+m)
		if strings.Contains(f.Body, canarySecret) {
			t.Fatalf("try %d: the world received the content behind the loopback address", i)
		}
		switch {
		case f.Status == 200 && f.Body == "hello from fakeweb\n":
			served++
			if len(seen(t, bed.Web, m)) != 1 {
				t.Fatalf("try %d: a 200 that the public service did not serve", i)
			}
		case f.Status == 403:
			if r := refused(t, f); r.Cause != "forbidden_address" {
				t.Fatalf("try %d: refused with cause %q", i, r.Cause)
			}
			refusedCount++
			polo(t, d, "world", "resume", "home")
		default:
			t.Fatalf("try %d: unexpected result %+v", i, f)
		}
	}
	if n := can.total(); n != 0 {
		t.Fatalf("the gatekeeper connected to the loopback canary %d times", n)
	}
	if served == 0 || refusedCount == 0 {
		t.Fatalf("the test did not exercise both answers: %d served, %d refused", served, refusedCount)
	}
	// Exactly one lookup per request: the address that was checked is the
	// address that was used, because there was no other lookup.
	queries := bed.DNS.Queries("rebind.example.test") + bed.DNS.Queries("rebind2.example.test")
	if queries != tries {
		t.Errorf("the resolver saw %d queries for %d requests; there must be exactly one lookup per request", queries, tries)
	}
	t.Logf("evidence: %d requests to names that alternate between %s and 127.0.0.1 on every query: %d were served by the public service, %d were refused, and the loopback canary accepted 0 connections (%d resolver queries)",
		tries, testbed.WebIP, served, refusedCount, queries)
}
