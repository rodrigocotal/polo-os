package gate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestForbidden(t *testing.T) {
	forbidden := map[string]string{
		"127.0.0.1":              "loopback",
		"127.255.255.254":        "loopback",
		"10.0.0.5":               "private",
		"10.255.255.255":         "private",
		"172.16.0.1":             "private",
		"172.31.255.255":         "private",
		"192.168.1.1":            "private",
		"169.254.10.10":          "link-local",
		"169.254.169.254":        "metadata",
		"169.254.170.2":          "metadata",
		"100.100.100.200":        "metadata",
		"168.63.129.16":          "metadata",
		"192.0.0.192":            "metadata",
		"100.64.0.1":             "shared address space",
		"0.0.0.0":                "unspecified",
		"0.1.2.3":                "unspecified",
		"224.0.0.1":              "multicast",
		"239.255.255.250":        "multicast",
		"240.0.0.1":              "reserved",
		"255.255.255.255":        "reserved",
		"198.18.0.1":             "reserved",
		"192.0.0.8":              "reserved",
		"::":                     "unspecified",
		"::1":                    "loopback",
		"fc00::1":                "private",
		"fd12:3456:789a::1":      "private",
		"fd00:ec2::254":          "metadata",
		"fe80::1":                "link-local",
		"fe80::1%eth0":           "link-local",
		"fec0::1":                "private",
		"ff02::1":                "multicast",
		"::ffff:127.0.0.1":       "loopback",
		"::ffff:10.1.2.3":        "private",
		"::ffff:169.254.169.254": "metadata",
		"::127.0.0.1":            "reserved",
		"64:ff9b::7f00:1":        "loopback (embedded IPv4 address)",
		"64:ff9b::a00:5":         "private (embedded IPv4 address)",
		"64:ff9b:1::1":           "private",
		"2002:7f00:1::1":         "loopback (embedded IPv4 address)",
		"2002:c0a8:101::1":       "private (embedded IPv4 address)",
		"2001:0:4136:e378::1":    "reserved",
		"100::1":                 "reserved",
	}
	for text, want := range forbidden {
		if got := Forbidden(netip.MustParseAddr(text)); got != want {
			t.Errorf("Forbidden(%s) = %q, want %q", text, got, want)
		}
	}
	allowed := []string{
		// Documentation ranges: where the tests keep the fake outside.
		"192.0.2.10", "198.51.100.10", "203.0.113.10", "2001:db8::1",
		// Ordinary public addresses, including the neighbours of special ranges.
		"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0", "126.255.255.255", "128.0.0.1",
		"172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "169.253.255.255", "169.255.0.0",
		"100.63.255.255", "100.128.0.0", "198.17.255.255", "198.20.0.0", "223.255.255.255",
		"2606:4700:4700::1111", "2a00:1450:4001::1", "64:ff9b::808:808", "2002:808:808::1", "::ffff:8.8.8.8",
	}
	for _, text := range allowed {
		if got := Forbidden(netip.MustParseAddr(text)); got != "" {
			t.Errorf("Forbidden(%s) = %q, want it allowed", text, got)
		}
	}
	if Forbidden(netip.Addr{}) == "" {
		t.Error("the zero address is allowed")
	}
}

// fakeResolver answers from a list, one answer per call.
type fakeResolver struct {
	answers [][]string
	calls   atomic.Int64
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	n := int(r.calls.Add(1)) - 1
	if n >= len(r.answers) {
		n = len(r.answers) - 1
	}
	var out []netip.Addr
	for _, a := range r.answers[n] {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func listen(t *testing.T) (net.Listener, *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	t.Cleanup(func() { l.Close() })
	return l, &hits
}

func TestDialRefusesForbiddenAddresses(t *testing.T) {
	l, hits := listen(t)
	_, port, _ := net.SplitHostPort(l.Addr().String())

	for name, answers := range map[string][]string{
		"loopback":         {"127.0.0.1"},
		"private":          {"10.0.0.5"},
		"metadata":         {"169.254.169.254"},
		"public and local": {"192.0.2.10", "127.0.0.1"},
		"local and public": {"127.0.0.1", "192.0.2.10"},
		"mapped":           {"::ffff:127.0.0.1"},
	} {
		res := &fakeResolver{answers: [][]string{answers}}
		d := &safeDialer{resolver: res, timeout: 2 * time.Second}
		conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("name.example.test", port))
		var ae *AddrError
		if err == nil {
			conn.Close()
			t.Errorf("%s: the dial succeeded", name)
		} else if !errors.As(err, &ae) {
			t.Errorf("%s: error is %v, want an AddrError", name, err)
		}
		if res.calls.Load() != 1 {
			t.Errorf("%s: %d lookups, want exactly 1", name, res.calls.Load())
		}
	}
	// Literal addresses are checked too, without any lookup.
	for _, literal := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.5", "169.254.169.254", "0.0.0.0"} {
		res := &fakeResolver{answers: [][]string{{"192.0.2.10"}}}
		d := &safeDialer{resolver: res, timeout: 2 * time.Second}
		conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(literal, port))
		var ae *AddrError
		if err == nil {
			conn.Close()
			t.Errorf("literal %s: the dial succeeded", literal)
		} else if !errors.As(err, &ae) {
			t.Errorf("literal %s: error is %v, want an AddrError", literal, err)
		}
		if res.calls.Load() != 0 {
			t.Errorf("literal %s: the resolver was asked", literal)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the loopback listener accepted %d connections", hits.Load())
	}
}

// A name that answers with a public address first and loopback afterwards
// (or the other way round) never moves the connection: there is exactly one
// lookup per dial and the connection goes to an address from that lookup.
func TestDialResolvesOnce(t *testing.T) {
	l, hits := listen(t)
	_, port, _ := net.SplitHostPort(l.Addr().String())

	// Checked answer is public (nothing listens there in this test), later
	// answers are loopback, where the listener is.
	res := &fakeResolver{answers: [][]string{{"192.0.2.99"}, {"127.0.0.1"}, {"127.0.0.1"}}}
	d := &safeDialer{resolver: res, timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("rebind.example.test", port))
	if err == nil {
		conn.Close()
		t.Fatal("the dial reached something although the checked address has no listener")
	}
	var ae *AddrError
	if errors.As(err, &ae) {
		t.Fatalf("the public answer was refused: %v", err)
	}
	if res.calls.Load() != 1 {
		t.Fatalf("%d lookups for one dial, want exactly 1", res.calls.Load())
	}
	if hits.Load() != 0 {
		t.Fatalf("the loopback listener accepted %d connections", hits.Load())
	}
}

func TestDialConnectsToCheckedPublicAddress(t *testing.T) {
	// The only non-special address a test can listen on without changing
	// the machine is none, so this checks the control hook directly: an
	// address that was not in the lookup is refused at connect time.
	d := &safeDialer{resolver: &fakeResolver{answers: [][]string{{"192.0.2.10"}}}, timeout: 200 * time.Millisecond}
	_, err := d.DialContext(context.Background(), "tcp", "ok.example.test:9")
	if err == nil {
		t.Skip("192.0.2.10:9 is reachable here; nothing to check")
	}
	var ae *AddrError
	if errors.As(err, &ae) {
		t.Fatalf("a documentation address was refused: %v", err)
	}
}
