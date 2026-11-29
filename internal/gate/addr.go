package gate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Private-address protection.
//
// A world must not be able to use the gatekeeper to reach what only the host
// can reach: the host's own loopback services, the networks behind it, and
// the metadata service of a cloud. The gatekeeper therefore resolves every
// name itself, refuses the destination if any address it resolves to is
// special, and connects to exactly the address it checked.

type forbiddenRange struct {
	prefix netip.Prefix
	kind   string
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// forbiddenRanges is checked in order; the first match names the kind.
var forbiddenRanges = []forbiddenRange{
	// Cloud metadata services. Most sit in link-local space; they are
	// listed first so that a refusal says what was being reached for.
	{mustPrefix("169.254.169.254/32"), "metadata"},
	{mustPrefix("169.254.170.2/32"), "metadata"},
	{mustPrefix("100.100.100.200/32"), "metadata"},
	{mustPrefix("168.63.129.16/32"), "metadata"},
	{mustPrefix("192.0.0.192/32"), "metadata"},
	{mustPrefix("fd00:ec2::254/128"), "metadata"},

	{mustPrefix("0.0.0.0/8"), "unspecified"},
	{mustPrefix("127.0.0.0/8"), "loopback"},
	{mustPrefix("10.0.0.0/8"), "private"},
	{mustPrefix("172.16.0.0/12"), "private"},
	{mustPrefix("192.168.0.0/16"), "private"},
	{mustPrefix("100.64.0.0/10"), "shared address space"},
	{mustPrefix("169.254.0.0/16"), "link-local"},
	{mustPrefix("192.0.0.0/24"), "reserved"},
	{mustPrefix("192.88.99.0/24"), "reserved"},
	{mustPrefix("198.18.0.0/15"), "reserved"},
	{mustPrefix("224.0.0.0/4"), "multicast"},
	{mustPrefix("240.0.0.0/4"), "reserved"},

	{mustPrefix("::/128"), "unspecified"},
	{mustPrefix("::1/128"), "loopback"},
	{mustPrefix("fc00::/7"), "private"},
	{mustPrefix("fe80::/10"), "link-local"},
	{mustPrefix("fec0::/10"), "private"},
	{mustPrefix("ff00::/8"), "multicast"},
	{mustPrefix("64:ff9b:1::/48"), "private"},
	{mustPrefix("100::/64"), "reserved"},
	{mustPrefix("2001::/32"), "reserved"}, // Teredo: hides an IPv4 address
	{mustPrefix("::/96"), "reserved"},     // IPv4-compatible, deprecated
}

// The documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
// 2001:db8::/32 are deliberately not in the list. Nothing routes them, so
// allowing them costs nothing, and the tests put their fake outside services
// there: the checks above run on the test traffic with no exemption.

var (
	nat64Prefix = mustPrefix("64:ff9b::/96")
	sixToFour   = mustPrefix("2002::/16")
)

// Forbidden reports why an address must not be a destination, or "" if it
// may be. Addresses that carry an IPv4 address inside (mapped, NAT64, 6to4)
// are judged by that address as well.
func Forbidden(addr netip.Addr) string {
	if !addr.IsValid() {
		return "invalid"
	}
	addr = addr.Unmap().WithZone("")
	for _, r := range forbiddenRanges {
		if r.prefix.Contains(addr) {
			return r.kind
		}
	}
	if addr.Is6() {
		raw := addr.As16()
		var inner netip.Addr
		switch {
		case nat64Prefix.Contains(addr):
			inner = netip.AddrFrom4([4]byte(raw[12:16]))
		case sixToFour.Contains(addr):
			inner = netip.AddrFrom4([4]byte(raw[2:6]))
		}
		if inner.IsValid() {
			if kind := Forbidden(inner); kind != "" {
				return kind + " (embedded IPv4 address)"
			}
		}
	}
	return ""
}

// AddrError is returned when a destination resolves to a forbidden address.
type AddrError struct {
	Host string
	Addr netip.Addr
	Kind string
}

func (e *AddrError) Error() string {
	return fmt.Sprintf("%s resolves to %s, a %s address", e.Host, e.Addr, e.Kind)
}

// Resolver looks a host name up. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// safeDialer dials outside destinations for the gatekeeper.
type safeDialer struct {
	resolver Resolver
	timeout  time.Duration
}

// checkedAddrs carries the addresses that were resolved and checked for a
// request when it was decided, from the decision to the dial.
type checkedAddrs struct {
	host  string
	addrs []netip.Addr
}

type checkedKey struct{}

// Lookup resolves host once and checks every address it resolves to. One
// special address is enough to refuse the destination: a name that is partly
// public and partly internal is not a public name.
func (d *safeDialer) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{literal}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, d.timeout)
		addrs, err = d.resolver.LookupNetIP(lookupCtx, "ip", host)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: no addresses", host)
		}
	}
	for i, a := range addrs {
		a = a.Unmap().WithZone("")
		addrs[i] = a
		if kind := Forbidden(a); kind != "" {
			return nil, &AddrError{Host: host, Addr: a, Kind: kind}
		}
	}
	return addrs, nil
}

// DialContext connects to host by literal address: one of the addresses that
// were resolved and checked when the request was decided (they travel in the
// context), or, without those, addresses it resolves and checks itself.
// Either way there is exactly one lookup per connection, so a name whose
// answer changes cannot move the connection. A hook that runs on the socket
// just before connect(2) checks the address once more and that it is one of
// the checked ones.
func (d *safeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("bad port %q", portText)
	}

	var addrs []netip.Addr
	if c, ok := ctx.Value(checkedKey{}).(*checkedAddrs); ok && c.host == host && len(c.addrs) > 0 {
		addrs = c.addrs
	} else if addrs, err = d.Lookup(ctx, host); err != nil {
		return nil, err
	}
	checked := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		if kind := Forbidden(a); kind != "" {
			return nil, &AddrError{Host: host, Addr: a, Kind: kind}
		}
		checked[a] = true
	}

	dialer := &net.Dialer{
		Timeout: d.timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("refusing to connect to %q", address)
			}
			target := ap.Addr().Unmap().WithZone("")
			if kind := Forbidden(target); kind != "" {
				return &AddrError{Host: host, Addr: target, Kind: kind}
			}
			if !checked[target] || int(ap.Port()) != port {
				return fmt.Errorf("refusing to connect to %s: not the address that was checked for %s", address, host)
			}
			return nil
		},
	}
	var lastErr error
	for _, a := range addrs {
		conn, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			return conn, nil
		}
		var ae *AddrError
		if errors.As(err, &ae) {
			return nil, ae
		}
		lastErr = err
	}
	return nil, lastErr
}
