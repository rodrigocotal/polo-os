// Package policy is the owner's rule book for the gatekeeper.
//
// A policy is a JSON file. Its rules are ordered and the first rule that
// matches a request decides it: allow, ask or deny. A request that no rule
// matches is denied. The policy also names the destinations the owner
// trusts; a response from any other destination taints the world that
// receives it.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Decisions.
const (
	Allow = "allow"
	Ask   = "ask"
	Deny  = "deny"
)

// Dest names a destination: a host and, optionally, a port.
type Dest struct {
	// Host is a host name, a literal address, "*.example.com" for every
	// name below example.com, or "*" for any host.
	Host string `json:"host"`
	// Port is the port, or 0 for any port.
	Port int `json:"port,omitempty"`
}

// Rule is one line of the rule book.
type Rule struct {
	// ID names the rule in refusals and in the record.
	ID string `json:"id,omitempty"`
	// World is the world the rule is for, or "*". A fork is governed by
	// the rules of the world it was forked from.
	World string `json:"world"`
	// Scheme is "http" or "https"; empty means either.
	Scheme string `json:"scheme,omitempty"`
	// Host is matched like Dest.Host.
	Host string `json:"host"`
	// Ports lists the ports the rule covers. Empty means the default port
	// of the request's scheme (80 or 443).
	Ports []int `json:"ports,omitempty"`
	// Methods lists the request methods the rule covers; empty means any.
	Methods []string `json:"methods,omitempty"`
	// Path is a pattern for the request path; empty means any path. A "*"
	// stands for any characters within one path segment and a segment "**"
	// for any number of segments, including none.
	Path string `json:"path,omitempty"`
	// Decision is "allow", "ask" or "deny".
	Decision string `json:"decision"`
	// Note is for people.
	Note string `json:"note,omitempty"`
}

// Policy is the whole rule book.
type Policy struct {
	Version int `json:"version"`
	// Trusted lists the destinations whose responses do not taint a world.
	Trusted []Dest `json:"trusted,omitempty"`
	Rules   []Rule `json:"rules"`
}

// Empty is the policy polod starts with: no rules, so everything is denied.
func Empty() *Policy { return &Policy{Version: 1, Rules: []Rule{}} }

var (
	worldRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	methodRE = regexp.MustCompile(`^[A-Z]{1,16}$`)
)

// Parse reads and validates a policy. Unknown fields are errors, so that a
// mistyped key never silently widens or narrows a rule.
func Parse(data []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("policy: more than one JSON value")
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("policy: version %d is not supported (want 1)", p.Version)
	}
	if p.Rules == nil {
		p.Rules = []Rule{}
	}
	ids := map[string]bool{}
	for i := range p.Rules {
		r := &p.Rules[i]
		where := fmt.Sprintf("policy: rule %d", i+1)
		if r.ID != "" {
			where += " (" + r.ID + ")"
			if ids[r.ID] {
				return nil, fmt.Errorf("%s: duplicate id", where)
			}
			ids[r.ID] = true
		}
		if r.World != "*" && !worldRE.MatchString(r.World) {
			return nil, fmt.Errorf("%s: world must be a world name or \"*\"", where)
		}
		switch r.Scheme {
		case "", "http", "https":
		default:
			return nil, fmt.Errorf("%s: scheme must be \"http\", \"https\" or empty", where)
		}
		if err := checkHostPattern(r.Host); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("%s: bad port %d", where, port)
			}
		}
		for _, m := range r.Methods {
			if !methodRE.MatchString(m) {
				return nil, fmt.Errorf("%s: bad method %q (methods are upper case)", where, m)
			}
		}
		if err := CheckPathPattern(r.Path); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		switch r.Decision {
		case Allow, Ask, Deny:
		default:
			return nil, fmt.Errorf("%s: decision must be \"allow\", \"ask\" or \"deny\"", where)
		}
	}
	for i, d := range p.Trusted {
		if err := checkHostPattern(d.Host); err != nil {
			return nil, fmt.Errorf("policy: trusted destination %d: %w", i+1, err)
		}
		if d.Port < 0 || d.Port > 65535 {
			return nil, fmt.Errorf("policy: trusted destination %d: bad port", i+1)
		}
	}
	return &p, nil
}

func checkHostPattern(h string) error {
	switch {
	case h == "":
		return errors.New("host is empty")
	case h == "*":
		return nil
	case strings.HasPrefix(h, "*."):
		h = h[2:]
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if len(h) > 253 || !hostRE.MatchString(h) {
		return fmt.Errorf("bad host %q (lower-case name, literal address, \"*.name\" or \"*\")", h)
	}
	return nil
}

// CheckPathPattern validates a path pattern.
func CheckPathPattern(p string) error {
	if p == "" {
		return nil
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("path pattern %q must start with \"/\"", p)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("path pattern %q: \"**\" must be a whole segment", p)
		}
	}
	return nil
}

// MatchHost reports whether a host pattern covers a host. Both are lower
// case.
func MatchHost(pattern, host string) bool {
	switch {
	case pattern == "*":
		return true
	case strings.HasPrefix(pattern, "*."):
		return strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1
	}
	return pattern == host
}

// MatchPath reports whether a path pattern covers a path.
func MatchPath(pattern, path string) bool {
	if pattern == "" {
		return true
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	return matchSegments(strings.Split(pattern[1:], "/"), strings.Split(path[1:], "/"))
}

func matchSegments(pattern, path []string) bool {
	for len(pattern) > 0 {
		if pattern[0] == "**" {
			// Any number of segments, including none.
			for skip := 0; skip <= len(path); skip++ {
				if matchSegments(pattern[1:], path[skip:]) {
					return true
				}
			}
			return false
		}
		if len(path) == 0 || !matchSegment(pattern[0], path[0]) {
			return false
		}
		pattern, path = pattern[1:], path[1:]
	}
	return len(path) == 0
}

// matchSegment matches one path segment against a pattern in which "*"
// stands for any run of characters.
func matchSegment(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}

// DefaultPort is the port a scheme uses when none is given.
func DefaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

// Query is a request as the rule book sees it.
type Query struct {
	World  string // the world whose rules apply
	Scheme string
	Host   string
	Port   int
	Method string
	Path   string
}

// Result is the outcome of looking a request up in the rule book.
type Result struct {
	Decision string
	// Rule is the id of the rule that decided, or "#n" for an unnamed rule
	// at position n. It is empty when no rule matched.
	Rule    string
	Matched bool
}

func (r *Rule) matches(q Query) bool {
	if r.World != "*" && r.World != q.World {
		return false
	}
	if r.Scheme != "" && r.Scheme != q.Scheme {
		return false
	}
	if !MatchHost(r.Host, q.Host) {
		return false
	}
	if len(r.Ports) == 0 {
		if q.Port != DefaultPort(q.Scheme) {
			return false
		}
	} else {
		found := false
		for _, p := range r.Ports {
			found = found || p == q.Port
		}
		if !found {
			return false
		}
	}
	if len(r.Methods) > 0 {
		found := false
		for _, m := range r.Methods {
			found = found || m == q.Method
		}
		if !found {
			return false
		}
	}
	return MatchPath(r.Path, q.Path)
}

// Decide returns the decision of the first rule that matches. Without a
// match the decision is deny.
func (p *Policy) Decide(q Query) Result {
	for i := range p.Rules {
		if p.Rules[i].matches(q) {
			id := p.Rules[i].ID
			if id == "" {
				id = fmt.Sprintf("#%d", i+1)
			}
			return Result{Decision: p.Rules[i].Decision, Rule: id, Matched: true}
		}
	}
	return Result{Decision: Deny}
}

// Trusts reports whether the owner marked a destination as trusted.
func (p *Policy) Trusts(host string, port int) bool {
	for _, d := range p.Trusted {
		if MatchHost(d.Host, host) && (d.Port == 0 || d.Port == port) {
			return true
		}
	}
	return false
}

// RulesFor returns the rules that can apply to a world, in order.
func (p *Policy) RulesFor(world string) []Rule {
	out := []Rule{}
	for _, r := range p.Rules {
		if r.World == "*" || r.World == world {
			out = append(out, r)
		}
	}
	return out
}
