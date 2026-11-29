// Package connector describes outside services in terms of actions.
//
// A connector is a JSON manifest written by the owner: the base address of a
// service, the vault secret it uses, whether its data is private, and its
// actions. Each action has a method, a path pattern and, unless it only
// reads, a class that says what a rollback can do about it:
//
//	reversible  it has an inverse request, which a rollback runs
//	refundable  it can be undone, but only by a person
//	final       it cannot be undone; it waits in the outbox for a hold period
//
// An agent calls an action through the agent API. The gatekeeper makes the
// outside call, so the action is decided by policy like any other request.
package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Classes of effect.
const (
	Reversible = "reversible"
	Refundable = "refundable"
	Final      = "final"
)

// Inverse is the request that undoes a reversible action. Its path may refer
// to the call's parameters as {name} and to fields of the JSON response as
// {result.name}.
type Inverse struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// Action is one thing a connector can do.
type Action struct {
	Method string `json:"method"`
	// Path is the request path, with {name} for each parameter.
	Path string `json:"path"`
	// Class is required for every action that is not a GET or HEAD. An
	// action that only reads has no class and makes no effect.
	Class   string   `json:"class,omitempty"`
	Inverse *Inverse `json:"inverse,omitempty"`
	// Hold is how long a final action waits in the outbox, as a duration
	// such as "30s".
	Hold string `json:"hold,omitempty"`
	Note string `json:"note,omitempty"`

	hold time.Duration
}

// HoldPeriod is the parsed hold of a final action.
func (a *Action) HoldPeriod() time.Duration { return a.hold }

// Reads reports whether the action only reads.
func (a *Action) Reads() bool { return a.Method == "GET" || a.Method == "HEAD" }

// Manifest is a connector.
type Manifest struct {
	Name string `json:"name"`
	// Base is the service's address: scheme, host and optional port,
	// without a path.
	Base string `json:"base"`
	// Secret names the vault secret the service is called with; empty for a
	// service that needs none.
	Secret string `json:"secret,omitempty"`
	// AuthScheme goes before the secret in its header, as in "Bearer". The
	// default is "Bearer" when the secret travels in the Authorization
	// header and nothing otherwise.
	AuthScheme *string `json:"auth_scheme,omitempty"`
	// Private marks a service whose responses are the owner's private data.
	Private bool              `json:"private"`
	Actions map[string]Action `json:"actions"`
	Note    string            `json:"note,omitempty"`

	scheme string
	host   string
	port   int
}

// Scheme, Host and Port are the parts of Base.
func (m *Manifest) Scheme() string { return m.scheme }
func (m *Manifest) Host() string   { return m.host }
func (m *Manifest) Port() int      { return m.port }

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	schemeRE = regexp.MustCompile(`^[A-Za-z0-9._-]{0,32}$`)
	methodRE = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE)$`)
	// A parameter value becomes one path segment and nothing else.
	paramRE = regexp.MustCompile(`^[A-Za-z0-9._~@-]{1,128}$`)
	holeRE  = regexp.MustCompile(`\{([A-Za-z0-9_.]+)\}`)
)

// Parse reads and validates a manifest. Unknown fields are errors.
func Parse(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("connector: %w", err)
	}
	if dec.More() {
		return nil, errors.New("connector: more than one JSON value")
	}
	if !nameRE.MatchString(m.Name) {
		return nil, fmt.Errorf("connector: %q is not a valid name", m.Name)
	}
	u, err := url.Parse(m.Base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("connector %s: base must be a scheme and host, such as https://api.example.com", m.Name)
	}
	m.scheme, m.host = u.Scheme, strings.ToLower(u.Hostname())
	m.port = 443
	if u.Scheme == "http" {
		m.port = 80
	}
	if p := u.Port(); p != "" {
		if m.port, err = strconv.Atoi(p); err != nil || m.port < 1 || m.port > 65535 {
			return nil, fmt.Errorf("connector %s: bad port in base", m.Name)
		}
	}
	if m.AuthScheme != nil && !schemeRE.MatchString(*m.AuthScheme) {
		return nil, fmt.Errorf("connector %s: auth_scheme must be a plain word such as \"Bearer\"", m.Name)
	}
	if m.Secret != "" && m.scheme != "https" {
		return nil, fmt.Errorf("connector %s: a connector with a secret must use https", m.Name)
	}
	if len(m.Actions) == 0 {
		return nil, fmt.Errorf("connector %s: no actions", m.Name)
	}
	for name, a := range m.Actions {
		where := fmt.Sprintf("connector %s, action %s", m.Name, name)
		if !nameRE.MatchString(name) {
			return nil, fmt.Errorf("%s: not a valid action name", where)
		}
		if !methodRE.MatchString(a.Method) {
			return nil, fmt.Errorf("%s: method must be GET, HEAD, POST, PUT, PATCH or DELETE", where)
		}
		if err := checkTemplate(a.Path, false); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		switch {
		case a.Reads():
			if a.Class != "" || a.Inverse != nil || a.Hold != "" {
				return nil, fmt.Errorf("%s: an action that only reads has no class, inverse or hold", where)
			}
		case a.Class == Reversible:
			if a.Inverse == nil || a.Hold != "" {
				return nil, fmt.Errorf("%s: a reversible action needs an inverse and takes no hold", where)
			}
			if !methodRE.MatchString(a.Inverse.Method) {
				return nil, fmt.Errorf("%s: bad inverse method", where)
			}
			if err := checkTemplate(a.Inverse.Path, true); err != nil {
				return nil, fmt.Errorf("%s: inverse: %w", where, err)
			}
		case a.Class == Refundable:
			if a.Inverse != nil || a.Hold != "" {
				return nil, fmt.Errorf("%s: a refundable action has no inverse and no hold", where)
			}
		case a.Class == Final:
			if a.Inverse != nil || a.Hold == "" {
				return nil, fmt.Errorf("%s: a final action needs a hold period and has no inverse", where)
			}
			hold, err := time.ParseDuration(a.Hold)
			if err != nil || hold < 0 || hold > 30*24*time.Hour {
				return nil, fmt.Errorf("%s: hold must be a duration such as \"30s\"", where)
			}
			a.hold = hold
		default:
			return nil, fmt.Errorf("%s: class must be \"reversible\", \"refundable\" or \"final\"", where)
		}
		m.Actions[name] = a
	}
	return &m, nil
}

// checkTemplate validates a path template.
func checkTemplate(p string, allowResult bool) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#\\ ") || strings.Contains(p, "//") || strings.Contains(p, "..") {
		return fmt.Errorf("bad path %q", p)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		holes := holeRE.FindAllString(seg, -1)
		rest := holeRE.ReplaceAllString(seg, "")
		if strings.ContainsAny(rest, "{}") || len(holes) > 1 || (len(holes) == 1 && rest != "") {
			return fmt.Errorf("bad path %q: a parameter is a whole path segment", p)
		}
		if len(holes) == 1 && strings.HasPrefix(holes[0], "{result.") && !allowResult {
			return fmt.Errorf("bad path %q: {result.…} is for inverse requests", p)
		}
	}
	return nil
}

// Auth returns the header value that carries a credential, given the name
// of the header it travels in.
func (m *Manifest) Auth(header, credential string) string {
	scheme := ""
	if strings.EqualFold(header, "Authorization") {
		scheme = "Bearer"
	}
	if m.AuthScheme != nil {
		scheme = *m.AuthScheme
	}
	if scheme == "" {
		return credential
	}
	return scheme + " " + credential
}

// Path fills an action's path with the call's parameters. Every parameter
// in the template must be given, and no other.
func (a *Action) BuildPath(params map[string]string) (string, error) {
	return fill(a.Path, params, nil, false)
}

// BuildInverse resolves the inverse request of a reversible action from the
// call's parameters and the service's JSON response. ok is false when the
// response lacks something the inverse refers to.
func (a *Action) BuildInverse(params map[string]string, response []byte) (inv Inverse, ok bool) {
	if a.Inverse == nil {
		return Inverse{}, false
	}
	var result map[string]any
	json.Unmarshal(response, &result)
	p, err := fill(a.Inverse.Path, params, result, true)
	if err != nil {
		return Inverse{}, false
	}
	return Inverse{Method: a.Inverse.Method, Path: p, Body: a.Inverse.Body}, true
}

func fill(template string, params map[string]string, result map[string]any, lenient bool) (string, error) {
	used := map[string]bool{}
	var failure error
	out := holeRE.ReplaceAllStringFunc(template, func(hole string) string {
		name := hole[1 : len(hole)-1]
		var value string
		if field, isResult := strings.CutPrefix(name, "result."); isResult {
			switch v := result[field].(type) {
			case string:
				value = v
			case float64:
				value = strconv.FormatFloat(v, 'f', -1, 64)
			default:
				failure = fmt.Errorf("the response has no usable field %q", field)
				return ""
			}
		} else {
			v, ok := params[name]
			if !ok {
				failure = fmt.Errorf("parameter %q is missing", name)
				return ""
			}
			used[name] = true
			value = v
		}
		if !paramRE.MatchString(value) || value == "." || value == ".." {
			failure = fmt.Errorf("the value for %q is not a single plain path segment", name)
			return ""
		}
		return value
	})
	if failure != nil {
		return "", failure
	}
	if !lenient {
		for name := range params {
			if !used[name] {
				return "", fmt.Errorf("the action has no parameter %q", name)
			}
		}
	}
	return out, nil
}
