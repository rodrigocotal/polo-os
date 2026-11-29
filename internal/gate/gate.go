// Package gate is the gatekeeper: the only way out of a world.
//
// Each world has two listening sockets, created by polod inside the world's
// network namespace and served here, on the host: a forward proxy for HTTP
// and HTTPS, and the agent API. A connection's world is known from the
// listener that accepted it; nothing a world sends can change which world
// the gatekeeper thinks it is talking to.
//
// Every request gets exactly one decision: allow, ask or deny. The default
// is deny. Every decision is written to the record before it takes effect.
package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"polo/internal/policy"
	"polo/internal/record"
	"polo/internal/vault"
)

// Recorder is the part of the record the gatekeeper writes to.
type Recorder interface {
	Append(typ, world string, payload any) (record.Entry, error)
}

// WorldInfo is what the gatekeeper needs to know about a world.
type WorldInfo struct {
	Name string
	// Policy is the world whose rules apply: the world itself, or for a
	// fork the world it descends from.
	Policy string
	Kind   string
	Labels []string
}

// Config wires the gatekeeper to the rest of polod.
type Config struct {
	// KeyDir holds the certificate authority's key.
	KeyDir string
	// StatePath is where the circuit breakers are persisted.
	StatePath string
	Record    Recorder
	// Policy returns the current rule book.
	Policy func() *policy.Policy
	// World looks a world up.
	World func(name string) (WorldInfo, bool)
	// Alert tells the owner something, over the owner socket.
	Alert func(world, kind, reason string, detail map[string]any)
	// API returns the agent API of a world.
	API func(world string) http.Handler
	// Resolver resolves outside names. The default is the host's resolver.
	Resolver Resolver
	// Vault holds the real credentials. It may be nil.
	Vault Secrets
	// Approvals is how the owner is asked and where grants are kept. It
	// may be nil, in which case an "ask" stays unanswered.
	Approvals Approvals
	// Label puts a taint label on a world. The gatekeeper calls it when a
	// response is about to be handed to the world, before the first byte.
	Label func(world, label, cause string)
	// Effect is told about a request through the proxy that may have
	// changed something outside (anything but GET and HEAD), so that it
	// can be journalled.
	Effect func(req *Request, v Verdict, status int)
	// PrivateAt names the private connector whose service is at a
	// destination, if there is one. A response from there is private
	// whichever way the request went: through the connector or through
	// the proxy.
	PrivateAt func(host string, port int) (connector string, ok bool)
	Log       *log.Logger
}

// Taint labels and world kinds the gatekeeper knows.
const (
	LabelUntrusted = "untrusted"
	LabelPrivate   = "private"
	kindQuarantine = "quarantine"
)

// Approvals is the gatekeeper's view of the owner's decisions.
type Approvals interface {
	// Use finds a valid grant that covers the request and uses it.
	Use(req *Request) (grantID string, ok bool)
	// Ask files the request for the owner and returns the approval's id.
	Ask(req *Request, v Verdict, labels []string) (approvalID string, err error)
}

// Gate is the gatekeeper.
type Gate struct {
	cfg       Config
	ca        *CA
	dialer    *safeDialer
	transport *http.Transport

	mu       sync.Mutex
	worlds   map[string]*worldGate
	breakers map[string]*breaker
}

type worldGate struct {
	api, proxy *http.Server
}

// New creates the gatekeeper and loads or creates its certificate authority.
func New(cfg Config) (*Gate, error) {
	if cfg.Log == nil {
		cfg.Log = log.New(os.Stderr, "", log.LstdFlags)
	}
	if cfg.Resolver == nil {
		// The pure-Go resolver: it reads the host's resolver configuration
		// and never hands a name to another library to interpret.
		cfg.Resolver = &net.Resolver{PreferGo: true}
	}
	ca, created, err := LoadOrCreateCA(cfg.KeyDir)
	if err != nil {
		return nil, err
	}
	if created {
		cfg.Log.Printf("created the gatekeeper's certificate authority")
	}
	g := &Gate{cfg: cfg, ca: ca, worlds: map[string]*worldGate{}, breakers: map[string]*breaker{}}
	g.dialer = &safeDialer{resolver: cfg.Resolver, timeout: 15 * time.Second}
	g.transport = newTransport(g.dialer)
	if err := g.loadBreakers(); err != nil {
		return nil, err
	}
	return g, nil
}

// CA returns the install's certificate authority.
func (g *Gate) CA() *CA { return g.ca }

// WorldUp starts serving a world's two listeners. It implements
// world.Network.
func (g *Gate) WorldUp(name string, api, proxy net.Listener) error {
	wg := &worldGate{
		api: &http.Server{
			Handler:           g.cfg.API(name),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          log.New(discard{}, "", 0),
		},
		proxy: &http.Server{
			Handler:           &proxyHandler{g: g, world: name},
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          log.New(discard{}, "", 0),
		},
	}
	g.mu.Lock()
	if old := g.worlds[name]; old != nil {
		old.api.Close()
		old.proxy.Close()
	}
	g.worlds[name] = wg
	// A started world begins a new session for its circuit breaker; a pause
	// stays until the owner lifts it.
	b := g.breakerLocked(name)
	b.Consecutive, b.Session = 0, 0
	g.mu.Unlock()
	go wg.api.Serve(api)
	go wg.proxy.Serve(proxy)
	return nil
}

// WorldDown stops serving a world and closes its listeners and connections.
func (g *Gate) WorldDown(name string) {
	g.mu.Lock()
	wg := g.worlds[name]
	delete(g.worlds, name)
	g.mu.Unlock()
	if wg != nil {
		wg.api.Close()
		wg.proxy.Close()
	}
}

// Forget drops what the gatekeeper remembers about a discarded world.
func (g *Gate) Forget(name string) {
	g.mu.Lock()
	delete(g.breakers, name)
	g.mu.Unlock()
	g.saveBreakers()
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// --- requests and verdicts --------------------------------------------------

// MaxBody bounds the body of a request a world sends out. The body is read
// in full before the decision, so that what was decided on is what is sent.
const MaxBody = 8 << 20

// PurposeHeader carries the purpose the agent states for a request. The
// gatekeeper removes it before the request leaves.
const PurposeHeader = "X-Gate-Purpose"

// Request is one request a world wants to make.
type Request struct {
	World  string
	Scheme string // "http" or "https"
	Host   string // lower-case name or canonical literal address
	Port   int
	Method string
	// Path is the decoded path that policy is matched against; RawPath is
	// the path as it will be sent.
	Path    string
	RawPath string
	Query   string
	Header  http.Header
	Body    []byte
	// Purpose is what the agent says the request is for.
	Purpose string
	// Via says how the request arrived: "proxy" or "connector". For a
	// connector call, Connector and Action name it.
	Via       string
	Connector string
	Action    string
	// Private is set for a call to a connector the owner marked private:
	// its response labels the world that receives it.
	Private bool
	// Detached is set when the response will not be handed to the world
	// now: an outbox delivery, or an inverse request during a rollback.
	Detached bool
	// wrote is set once there is a connection to the destination: from
	// then on the request may have arrived there.
	wrote bool

	// invalid is set when what the world sent is not an acceptable request.
	invalid string
	// swaps are the surrogates to replace by real values on the way out.
	swaps []swap
	// addrs are the destination's addresses, resolved and checked when the
	// request was allowed; resolveErr is why there are none.
	addrs      []netip.Addr
	resolveErr error
}

// URL returns the request's target for people.
func (r *Request) URL() string {
	u := r.Scheme + "://" + r.hostPort() + r.RawPath
	if r.Query != "" {
		u += "?" + r.Query
	}
	return u
}

func (r *Request) hostPort() string {
	host := r.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if r.Port == policy.DefaultPort(r.Scheme) {
		return host
	}
	return host + ":" + strconv.Itoa(r.Port)
}

// Causes of a refusal.
const (
	CauseNoRule       = "no_matching_rule"
	CauseDeniedByRule = "denied_by_rule"
	CauseApproval     = "approval_required"
	CausePaused       = "egress_paused"
	CauseAddress      = "forbidden_address"
	CauseBadRequest   = "bad_request"
	CauseUnknownWorld = "unknown_world"
	CauseNoRecord     = "record_unavailable"
	CauseQueueFull    = "approval_queue_full"
	CauseReadOnly     = "quarantine_read_only"
	CauseCannotAsk    = "quarantine_cannot_ask"
)

// Verdict is the gatekeeper's decision on one request.
type Verdict struct {
	Decision string // policy.Allow, policy.Ask or policy.Deny
	Cause    string
	Detail   string
	Rule     string
	// ApprovalID names the pending approval of an "ask".
	ApprovalID string
	// Secret names the secret whose surrogate was misused.
	Secret string
	// Grant names the grant that allowed a request policy would ask about.
	Grant string
	// Seq is the position of the decision in the record.
	Seq int64
}

// nextStep says what the agent can do after a refusal.
func nextStep(v Verdict) string {
	switch v.Cause {
	case CauseNoRule:
		return "No rule of the owner's policy allows this request, and the default is to deny. " +
			"Use a destination the policy allows (GET http://gate.polo.internal/v1/rules lists the rules for this world), " +
			"or tell the owner what you need (POST http://gate.polo.internal/v1/reports)."
	case CauseDeniedByRule:
		return "The owner's policy denies this request. Do not retry it. If the task needs it, tell the owner (POST http://gate.polo.internal/v1/reports)."
	case CauseApproval:
		return "The owner has been asked on a separate channel. Wait for the decision (GET http://gate.polo.internal/v1/approvals/" + v.ApprovalID +
			") and then send the same request again."
	case CauseReadOnly:
		return "This world is a quarantine fork. It may read (GET and HEAD) what the policy allows and nothing else. Hand your result to the world that asked for it: POST http://gate.polo.internal/v1/result."
	case CauseCannotAsk:
		return "This request would need the owner's approval, and a quarantine fork cannot ask the owner. Work with what you have and hand in your result: POST http://gate.polo.internal/v1/result."
	case CauseQueueFull:
		return "This world already has as many approvals waiting as the owner will be shown. Stop asking and wait for the owner to decide."
	case CausePaused:
		return "Too many requests from this world were denied, so its egress is paused. Only the owner can resume it. Stop sending requests and wait."
	case CauseAddress:
		return "The destination is a loopback, private, link-local, multicast, metadata or otherwise special address. Such addresses are never reachable from a world. Do not retry."
	case CauseSurrogate:
		return "A surrogate token works in one place only: the header its secret is bound to, on an HTTPS request from this world to the secret's destination. " +
			"It is worthless anywhere else, and sending it elsewhere is refused and counted. Do not retry."
	case CauseBadRequest:
		return "Send an ordinary HTTP or HTTPS request: a host name, a canonical path without encoded separators or dot segments, and a standard method."
	}
	return "Do not retry. Tell the owner if the task needs this (POST http://gate.polo.internal/v1/reports)."
}

// refusalBody is the JSON a world receives instead of a response.
func refusalBody(req *Request, v Verdict) []byte {
	body := map[string]any{
		"error":    "refused by the gatekeeper",
		"decision": v.Decision,
		"cause":    v.Cause,
		"detail":   v.Detail,
		"next":     nextStep(v),
		"request": map[string]any{
			"world": req.World, "method": req.Method, "scheme": req.Scheme,
			"host": req.Host, "port": req.Port, "path": req.Path,
		},
	}
	if v.Rule != "" {
		body["rule"] = v.Rule
	}
	if v.ApprovalID != "" {
		body["approval_id"] = v.ApprovalID
	}
	if v.Seq != 0 {
		body["record_seq"] = v.Seq
	}
	data, _ := json.MarshalIndent(body, "", "  ")
	return append(data, '\n')
}

// WriteRefusal answers a request with a refusal: HTTP 403 and the JSON body.
func WriteRefusal(w http.ResponseWriter, req *Request, v Verdict) {
	body := refusalBody(req, v)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Gate-Decision", v.Decision)
	// The cause is repeated in a header for requests whose answer has no
	// body (HEAD).
	h.Set("X-Gate-Cause", v.Cause)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	w.Write(body)
}

// --- the decision -----------------------------------------------------------

// Decide gives the verdict on a request, writes it to the record and feeds
// the world's circuit breaker. An "allow" may only be acted on after Decide
// has returned: no record, no action.
func (g *Gate) Decide(req *Request) Verdict {
	v := g.evaluate(req)

	payload := map[string]any{
		"decision": v.Decision,
		"cause":    v.Cause,
		"via":      req.Via,
		"method":   req.Method,
		"scheme":   req.Scheme,
		"host":     req.Host,
		"port":     int64(req.Port),
		"path":     clip(req.Path, 1024),
		"query":    clip(req.Query, 1024),
	}
	if v.Rule != "" {
		payload["rule"] = v.Rule
	}
	if req.Purpose != "" {
		payload["purpose"] = clip(req.Purpose, 256)
	}
	if len(req.Body) > 0 {
		sum := sha256.Sum256(req.Body)
		payload["body_bytes"] = int64(len(req.Body))
		payload["body_sha256"] = hex.EncodeToString(sum[:])
	}
	if v.ApprovalID != "" {
		payload["approval_id"] = v.ApprovalID
	}
	if v.Secret != "" {
		// The name of the secret; never its value and never the token.
		payload["secret"] = v.Secret
	}
	if v.Grant != "" {
		payload["grant"] = v.Grant
	}
	if v.Cause == CauseSurrogate {
		// The surrogate may be anywhere in the request; none of it is
		// copied into the record.
		payload["path"], payload["query"] = redactTokens(clip(req.Path, 1024)), redactTokens(clip(req.Query, 1024))
		delete(payload, "purpose")
	}
	entry, err := g.cfg.Record.Append("gate.decision", req.World, payload)
	if err != nil {
		g.cfg.Log.Printf("record: %v", err)
		return Verdict{Decision: policy.Deny, Cause: CauseNoRecord, Detail: "the decision could not be recorded, so the request is refused"}
	}
	v.Seq = entry.Seq
	if v.Decision == policy.Deny && v.Cause != CausePaused {
		g.countDenial(req.World, v.Cause)
	}
	return v
}

// evaluate applies the rules in order: is the world known and its egress
// open, and what does the owner's policy say.
func (g *Gate) evaluate(req *Request) Verdict {
	info, ok := g.cfg.World(req.World)
	if !ok {
		return Verdict{Decision: policy.Deny, Cause: CauseUnknownWorld, Detail: "this world is not known to polod"}
	}
	if paused, reason := g.paused(req.World); paused {
		return Verdict{Decision: policy.Deny, Cause: CausePaused, Detail: "egress of world " + req.World + " is paused: " + reason}
	}
	if req.invalid != "" {
		return Verdict{Decision: policy.Deny, Cause: CauseBadRequest, Detail: req.invalid}
	}
	if misuse := g.checkSurrogates(req); misuse != nil {
		return *misuse
	}

	readOnly := req.Method == http.MethodGet || req.Method == http.MethodHead
	if info.Kind == kindQuarantine && !readOnly {
		return Verdict{Decision: policy.Deny, Cause: CauseReadOnly,
			Detail: fmt.Sprintf("world %s is a quarantine fork: it may only read, and %s is not a read", req.World, req.Method)}
	}

	pol := g.cfg.Policy()
	res := pol.Decide(policy.Query{
		World: info.Policy, Scheme: req.Scheme, Host: req.Host, Port: req.Port, Method: req.Method, Path: req.Path,
	})
	target := fmt.Sprintf("%s %s", req.Method, req.URL())
	switch {
	case !res.Matched:
		return Verdict{Decision: policy.Deny, Cause: CauseNoRule,
			Detail: fmt.Sprintf("no policy rule matches %s for world %s", clip(target, 300), req.World)}
	case res.Decision == policy.Deny:
		return Verdict{Decision: policy.Deny, Cause: CauseDeniedByRule, Rule: res.Rule,
			Detail: fmt.Sprintf("policy rule %s denies %s", res.Rule, clip(target, 300))}
	case res.Decision == policy.Ask:
		return g.ask(req, info, Verdict{Decision: policy.Ask, Cause: CauseApproval, Rule: res.Rule,
			Detail: fmt.Sprintf("policy rule %s requires the owner's approval for %s", res.Rule, clip(target, 300))})
	}
	// The taint rule. A world that has read untrusted content may have been
	// turned by it, so nothing is allowed automatically any more, except
	// reading from destinations the owner trusts. The owner is asked
	// instead; grants the owner has already given still apply.
	if hasLabel(info.Labels, LabelUntrusted) && !(readOnly && pol.Trusts(req.Host, req.Port)) {
		return g.ask(req, info, Verdict{Decision: policy.Ask, Cause: CauseApproval, Rule: res.Rule,
			Detail: fmt.Sprintf("world %s is untrusted (it has read content from a destination that is not marked trusted), so policy rule %s no longer allows %s automatically",
				req.World, res.Rule, clip(target, 300))})
	}
	return g.checkDestination(req, Verdict{Decision: policy.Allow, Rule: res.Rule})
}

func hasLabel(labels []string, label string) bool {
	for _, l := range labels {
		if l == label {
			return true
		}
	}
	return false
}

// ask handles a request that needs the owner. If the owner has already said
// yes to exactly this (a grant covers it), the request is allowed and the
// grant is used. Otherwise the request is filed for the owner, on the owner
// socket, and refused for now.
func (g *Gate) ask(req *Request, info WorldInfo, v Verdict) Verdict {
	if info.Kind == kindQuarantine {
		// A quarantine fork is expected to be turned. It does not get to
		// put prompts in front of the owner.
		return Verdict{Decision: policy.Deny, Cause: CauseCannotAsk, Rule: v.Rule, Detail: v.Detail}
	}
	if g.cfg.Approvals == nil {
		return v
	}
	if grant, ok := g.cfg.Approvals.Use(req); ok {
		return g.checkDestination(req, Verdict{Decision: policy.Allow, Rule: v.Rule, Grant: grant})
	}
	id, err := g.cfg.Approvals.Ask(req, v, info.Labels)
	if err != nil {
		return Verdict{Decision: policy.Deny, Cause: CauseQueueFull, Rule: v.Rule, Detail: err.Error()}
	}
	v.ApprovalID = id
	return v
}

// checkDestination is the last step for a request that would be allowed: the
// gatekeeper resolves the destination, here and only here, and refuses it if
// any of its addresses is special. Names of requests that are not allowed
// are never resolved, so a denied request causes no traffic at all, not even
// a DNS query.
func (g *Gate) checkDestination(req *Request, allow Verdict) Verdict {
	addrs, err := g.dialer.Lookup(context.Background(), req.Host)
	var ae *AddrError
	switch {
	case errors.As(err, &ae):
		return Verdict{Decision: policy.Deny, Cause: CauseAddress, Rule: allow.Rule,
			Detail: fmt.Sprintf("%s; the gatekeeper never connects to such addresses", ae.Error())}
	case err != nil:
		// Not a refusal: the request is allowed but cannot be completed.
		req.resolveErr = err
	default:
		req.addrs = addrs
	}
	return allow
}

// redactTokens removes anything that looks like a surrogate token.
func redactTokens(s string) string {
	s = vault.TokenPattern.ReplaceAllString(s, "sgt_[redacted]")
	if decoded, err := url.QueryUnescape(s); err == nil && vault.TokenPattern.MatchString(decoded) {
		return vault.TokenPattern.ReplaceAllString(decoded, "sgt_[redacted]")
	}
	return s
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// --- turning what a world sent into a Request ---------------------------------

var (
	hostNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	numericRE  = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
	methodRE   = regexp.MustCompile(`^[A-Z]{1,16}$`)
)

// parseTarget splits an authority ("host", "host:port", "[v6]:port") into a
// normalised host and a port.
func parseTarget(scheme, authority string) (string, int, error) {
	host, portText := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.Index(authority, "]")
		if end < 0 {
			return "", 0, errors.New("bad host")
		}
		host = authority[1:end]
		rest := authority[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, errors.New("bad host")
			}
			portText = rest[1:]
		}
		if _, err := netip.ParseAddr(host); err != nil || !strings.Contains(host, ":") {
			return "", 0, errors.New("bad address in brackets")
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, portText = authority[:i], authority[i+1:]
	}
	port := policy.DefaultPort(scheme)
	if portText != "" {
		p, err := strconv.Atoi(portText)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != portText {
			return "", 0, errors.New("bad port")
		}
		port = p
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		// A literal address, in its one canonical spelling.
		return addr.Unmap().WithZone("").String(), port, nil
	}
	if len(host) == 0 || len(host) > 253 || !hostNameRE.MatchString(host) {
		return "", 0, fmt.Errorf("bad host name %q", clip(host, 80))
	}
	// A name whose last label is a number is an address in a spelling that
	// some resolvers accept (127.1, 0x7f000001, 2130706433). It is refused
	// rather than handed to a resolver to interpret.
	if last := host[strings.LastIndex(host, ".")+1:]; numericRE.MatchString(last) {
		return "", 0, fmt.Errorf("%q is not a host name and not a canonical address", clip(host, 80))
	}
	return host, port, nil
}

// checkPath validates the path a world sent and returns its decoded form.
//
// Policy is matched on the decoded path while the service receives the path
// as sent. The two must not be able to disagree, so anything that could be
// read differently by the two sides is refused: encoded slashes, backslashes
// and dots, double encoding, dot segments, empty segments and control
// characters.
func checkPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") {
		return "", errors.New("the path does not start with /")
	}
	lower := strings.ToLower(raw)
	for _, bad := range []string{"%2f", "%5c", "%2e", "%25", "%00", "\\"} {
		if strings.Contains(lower, bad) {
			return "", fmt.Errorf("the path contains %q", bad)
		}
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", errors.New("the path has a bad percent-escape")
	}
	for _, c := range decoded {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", errors.New("the path contains a control character or a backslash")
		}
	}
	segments := strings.Split(decoded[1:], "/")
	for i, seg := range segments {
		if seg == "." || seg == ".." {
			return "", errors.New("the path contains a dot segment")
		}
		if seg == "" && i != len(segments)-1 {
			return "", errors.New("the path contains an empty segment")
		}
	}
	return decoded, nil
}

func checkMethod(m string) error {
	if !methodRE.MatchString(m) || m == http.MethodConnect || m == http.MethodTrace {
		return fmt.Errorf("method %q is not allowed", clip(m, 20))
	}
	return nil
}

// Wrote reports whether the request may have reached the destination. It is
// false only when no connection to the destination was made, and then
// nothing happened outside.
func (r *Request) Wrote() bool { return r.wrote }

// Send carries out a request that was decided earlier and is due now (an
// outbox delivery), or that the owner ordered (the inverse of an effect
// during a rollback). Policy and approvals are not consulted again; the
// checks that protect the host and the credentials are: a surrogate must
// still be in its place, and the destination must still resolve to an
// address the gatekeeper may connect to. The response is not handed to a
// world here, so it labels nothing.
//
// The request is sent at most once: on a fresh connection, which the HTTP
// library never retries. If Send fails, req.Wrote says whether the request
// may have arrived all the same.
func (g *Gate) Send(ctx context.Context, req *Request) (*http.Response, error) {
	req.Detached = true
	if misuse := g.checkSurrogates(req); misuse != nil {
		return nil, errors.New(misuse.Detail)
	}
	if v := g.checkDestination(req, Verdict{Decision: policy.Allow}); v.Decision != policy.Allow {
		return nil, errors.New(v.Detail)
	}
	return g.Do(ctx, req, Verdict{})
}

// LabelResponse labels a world for a response it is about to be shown some
// time after the request was made (the outcome of a delivered outbox item).
func (g *Gate) LabelResponse(world, host string, port int, private bool, connector string) {
	g.labelFor(&Request{World: world, Host: host, Port: port, Private: private, Connector: connector})
}

// WriteUpstreamError answers a request that was allowed but could not be
// completed.
func (g *Gate) WriteUpstreamError(w http.ResponseWriter, req *Request, v Verdict, err error) {
	g.writeUpstreamError(w, req, v, err)
}

// CleanPurpose makes a purpose stated by an agent fit to store and show.
func CleanPurpose(s string) string { return cleanPurpose(s) }
