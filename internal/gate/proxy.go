package gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"polo/internal/policy"
)

// newTransport builds the one way the gatekeeper talks to the outside.
func newTransport(dialer *safeDialer) *http.Transport {
	return &http.Transport{
		// Never an environment proxy: the gatekeeper is the proxy.
		Proxy:       nil,
		DialContext: dialer.DialContext,
		// The destination's certificate is verified against the host's
		// trust store, for the name the world asked for.
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    20 * time.Second,
		ResponseHeaderTimeout:  2 * time.Minute,
		MaxResponseHeaderBytes: 1 << 20,
		// One request, one connection, one resolution, one address check.
		// It also means that the HTTP library never sends a request a
		// second time by itself: it only does that on a connection it has
		// used before. The outbox relies on this.
		DisableKeepAlives: true,
		// The world's request and the destination's response pass through
		// as they are.
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
	}
}

// proxyHandler serves one world's proxy listener.
type proxyHandler struct {
	g     *Gate
	world string
}

func (p *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "this port is the gatekeeper's proxy",
			"next":  "Send requests through it as a proxy (HTTP_PROXY and HTTPS_PROXY are set in this world). The agent API is at http://gate.polo.internal/.",
		})
		return
	}
	p.g.serveRequest(w, r, p.world, "http", r.URL.Host)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, _ := json.MarshalIndent(v, "", "  ")
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	w.Write(data)
}

// connect handles CONNECT, the way HTTPS goes through a proxy. The
// gatekeeper does not open a tunnel. It answers the TLS handshake itself,
// with a certificate for the requested name from the install's authority,
// reads the request inside, and decides on it like on any other.
func (p *proxyHandler) connect(w http.ResponseWriter, r *http.Request) {
	authority := r.Host
	host, _, err := parseTarget("https", authority)
	hj, ok := w.(http.Hijacker)
	if err != nil || !ok {
		req := &Request{World: p.world, Scheme: "https", Host: clip(authority, 100), Method: http.MethodConnect, Path: "/", Via: "proxy",
			invalid: "the CONNECT target is not a valid host and port"}
		WriteRefusal(w, req, p.g.Decide(req))
		return
	}
	leaf, err := p.g.ca.Leaf(host)
	if err != nil {
		http.Error(w, "cannot serve this name", http.StatusBadGateway)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	tlsConn := tls.Server(&bufferedConn{Conn: conn, r: buf.Reader}, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	tlsConn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		// Not TLS, or a client that does not trust the authority. Either
		// way nothing is passed on.
		return
	}
	tlsConn.SetDeadline(time.Time{})

	listener := newOneConnListener(tlsConn)
	inner := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.g.serveRequest(w, r, p.world, "https", authority)
		}),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(discard{}, "", 0),
	}
	inner.Serve(listener)
}

// bufferedConn reads first what the HTTP server had already buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// oneConnListener hands out one connection and then blocks until that
// connection is closed, so that http.Server.Serve returns when it is done.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = &closeNotifyConn{Conn: l.conn, closed: l.done} })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type closeNotifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// serveRequest turns what a world sent into a Request, decides on it, and
// either refuses or forwards it.
func (g *Gate) serveRequest(w http.ResponseWriter, r *http.Request, world, scheme, authority string) {
	req := &Request{
		World:  world,
		Scheme: scheme,
		Method: r.Method,
		Query:  r.URL.RawQuery,
		Header: r.Header.Clone(),
		Via:    "proxy",
		Host:   clip(authority, 100),
		Path:   r.URL.Path,
	}
	invalid := func(why string) {
		req.invalid = why
		WriteRefusal(w, req, g.Decide(req))
	}

	host, port, err := parseTarget(scheme, authority)
	if err != nil {
		invalid(err.Error())
		return
	}
	req.Host, req.Port = host, port
	if scheme == "https" {
		// The request inside the intercepted connection must be for the
		// host the connection was opened to: the decision is made on that
		// host and the request is sent to that host.
		if r.URL.Scheme != "" || r.URL.Host != "" {
			invalid("an absolute URL inside an HTTPS connection")
			return
		}
		if h, p, err := parseTarget("https", r.Host); err != nil || h != host || p != port {
			invalid("the Host header does not name the host this connection was opened to")
			return
		}
	}
	if err := checkMethod(r.Method); err != nil {
		invalid(err.Error())
		return
	}
	raw := r.URL.EscapedPath()
	if raw == "" {
		raw = "/"
	}
	decoded, err := checkPath(raw)
	if err != nil {
		req.Path = clip(raw, 300)
		invalid(err.Error())
		return
	}
	req.Path, req.RawPath = decoded, raw
	if r.Header.Get("Upgrade") != "" {
		invalid("protocol upgrades are not supported")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		invalid("the request body could not be read")
		return
	}
	if len(body) > MaxBody {
		invalid("the request body is larger than the gatekeeper accepts")
		return
	}
	req.Body = body
	req.Purpose = cleanPurpose(r.Header.Get(PurposeHeader))

	v := g.Decide(req)
	if v.Decision != policy.Allow {
		WriteRefusal(w, req, v)
		return
	}
	resp, err := g.Do(r.Context(), req, v)
	if err != nil {
		g.writeUpstreamError(w, req, v, err)
		return
	}
	defer resp.Body.Close()
	if g.cfg.Effect != nil && req.Method != http.MethodGet && req.Method != http.MethodHead {
		// A write outside any connector. Nothing is known about undoing
		// it, so it is journalled as final.
		g.cfg.Effect(req, v, resp.StatusCode)
	}
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flushCopy(w, resp.Body)
}

func cleanPurpose(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return clip(strings.TrimSpace(s), 256)
}

// hopByHop are the headers that belong to one connection and are never
// passed on, in either direction.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func copyHeaders(dst, src http.Header) {
	drop := map[string]bool{}
	for _, h := range hopByHop {
		drop[h] = true
	}
	for _, v := range src.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			drop[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	for name, values := range src {
		if drop[http.CanonicalHeaderKey(name)] {
			continue
		}
		dst[name] = append([]string(nil), values...)
	}
}

func flushCopy(w http.ResponseWriter, body io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// Do sends an allowed request to the outside and returns the response. The
// caller closes the body. v is the verdict that allowed the request.
//
// The connection goes to the addresses that were resolved and checked when
// the request was decided; there is no second lookup.
func (g *Gate) Do(ctx context.Context, req *Request, v Verdict) (*http.Response, error) {
	if req.resolveErr != nil {
		return nil, req.resolveErr
	}
	u := &url.URL{Scheme: req.Scheme, Host: req.hostPort(), Path: req.Path, RawPath: req.RawPath, RawQuery: req.Query}
	ctx = context.WithValue(ctx, checkedKey{}, &checkedAddrs{host: req.Host, addrs: req.addrs})
	out, err := http.NewRequestWithContext(ctx, req.Method, u.String(), bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	out.Header = http.Header{}
	copyHeaders(out.Header, req.Header)
	out.Header.Del(PurposeHeader)
	if _, ok := out.Header["User-Agent"]; !ok {
		// Do not let the HTTP library add its own.
		out.Header.Set("User-Agent", "")
	}
	out.Host = req.hostPort()
	out.ContentLength = int64(len(req.Body))
	if len(req.Body) == 0 {
		out.Body = http.NoBody
	}
	// Surrogates become real values here, in the copy that leaves, and
	// nowhere else.
	if err := g.applySwaps(req, out.Header); err != nil {
		return nil, err
	}
	guards := g.responseGuards(req)
	if len(guards) > 0 {
		// The response is searched for the destination's secrets, so it
		// must arrive uncompressed.
		out.Header.Set("Accept-Encoding", "identity")
	}

	// From the moment there is a connection, the request may have reached
	// the destination, whatever happens next. Before that, nothing has.
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { req.wrote = true }}
	out = out.WithContext(httptrace.WithClientTrace(out.Context(), trace))

	resp, err := g.transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	guardResponse(resp, guards)
	if req.Detached {
		// Not handed to a world now: no label, and no effect on the
		// world's row of denials.
		if _, rerr := g.cfg.Record.Append("gate.response", req.World, map[string]any{
			"detached": true, "status": int64(resp.StatusCode), "host": req.Host, "connector": req.Connector, "action": req.Action,
		}); rerr != nil {
			resp.Body.Close()
			return nil, rerr
		}
		return resp, nil
	}
	// The request went out: that ends a row of denials.
	g.noteForwarded(req.World)
	// The world is about to receive what this destination sent. Label it
	// first, so that the label is in place before the first byte arrives.
	g.labelFor(req)
	if _, rerr := g.cfg.Record.Append("gate.response", req.World, map[string]any{
		"decision_seq": v.Seq, "status": int64(resp.StatusCode), "host": req.Host,
	}); rerr != nil {
		resp.Body.Close()
		return nil, rerr
	}
	return resp, nil
}

// writeUpstreamError answers a request that was allowed but could not be
// completed. This is not a refusal: the gatekeeper tried.
func (g *Gate) writeUpstreamError(w http.ResponseWriter, req *Request, v Verdict, err error) {
	cause := "upstream_unreachable"
	var certErr *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var netErr net.Error
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &certErr), errors.As(err, &unknownCA), errors.As(err, &hostErr), strings.Contains(err.Error(), "tls:"), strings.Contains(err.Error(), "x509:"):
		cause = "upstream_tls"
	case errors.As(err, &dnsErr):
		cause = "upstream_unresolvable"
	case errors.As(err, &netErr) && netErr.Timeout(), errors.Is(err, context.DeadlineExceeded):
		cause = "upstream_timeout"
	}
	detail := clip(err.Error(), 300)
	g.cfg.Record.Append("gate.error", req.World, map[string]any{
		"decision_seq": v.Seq, "cause": cause, "host": req.Host, "detail": detail,
	})
	next := "The request was allowed but the destination could not be reached. It may be retried later."
	if cause == "upstream_tls" {
		next = "The request was allowed, but the destination's certificate could not be verified by the gatekeeper, so nothing was sent. Do not retry; tell the owner."
	}
	w.Header().Set("X-Gate-Error", cause)
	writeJSON(w, http.StatusBadGateway, map[string]any{
		"error":  "the gatekeeper could not complete the request",
		"cause":  cause,
		"detail": "upstream: " + detail,
		"next":   next,
	})
}

// labelFor puts the taint labels on a world that a response from the
// request's destination calls for: "untrusted" unless the owner's policy
// marks the destination trusted, "private" for a private connector.
func (g *Gate) labelFor(req *Request) {
	if g.cfg.Label == nil {
		return
	}
	if !g.cfg.Policy().Trusts(req.Host, req.Port) {
		g.cfg.Label(req.World, LabelUntrusted, "a response from "+req.Host+", which the policy does not mark trusted")
	}
	private, connector := req.Private, req.Connector
	if !private && g.cfg.PrivateAt != nil {
		connector, private = g.cfg.PrivateAt(req.Host, req.Port)
	}
	if private {
		g.cfg.Label(req.World, LabelPrivate, "a response from "+req.Host+", the service of the private connector "+connector)
	}
}
