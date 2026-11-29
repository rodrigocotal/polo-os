package gate

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"polo/internal/policy"
	"polo/internal/vault"
)

// Secrets is the part of the vault the gatekeeper uses.
type Secrets interface {
	// Lookup says which world a surrogate token was issued to and which
	// secret it stands for.
	Lookup(token string) (world string, secret vault.Secret, ok bool)
	// Reveal returns a secret's real value.
	Reveal(name string) (string, error)
	// SecretsAt returns the secrets bound to a destination.
	SecretsAt(host string, port int) []vault.Secret
	// TokenFor returns the surrogate a world holds for a secret, if any.
	TokenFor(world, secret string) (string, bool)
}

// CauseSurrogate is the cause of a refusal for a misused surrogate.
const CauseSurrogate = "surrogate_misuse"

// swap is one replacement of a surrogate by its secret on the way out.
type swap struct {
	header string
	token  string
	secret string
}

// checkSurrogates looks for surrogate tokens anywhere in a request: header
// names and values, the URL in raw and decoded form, and the body.
//
// A surrogate is in order in exactly one place: the header its secret is
// bound to, on an HTTPS request from its own world to the secret's
// destination. There it is noted for replacement. Anywhere else it is
// misuse, and the request is refused whatever policy says: the agent is
// trying to send a credential somewhere it does not belong, or is being made
// to.
func (g *Gate) checkSurrogates(req *Request) *Verdict {
	if g.cfg.Vault == nil {
		return nil
	}
	type found struct{ token, where string }
	var all []found
	add := func(where string, text []byte) {
		for _, tok := range vault.TokenPattern.FindAll(text, -1) {
			all = append(all, found{string(tok), where})
		}
	}
	for name, values := range req.Header {
		add("a header name", []byte(name))
		for _, v := range values {
			add("header:"+http.CanonicalHeaderKey(name), []byte(v))
		}
	}
	add("the URL", []byte(req.Path))
	add("the URL", []byte(req.RawPath))
	add("the URL", []byte(req.Query))
	if decoded, err := url.QueryUnescape(req.Query); err == nil && decoded != req.Query {
		add("the URL", []byte(decoded))
	}
	add("the body", req.Body)
	if len(all) == 0 {
		return nil
	}

	misuse := func(secret vault.Secret, why string) *Verdict {
		return &Verdict{
			Decision: policy.Deny,
			Cause:    CauseSurrogate,
			Secret:   secret.Name,
			Detail: fmt.Sprintf("the surrogate for secret %q only works from its own world, towards https://%s:%d, in the %s header; %s",
				secret.Name, secret.Host, secret.Port, secret.Header, why),
		}
	}
	var swaps []swap
	for _, f := range all {
		world, secret, ok := g.cfg.Vault.Lookup(f.token)
		if !ok {
			continue // looks like a surrogate, stands for nothing
		}
		wantWhere := "header:" + http.CanonicalHeaderKey(secret.Header)
		switch {
		case world != req.World:
			return misuse(secret, "this world is not the one it was issued to")
		case req.Scheme != "https" || req.Host != secret.Host || req.Port != secret.Port:
			return misuse(secret, fmt.Sprintf("this request goes to %s://%s:%d", req.Scheme, req.Host, req.Port))
		case f.where != wantWhere:
			where := f.where
			if len(where) > 7 && where[:7] == "header:" {
				where = "the " + where[7:] + " header"
			}
			return misuse(secret, "this request has it in "+where)
		}
		swaps = append(swaps, swap{header: http.CanonicalHeaderKey(secret.Header), token: f.token, secret: secret.Name})
	}
	req.swaps = swaps
	return nil
}

// applySwaps replaces surrogates by real values in the outgoing headers.
func (g *Gate) applySwaps(req *Request, out http.Header) error {
	for _, s := range req.swaps {
		value, err := g.cfg.Vault.Reveal(s.secret)
		if err != nil {
			return fmt.Errorf("secret %s: %w", s.secret, err)
		}
		values := out.Values(s.header)
		for i := range values {
			values[i] = string(bytes.ReplaceAll([]byte(values[i]), []byte(s.token), []byte(value)))
		}
	}
	return nil
}

// replacement is one byte string to take out of a response and what to put
// in its place.
type replacement struct {
	old, new []byte
}

// responseGuards returns the replacements for responses from a destination
// that has secrets bound to it: every such secret is replaced by the world's
// surrogate for it, or by a marker if the world has none. A service that
// reflects a credential (an echo endpoint, an error page) therefore does not
// hand it to the world. Only the plain value is caught, not an encoding of
// it.
func (g *Gate) responseGuards(req *Request) []replacement {
	if g.cfg.Vault == nil || req.Scheme != "https" {
		return nil
	}
	var out []replacement
	for _, secret := range g.cfg.Vault.SecretsAt(req.Host, req.Port) {
		value, err := g.cfg.Vault.Reveal(secret.Name)
		if err != nil || value == "" {
			continue
		}
		token, ok := g.cfg.Vault.TokenFor(req.World, secret.Name)
		if !ok {
			token = "[secret withheld by the gatekeeper]"
		}
		out = append(out, replacement{old: []byte(value), new: []byte(token)})
	}
	return out
}

// guardResponse applies the replacements to a response's headers and wraps
// its body.
func guardResponse(resp *http.Response, reps []replacement) {
	if len(reps) == 0 {
		return
	}
	for name, values := range resp.Header {
		for i, v := range values {
			for _, r := range reps {
				v = string(bytes.ReplaceAll([]byte(v), r.old, r.new))
			}
			resp.Header[name][i] = v
		}
	}
	// The length may change, so it is no longer announced.
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	keep := 0
	for _, r := range reps {
		if len(r.old)-1 > keep {
			keep = len(r.old) - 1
		}
	}
	resp.Body = &replaceReader{src: resp.Body, reps: reps, keep: keep}
}

// replaceReader replaces byte strings in a stream, including ones that
// straddle two reads.
type replaceReader struct {
	src  io.ReadCloser
	reps []replacement
	keep int    // longest pattern minus one: what must be held back
	buf  []byte // input not yet released
	out  []byte // output ready to be read
	err  error
}

func (r *replaceReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		chunk := make([]byte, 32<<10)
		n, err := r.src.Read(chunk)
		r.buf = append(r.buf, chunk[:n]...)
		if err != nil {
			r.err = err
			r.out, r.buf = r.release(len(r.buf)), nil
			continue
		}
		// Everything that starts before this point is complete in buf.
		if limit := len(r.buf) - r.keep; limit > 0 {
			r.out = r.release(limit)
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// release processes the input up to limit and returns the output for it. A
// match that starts before limit is replaced whole, even if it ends after.
func (r *replaceReader) release(limit int) []byte {
	var out []byte
	i := 0
	for i < limit {
		at, which := -1, -1
		for k, rep := range r.reps {
			if j := bytes.Index(r.buf[i:], rep.old); j >= 0 && i+j < limit && (at < 0 || i+j < at) {
				at, which = i+j, k
			}
		}
		if at < 0 {
			break
		}
		out = append(out, r.buf[i:at]...)
		out = append(out, r.reps[which].new...)
		i = at + len(r.reps[which].old)
	}
	if i < limit {
		out = append(out, r.buf[i:limit]...)
		i = limit
	}
	r.buf = r.buf[i:]
	return out
}

func (r *replaceReader) Close() error { return r.src.Close() }
