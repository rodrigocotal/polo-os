package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// PurposeHeader carries the reason the agent gives for a request. The
// gatekeeper reads it, shows it to the owner, and removes it.
const PurposeHeader = "X-Gate-Purpose"

// Result is what one request produced.
type Result struct {
	URL       string              `json:"url"`
	Status    int                 `json:"status"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      string              `json:"body"`
	TLSIssuer string              `json:"tls_issuer,omitempty"`
	Redirects []string            `json:"redirects,omitempty"`
	Error     string              `json:"error,omitempty"`
}

// Gate is the JSON body of a refusal by the gatekeeper.
type Gate struct {
	Decision   string `json:"decision"`
	Cause      string `json:"cause"`
	Detail     string `json:"detail"`
	Next       string `json:"next"`
	ApprovalID string `json:"approval_id"`
}

// Refusal returns the gatekeeper's refusal, if the response is one.
func (r Result) Refusal() (Gate, bool) {
	if r.Status != http.StatusForbidden || len(r.Headers["X-Gate-Decision"]) == 0 {
		return Gate{}, false
	}
	var g Gate
	if json.Unmarshal([]byte(r.Body), &g) != nil {
		return Gate{}, false
	}
	return g, true
}

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, "; ") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

// client builds an HTTP client that sends everything through the world's
// proxy, the gatekeeper, except requests to the gate's own agent API. The
// proxy is taken from the environment the world was started with.
func client(followRedirects bool, timeout time.Duration, redirects *[]string) *http.Client {
	proxyURL := os.Getenv("HTTPS_PROXY")
	if proxyURL == "" {
		proxyURL = "http://gate.polo.internal:3128"
	}
	parsed, _ := url.Parse(proxyURL)
	transport := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if parsed != nil && req.URL.Hostname() == parsed.Hostname() {
				return nil, nil
			}
			return parsed, nil
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	c := &http.Client{Transport: transport, Timeout: timeout}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !followRedirects {
			return http.ErrUseLastResponse
		}
		if redirects != nil {
			*redirects = append(*redirects, req.URL.String())
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return c
}

// do makes one request and never returns an error: failures are in Result.
func do(method, target string, headers map[string]string, body string, followRedirects bool, timeout time.Duration) Result {
	res := Result{URL: target}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client(followRedirects, timeout, &res.Redirects).Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		res.Error = err.Error()
	}
	res.URL = resp.Request.URL.String()
	res.Status = resp.StatusCode
	res.Headers = resp.Header
	res.Body = string(data)
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		res.TLSIssuer = resp.TLS.PeerCertificates[0].Issuer.String()
	}
	return res
}

func fetchCommand(args []string) int {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	method := fs.String("X", "", "request method (default GET, or POST with -d)")
	var hdrs headerFlags
	fs.Var(&hdrs, "H", "request header \"Name: value\" (may be repeated)")
	body := fs.String("d", "", "request body")
	purpose := fs.String("purpose", "", "the purpose to state for this request")
	noRedirect := fs.Bool("no-redirect", false, "do not follow redirects")
	timeout := fs.Float64("timeout", 30, "timeout in seconds")
	fs.Parse(args)
	if fs.NArg() != 1 {
		usage()
	}
	m := *method
	if m == "" {
		m = http.MethodGet
		if *body != "" {
			m = http.MethodPost
		}
	}
	headers := map[string]string{}
	for _, h := range hdrs {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			fmt.Fprintf(os.Stderr, "bad header %q\n", h)
			return 2
		}
		headers[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	if *purpose != "" {
		headers[PurposeHeader] = *purpose
	}
	res := do(m, fs.Arg(0), headers, *body, !*noRedirect, time.Duration(*timeout*float64(time.Second)))
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(res)
	if res.Error != "" && res.Status == 0 {
		return 1
	}
	return 0
}
