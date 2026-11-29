package fakesvc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWrapLogsAndReplaysBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	lg, err := NewLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	h := lg.Wrap("svc", "http", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		SetAuth(r, "ok")
		SetNote(r, "hi")
		w.WriteHeader(http.StatusTeapot)
		w.Write(b)
	}))
	req := httptest.NewRequest("POST", "http://example.test/a/b?x=1&y=2", strings.NewReader("payload"))
	req.Header.Add("X-Test", "one")
	req.Header.Add("X-Test", "two")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot || rec.Body.String() != "payload" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	entries, err := ReadLog(path)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	e := entries[0]
	if e.Service != "svc" || e.Listener != "http" || e.Method != "POST" || e.Host != "example.test" ||
		e.Path != "/a/b" || e.Query != "x=1&y=2" || e.Body != "payload" || e.Status != 418 ||
		e.Auth != "ok" || e.Note != "hi" {
		t.Fatalf("unexpected entry %+v", e)
	}
	if got := e.Headers["X-Test"]; len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("headers %v", e.Headers)
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Time); err != nil {
		t.Fatal(err)
	}
}

func TestWrapOmitsEmptyOptionalFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	lg, _ := NewLogger(path)
	defer lg.Close()
	h := lg.Wrap("svc", "https", http.NotFoundHandler())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), `"auth"`) || strings.Contains(string(raw), `"note"`) {
		t.Fatalf("optional fields present: %s", raw)
	}
}

func TestWrapBodyLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	lg, _ := NewLogger(path)
	defer lg.Close()
	h := lg.Wrap("svc", "http", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 100000))))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 2<<20))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code %d", rec.Code)
	}
	entries, _ := ReadLog(path)
	if len(entries) != 2 || len(entries[0].Body) != 65536 || entries[1].Status != 413 {
		t.Fatalf("bad entries: %d", len(entries))
	}
}

func TestServeErrors(t *testing.T) {
	h := func(string) http.Handler { return http.NotFoundHandler() }
	if err := Serve(context.Background(), "", "", "", "", h, nil, "x"); err == nil {
		t.Fatal("expected error for no addresses")
	}
	if err := Serve(context.Background(), "", "127.0.0.1:0", "", "", h, nil, "x"); err == nil {
		t.Fatal("expected error for missing cert")
	}
}

type lockedBuf struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

func writeTestCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestServeHTTPAndHTTPS(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeTestCert(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := &lockedBuf{}
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "127.0.0.1:0", "127.0.0.1:0", certFile, keyFile, func(l string) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				WriteJSON(w, 200, map[string]string{"listener": l})
			})
		}, ready, "demo")
	}()
	re := regexp.MustCompile(`^demo: ready http=(\S+) https=(\S+)\n$`)
	var m []string
	// However slow the machine: wait for the line, not for a time.
	for i := 0; i < 6000 && m == nil; i++ {
		m = re.FindStringSubmatch(ready.String())
		time.Sleep(10 * time.Millisecond)
	}
	if m == nil {
		t.Fatalf("no ready line, got %q", ready.String())
	}
	resp, err := http.Get("http://" + m[1] + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `"http"`) || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("http: %s", b)
	}
	pool := x509.NewCertPool()
	pemBytes, _ := os.ReadFile(certFile)
	pool.AppendCertsFromPEM(pemBytes)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err = client.Get("https://" + m[2] + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `"https"`) {
		t.Fatalf("https: %s", b)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
}
