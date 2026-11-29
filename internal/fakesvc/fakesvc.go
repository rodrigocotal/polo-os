// Package fakesvc holds the shared pieces of the fake outside services used
// as integration-test fixtures: request logging, a JSON helper and a small
// HTTP/HTTPS server runner.
package fakesvc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

const (
	maxRequestBody = 1 << 20
	maxLoggedBody  = 65536
)

// Entry is one logged request together with the status that was sent back.
type Entry struct {
	Time     string              `json:"time"`
	Service  string              `json:"service"`
	Listener string              `json:"listener"`
	Remote   string              `json:"remote"`
	Method   string              `json:"method"`
	Host     string              `json:"host"`
	Path     string              `json:"path"`
	Query    string              `json:"query"`
	Headers  map[string][]string `json:"headers"`
	Body     string              `json:"body"`
	Status   int                 `json:"status"`
	Auth     string              `json:"auth,omitempty"`
	Note     string              `json:"note,omitempty"`
}

// Logger appends JSON lines to a file.
type Logger struct {
	mu sync.Mutex
	f  *os.File
}

// NewLogger opens (or creates) the log file in append mode.
func NewLogger(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Logger{f: f}, nil
}

// Close closes the underlying file.
func (l *Logger) Close() error { return l.f.Close() }

// Append writes one entry as a single line with a single Write call.
func (l *Logger) Append(e Entry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.f.Write(b)
	return err
}

// ReadLog parses a log file written by Logger.
func ReadLog(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var e Entry
			if jerr := json.Unmarshal(line, &e); jerr != nil {
				return nil, jerr
			}
			out = append(out, e)
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

type ctxKey struct{}

type extras struct{ auth, note string }

// SetAuth records the auth outcome for the current request's log entry.
func SetAuth(r *http.Request, v string) {
	if x, ok := r.Context().Value(ctxKey{}).(*extras); ok {
		x.auth = v
	}
}

// SetNote records a free-form note for the current request's log entry.
func SetNote(r *http.Request, v string) {
	if x, ok := r.Context().Value(ctxKey{}).(*extras); ok {
		x.note = v
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	// onStatus runs once, just before the final status line is written, so
	// that the log entry is on disk before the client can see the response.
	onStatus func(status int)
}

func (s *statusWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		s.ResponseWriter.WriteHeader(code) // interim response
		return
	}
	if s.status == 0 {
		s.status = code
		s.onStatus(code)
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Wrap logs every request handled by next. The entry is appended before the
// response status is written, so a client that has seen the response can rely
// on finding the entry in the log. Handlers call SetAuth and SetNote before
// they write the response.
func (l *Logger) Wrap(service, listener string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, readErr := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		x := &extras{}
		r = r.WithContext(contextWith(r, x))
		logged := data
		if len(logged) > maxLoggedBody {
			logged = logged[:maxLoggedBody]
		}
		headers := map[string][]string(r.Header.Clone())
		sw := &statusWriter{ResponseWriter: w}
		sw.onStatus = func(status int) {
			_ = l.Append(Entry{
				Time:     time.Now().UTC().Format(time.RFC3339Nano),
				Service:  service,
				Listener: listener,
				Remote:   r.RemoteAddr,
				Method:   r.Method,
				Host:     r.Host,
				Path:     r.URL.Path,
				Query:    r.URL.RawQuery,
				Headers:  headers,
				Body:     string(logged),
				Status:   status,
				Auth:     x.auth,
				Note:     x.note,
			})
		}
		switch {
		case readErr != nil:
			http.Error(sw, "cannot read body", http.StatusBadRequest)
		case len(data) > maxRequestBody:
			http.Error(sw, "request body too large", http.StatusRequestEntityTooLarge)
		default:
			r.Body = io.NopCloser(bytes.NewReader(data))
			next.ServeHTTP(sw, r)
		}
		if sw.status == 0 {
			// The handler wrote nothing: the server will send an empty 200.
			sw.WriteHeader(http.StatusOK)
		}
	})
}

func contextWith(r *http.Request, x *extras) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, x)
}

// WriteJSON sends v as a JSON response with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Serve runs the HTTP and/or HTTPS listeners until ctx is cancelled. It
// prints one ready line to ready once all listeners are bound.
func Serve(ctx context.Context, httpAddr, httpsAddr, certFile, keyFile string,
	handler func(listener string) http.Handler, ready io.Writer, name string) error {
	if httpAddr == "" && httpsAddr == "" {
		return errors.New("no listen address given")
	}
	var tlsCfg *tls.Config
	if httpsAddr != "" {
		if certFile == "" || keyFile == "" {
			return errors.New("https requires a certificate and key file")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("load key pair: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		}
	}

	var servers []*http.Server
	var lns []net.Listener
	closeAll := func() {
		for _, ln := range lns {
			ln.Close()
		}
	}
	bound := map[string]string{}
	for _, spec := range []struct{ kind, addr string }{{"http", httpAddr}, {"https", httpsAddr}} {
		if spec.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", spec.addr)
		if err != nil {
			closeAll()
			return err
		}
		lns = append(lns, ln)
		bound[spec.kind] = ln.Addr().String()
		if spec.kind == "https" {
			ln = tls.NewListener(ln, tlsCfg)
		}
		servers = append(servers, &http.Server{
			Handler:           handler(spec.kind),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		})
		lns[len(lns)-1] = ln
	}

	errc := make(chan error, len(servers))
	for i, srv := range servers {
		go func() {
			if err := srv.Serve(lns[i]); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	if ready != nil {
		fmt.Fprintf(ready, "%s: ready http=%s https=%s\n", name, bound["http"], bound["https"])
	}

	var result error
	select {
	case <-ctx.Done():
	case result = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(sctx); err != nil {
			srv.Close()
		}
	}
	return result
}
