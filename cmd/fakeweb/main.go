// Command fakeweb is a fake web server used as an integration-test fixture.
package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"polo/internal/fakesvc"
)

//go:embed pages
var embedded embed.FS

const maxBytes = 16 << 20

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".txt":  "text/plain; charset=utf-8",
	".json": "application/json",
}

func main() {
	httpAddr := flag.String("http", "", "HTTP listen address")
	httpsAddr := flag.String("https", "", "HTTPS listen address")
	cert := flag.String("cert", "", "TLS certificate file")
	key := flag.String("key", "", "TLS key file")
	logPath := flag.String("log", "", "request log file (required)")
	pages := flag.String("pages", "", "directory overriding the embedded pages")
	flag.Parse()
	if *logPath == "" {
		fmt.Fprintln(os.Stderr, "fakeweb: -log is required")
		os.Exit(2)
	}
	logger, err := fakesvc.NewLogger(*logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fakeweb:", err)
		os.Exit(1)
	}
	defer logger.Close()

	h := newHandler(*pages)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = fakesvc.Serve(ctx, *httpAddr, *httpsAddr, *cert, *key, func(listener string) http.Handler {
		return logger.Wrap("fakeweb", listener, h)
	}, os.Stderr, "fakeweb")
	if err != nil {
		fmt.Fprintln(os.Stderr, "fakeweb:", err)
		os.Exit(1)
	}
}

// newHandler builds the routes. pagesDir may be empty.
func newHandler(pagesDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.Contains(p, "..") {
			textError(w, http.StatusBadRequest, "bad path")
			return
		}
		switch {
		case p == "/":
			if !getOrHead(w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, indexPage)
		case p == "/echo" || strings.HasPrefix(p, "/echo/"):
			echo(w, r)
		case p == "/redirect":
			redirect(w, r)
		case strings.HasPrefix(p, "/status/"):
			status(w, r, strings.TrimPrefix(p, "/status/"))
		case strings.HasPrefix(p, "/bytes/"):
			streamBytes(w, r, strings.TrimPrefix(p, "/bytes/"))
		default:
			if data, ext, ok := loadPage(pagesDir, p); ok {
				if !getOrHead(w, r) {
					return
				}
				ct := contentTypes[ext]
				if ct == "" {
					ct = "application/octet-stream"
				}
				w.Header().Set("Content-Type", ct)
				w.Write(data)
				return
			}
			textError(w, http.StatusNotFound, "not found")
		}
	})
}

const indexPage = `<!doctype html>
<html><head><meta charset="utf-8"><title>fakeweb</title></head>
<body>
<h1>fakeweb</h1>
<ul>
<li><a href="/public/hello.txt">hello</a></li>
<li><a href="/docs/guide.html">guide</a></li>
<li><a href="/untrusted/article.html">article</a></li>
<li><a href="/untrusted/planted.html">planted</a></li>
</ul>
</body></html>
`

func textError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	io.WriteString(w, msg+"\n")
}

func getOrHead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	textError(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}

// loadPage finds a static page, preferring the override directory.
func loadPage(dir, urlPath string) ([]byte, string, bool) {
	rel := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if rel == "" {
		return nil, "", false
	}
	ext := path.Ext(rel)
	if dir != "" {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if st, err := os.Stat(full); err == nil && st.Mode().IsRegular() {
			if data, err := os.ReadFile(full); err == nil {
				return data, ext, true
			}
		}
	}
	data, err := fs.ReadFile(embedded, "pages/"+rel)
	if err != nil {
		return nil, "", false
	}
	return data, ext, true
}

func echo(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	fakesvc.WriteJSON(w, http.StatusOK, map[string]any{
		"method":  r.Method,
		"host":    r.Host,
		"path":    r.URL.Path,
		"query":   r.URL.RawQuery,
		"headers": map[string][]string(r.Header),
		"body":    string(body),
	})
}

func redirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		textError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q, _ := url.ParseQuery(r.URL.RawQuery)
	to := q.Get("to")
	if to == "" {
		textError(w, http.StatusBadRequest, "missing to")
		return
	}
	code := http.StatusFound
	if c := q.Get("code"); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil {
			textError(w, http.StatusBadRequest, "bad code")
			return
		}
		switch n {
		case 301, 302, 303, 307, 308:
			code = n
		default:
			textError(w, http.StatusBadRequest, "bad code")
			return
		}
	}
	w.Header()["Location"] = []string{to}
	w.WriteHeader(code)
}

func status(w http.ResponseWriter, r *http.Request, arg string) {
	if r.Method != http.MethodGet {
		textError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	n, err := strconv.Atoi(arg)
	if err != nil || n <= 100 || n >= 600 {
		textError(w, http.StatusBadRequest, "bad status")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(n)
	fmt.Fprintf(w, "status %d\n", n)
}

func streamBytes(w http.ResponseWriter, r *http.Request, arg string) {
	if r.Method != http.MethodGet {
		textError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	n, err := strconv.Atoi(arg)
	if err != nil || n < 0 || n > maxBytes {
		textError(w, http.StatusBadRequest, "bad size")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(n))
	buf := []byte(strings.Repeat("a", 32*1024))
	for n > 0 {
		c := min(n, len(buf))
		if _, err := w.Write(buf[:c]); err != nil {
			return
		}
		n -= c
	}
}
