// Package daemon is polod: it wires the world manager, the gatekeeper, the
// vault, approvals and grants, the outbox, the journal and the record
// together, and serves the owner socket.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"polo/internal/ownerapi"
	"polo/internal/record"
	"polo/internal/version"
)

// Config is polod's configuration. It comes from the environment.
type Config struct {
	// StateDir holds everything polod persists. POLO_STATE_DIR.
	StateDir string
	// Socket is the owner socket path. POLO_SOCKET.
	Socket string
	// RootfsDir holds the pinned base image tarballs. POLO_ROOTFS_DIR.
	RootfsDir string
	// BaseCache holds unpacked base images. POLO_BASE_CACHE.
	BaseCache string
	// Isolation is "namespace" or "microvm". POLO_ISOLATION.
	Isolation string
}

// ConfigFromEnv reads the configuration from POLO_ variables.
func ConfigFromEnv() Config {
	cfg := Config{
		StateDir:  envOr("POLO_STATE_DIR", "/var/lib/polod"),
		Socket:    envOr("POLO_SOCKET", ownerapi.DefaultSocket),
		RootfsDir: os.Getenv("POLO_ROOTFS_DIR"),
		BaseCache: os.Getenv("POLO_BASE_CACHE"),
		Isolation: envOr("POLO_ISOLATION", "namespace"),
	}
	if cfg.BaseCache == "" {
		cfg.BaseCache = filepath.Join(cfg.StateDir, "base")
	}
	return cfg
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// Daemon is a running polod.
type Daemon struct {
	cfg     Config
	log     *log.Logger
	rec     *record.Log
	mux     *http.ServeMux
	started time.Time
	lock    *os.File
}

// Run starts polod and blocks until ctx is cancelled or startup fails.
func Run(ctx context.Context, cfg Config, stderr io.Writer) error {
	d := &Daemon{cfg: cfg, log: log.New(stderr, "polod: ", log.LstdFlags|log.Lmicroseconds), started: time.Now()}
	if err := d.start(); err != nil {
		d.close()
		return err
	}
	defer d.close()

	listener, err := ownerapi.Listen(cfg.Socket)
	if err != nil {
		return fmt.Errorf("owner socket: %w", err)
	}
	srv := &http.Server{
		Handler:           d.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          d.log,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(listener) }()
	d.log.Printf("ready: owner socket %s, state %s, isolation %s", cfg.Socket, cfg.StateDir, cfg.Isolation)

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("owner socket: %w", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
	os.Remove(cfg.Socket)
	d.stop()
	return nil
}

// start prepares the state directory and opens every subsystem.
func (d *Daemon) start() error {
	if os.Geteuid() != 0 {
		return errors.New("polod must run as root: it creates namespaces, mounts and holds root-only keys")
	}
	switch d.cfg.Isolation {
	case "namespace":
	case "microvm":
		return errors.New("POLO_ISOLATION=microvm: microVM mode (stretch S1) is not built in this slice; see docs/STATUS.md")
	default:
		return fmt.Errorf("POLO_ISOLATION=%q: unknown isolation mode", d.cfg.Isolation)
	}
	for _, dir := range []string{d.cfg.StateDir, filepath.Join(d.cfg.StateDir, "keys")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}

	// One polod per state directory.
	lock, err := os.OpenFile(filepath.Join(d.cfg.StateDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return fmt.Errorf("another polod is using %s", d.cfg.StateDir)
	}
	d.lock = lock

	key, created, err := record.LoadOrCreateKey(filepath.Join(d.cfg.StateDir, "keys", "record.key"))
	if err != nil {
		return fmt.Errorf("record key: %w", err)
	}
	if created {
		d.log.Printf("created the record signing key")
	}
	d.rec, err = record.Open(filepath.Join(d.cfg.StateDir, "record"), key)
	if err != nil {
		return err
	}
	if _, err := d.rec.Append("polod.start", "", map[string]any{
		"version":   version.String(),
		"isolation": d.cfg.Isolation,
		"key_new":   created,
	}); err != nil {
		return err
	}

	d.mux = http.NewServeMux()
	d.routes()
	return nil
}

// stop is the orderly shutdown of the subsystems, before close.
func (d *Daemon) stop() {
	if d.rec != nil {
		if _, err := d.rec.Append("polod.stop", "", map[string]any{"uptime_seconds": int64(time.Since(d.started).Seconds())}); err != nil {
			d.log.Printf("record: %v", err)
		}
	}
}

func (d *Daemon) close() {
	if d.rec != nil {
		d.rec.Close()
	}
	if d.lock != nil {
		d.lock.Close()
	}
}

// routes registers the owner API.
func (d *Daemon) routes() {
	d.mux.HandleFunc("GET /v1/status", handler(d.ownerStatus))
	d.logRoutes()
}

func (d *Daemon) ownerStatus(r *http.Request) (any, error) {
	head := d.rec.Head()
	return map[string]any{
		"version":   version.String(),
		"pid":       os.Getpid(),
		"isolation": d.cfg.Isolation,
		"state_dir": d.cfg.StateDir,
		"started":   d.started.UTC().Format(time.RFC3339),
		"record": map[string]any{
			"seq":  head.Seq,
			"hash": head.Hash,
			"key":  head.Key,
		},
	}, nil
}
