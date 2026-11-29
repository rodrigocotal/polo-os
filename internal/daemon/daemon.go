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
	"sync/atomic"
	"syscall"
	"time"

	"polo/internal/gate"
	"polo/internal/grants"
	"polo/internal/journal"
	"polo/internal/outbox"
	"polo/internal/ownerapi"
	"polo/internal/policy"
	"polo/internal/record"
	"polo/internal/rootfs"
	"polo/internal/vault"
	"polo/internal/version"
	"polo/internal/world"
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
	// CgroupName names polod's subtree in the cgroup v2 hierarchy. POLO_CGROUP.
	CgroupName string
}

// ConfigFromEnv reads the configuration from POLO_ variables.
func ConfigFromEnv() Config {
	cfg := Config{
		StateDir:   envOr("POLO_STATE_DIR", "/var/lib/polod"),
		Socket:     envOr("POLO_SOCKET", ownerapi.DefaultSocket),
		RootfsDir:  os.Getenv("POLO_ROOTFS_DIR"),
		BaseCache:  os.Getenv("POLO_BASE_CACHE"),
		Isolation:  envOr("POLO_ISOLATION", "namespace"),
		CgroupName: envOr("POLO_CGROUP", "polod"),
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

	// worlds is nil when no base image is available; worldsWhy says why.
	worlds    *world.Manager
	worldsWhy string

	gate   *gate.Gate
	policy atomic.Pointer[policy.Policy]
	alerts *alertStore
	vault  *vault.Vault
	grants *grants.Store
	forks  *forkStore

	agents     *agentStore
	reports    *reportStore
	connectors *connectorStore
	journal    *journal.Journal
	outbox     *outbox.Outbox
	// outboxDone is closed when the outbox has stopped delivering.
	outboxDone chan struct{}
	// mcpLimits bounds how fast each world may call tools; see agent_mcp.go.
	mcpLimits mcpLimiter

	// vmFiles is set in microVM mode; see microvm.go.
	vmFiles *vmFiles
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
	// Held actions are delivered as their hold periods end.
	d.outboxDone = make(chan struct{})
	go func() {
		defer close(d.outboxDone)
		d.outbox.Run(ctx)
	}()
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
	case world.IsolationNamespace, world.IsolationMicroVM:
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

	if err := d.loadPolicy(); err != nil {
		return err
	}
	if d.alerts, err = loadAlerts(filepath.Join(d.cfg.StateDir, "alerts.json")); err != nil {
		return err
	}
	// Every real secret value is registered with the record before it can
	// be used, so that no entry can ever contain one.
	d.vault, err = vault.Open(filepath.Join(d.cfg.StateDir, "vault.json"), filepath.Join(d.cfg.StateDir, "keys", "vault.key"), d.rec.Forbid)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	d.grants, err = grants.Open(filepath.Join(d.cfg.StateDir, "grants.json"), d.recordEntry, d.worldTask)
	if err != nil {
		return fmt.Errorf("grants: %w", err)
	}
	if d.forks, err = loadForks(filepath.Join(d.cfg.StateDir, "forks.json")); err != nil {
		return err
	}
	if d.agents, err = loadAgents(filepath.Join(d.cfg.StateDir, "agents.json")); err != nil {
		return err
	}
	if d.reports, err = loadReports(filepath.Join(d.cfg.StateDir, "reports.json")); err != nil {
		return err
	}
	if d.connectors, err = loadConnectors(filepath.Join(d.cfg.StateDir, "connectors")); err != nil {
		return fmt.Errorf("connectors: %w", err)
	}
	if d.journal, err = journal.Open(filepath.Join(d.cfg.StateDir, "journal.json"), d.recordEntry); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	// Opening the outbox settles what a polod that stopped mid-delivery left
	// behind; that is journalled, so the journal is opened first.
	d.outbox, err = outbox.Open(filepath.Join(d.cfg.StateDir, "outbox.json"), outbox.Hooks{
		Deliver: d.outboxDeliver,
		Paused:  func(world string) bool { return d.gate.Egress(world).Paused },
		Changed: d.outboxChanged,
	})
	if err != nil {
		return fmt.Errorf("outbox: %w", err)
	}
	d.gate, err = gate.New(gate.Config{
		KeyDir:    filepath.Join(d.cfg.StateDir, "keys"),
		StatePath: filepath.Join(d.cfg.StateDir, "breakers.json"),
		Record:    d.rec,
		Policy:    d.currentPolicy,
		World:     d.worldInfo,
		Alert:     d.raiseAlert,
		API:       d.agentAPI,
		Vault:     d.vault,
		Approvals: approver{d},
		Label:     d.label,
		Effect:    d.proxyEffect,
		PrivateAt: d.privateAt,
		Log:       d.log,
	})
	if err != nil {
		return fmt.Errorf("gatekeeper: %w", err)
	}
	if err := d.startWorlds(); err != nil {
		return err
	}

	d.mux = http.NewServeMux()
	d.routes()
	return nil
}

// startWorlds unpacks the pinned base image if needed and opens the world
// manager. Without a base image polod still runs, but has no worlds.
func (d *Daemon) startWorlds() error {
	began := time.Now()
	base, err := rootfs.Import(d.cfg.RootfsDir, d.cfg.BaseCache, world.IDBase)
	if err != nil {
		d.worldsWhy = err.Error()
		d.log.Printf("worlds are unavailable: %v", err)
		return nil
	}
	if took := time.Since(began); took > 200*time.Millisecond {
		d.log.Printf("unpacked the pinned base image in %s", took.Round(time.Millisecond))
	}
	// In microVM mode a missing piece is not a reason to run without
	// worlds, and never a reason to run them some other way.
	var vm *world.MicroVM
	if d.cfg.Isolation == world.IsolationMicroVM {
		if vm, err = d.prepareMicroVM(); err != nil {
			return err
		}
	}
	d.worlds, err = world.NewManager(world.Options{
		Isolation:   d.cfg.Isolation,
		VM:          vm,
		Dir:         filepath.Join(d.cfg.StateDir, "worlds"),
		LayerDir:    filepath.Join(d.cfg.StateDir, "layers"),
		BaseDir:     base,
		SystemFiles: d.systemFiles(),
		Network:     d.gate,
		Env:         d.worldEnv,
		RunFiles:    d.worldRunFiles,
		CgroupName:  d.cfg.CgroupName,
		// The init of a world is this same binary. It is reached through
		// /proc/self/exe because the world's user cannot search the
		// directories on the way to it.
		Exe:    "/proc/self/exe",
		Record: d.rec,
		Log:    d.log,
		Alert:  func(world, kind, reason string) { d.raiseAlert(world, kind, reason, nil) },
	})
	if err != nil {
		return fmt.Errorf("world manager: %w", err)
	}
	return nil
}

// stop is the orderly shutdown of the subsystems, before close.
func (d *Daemon) stop() {
	if d.outboxDone != nil {
		// A delivery that is under way gets a moment to finish. If it does
		// not, the next polod finds it marked "delivering" and does not
		// send it again.
		select {
		case <-d.outboxDone:
		case <-time.After(20 * time.Second):
			d.log.Printf("outbox: a delivery is still under way; it will be reported as uncertain")
		}
	}
	if d.worlds != nil {
		d.worlds.Shutdown()
	}
	if d.rec != nil {
		if _, err := d.rec.Append("polod.stop", "", map[string]any{"uptime_seconds": int64(time.Since(d.started).Seconds())}); err != nil {
			d.log.Printf("record: %v", err)
		}
	}
}

func (d *Daemon) close() {
	d.vmFiles.close()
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
	d.worldRoutes()
	d.gateRoutes()
	d.vaultRoutes()
	d.grantRoutes()
	d.connectorRoutes()
	d.agentRoutes()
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

// systemFiles are the files every world gets on top of the base image: how
// to find the gate, and the certificate of the install's authority as the
// world's whole trust store. A world trusts the gatekeeper and nobody else,
// because everything it reaches, it reaches through the gatekeeper.
func (d *Daemon) systemFiles() map[string]world.SystemFile {
	files := world.DefaultSystemFiles()
	cert := d.gate.CA().CertPEM()
	files["etc/ssl/certs/ca-certificates.crt"] = world.SystemFile{Mode: 0o644, Content: cert}
	files["usr/local/share/ca-certificates/gate.crt"] = world.SystemFile{Mode: 0o644, Content: cert}
	return files
}
