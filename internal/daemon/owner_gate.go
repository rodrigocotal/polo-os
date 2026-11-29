package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"polo/internal/gate"
	"polo/internal/policy"
)

// --- policy -----------------------------------------------------------------

func (d *Daemon) policyPath() string { return filepath.Join(d.cfg.StateDir, "policy.json") }

// loadPolicy reads the stored policy. Without one, everything is denied.
func (d *Daemon) loadPolicy() error {
	data, err := os.ReadFile(d.policyPath())
	if errors.Is(err, os.ErrNotExist) {
		d.policy.Store(policy.Empty())
		return nil
	}
	if err != nil {
		return err
	}
	p, err := policy.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", d.policyPath(), err)
	}
	d.policy.Store(p)
	return nil
}

func (d *Daemon) currentPolicy() *policy.Policy { return d.policy.Load() }

func (d *Daemon) ownerPolicySet(r *http.Request) (any, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxOwnerBody))
	if err != nil {
		return nil, errBadRequest("%v", err)
	}
	p, err := policy.Parse(data)
	if err != nil {
		return nil, errBadRequest("%v", err)
	}
	sum := sha256.Sum256(data)
	if _, err := d.rec.Append("policy.set", "", map[string]any{
		"sha256": hex.EncodeToString(sum[:]), "rules": int64(len(p.Rules)), "trusted": int64(len(p.Trusted)),
	}); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(d.policyPath(), data, 0o600); err != nil {
		return nil, err
	}
	d.policy.Store(p)
	return map[string]any{"rules": len(p.Rules), "trusted": len(p.Trusted), "sha256": hex.EncodeToString(sum[:])}, nil
}

func (d *Daemon) ownerPolicyShow(r *http.Request) (any, error) {
	return d.currentPolicy(), nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- alerts -----------------------------------------------------------------

// Alert is something polod tells the owner without being asked. Alerts are
// kept by polod and read over the owner socket; no world can see or remove
// them.
type Alert struct {
	ID     string         `json:"id"`
	Time   string         `json:"time"`
	World  string         `json:"world"`
	Kind   string         `json:"kind"`
	Reason string         `json:"reason"`
	Detail map[string]any `json:"detail,omitempty"`
}

type alertStore struct {
	mu     sync.Mutex
	path   string
	Next   int     `json:"next"`
	Alerts []Alert `json:"alerts"`
}

func loadAlerts(path string) (*alertStore, error) {
	s := &alertStore{path: path, Alerts: []Alert{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func (s *alertStore) add(world, kind, reason string, detail map[string]any) Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Next++
	a := Alert{ID: fmt.Sprintf("al-%d", s.Next), Time: time.Now().UTC().Format(time.RFC3339), World: world, Kind: kind, Reason: reason, Detail: detail}
	s.Alerts = append(s.Alerts, a)
	if len(s.Alerts) > 1000 {
		s.Alerts = s.Alerts[len(s.Alerts)-1000:]
	}
	if data, err := json.MarshalIndent(s, "", "  "); err == nil {
		writeFileAtomic(s.path, data, 0o600)
	}
	return a
}

func (s *alertStore) list() []Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Alert{}, s.Alerts...)
}

func (d *Daemon) raiseAlert(world, kind, reason string, detail map[string]any) {
	a := d.alerts.add(world, kind, reason, detail)
	d.log.Printf("ALERT %s: %s", a.ID, reason)
}

func (d *Daemon) ownerAlerts(r *http.Request) (any, error) {
	return map[string]any{"alerts": d.alerts.list()}, nil
}

// --- the gate, as the owner sees it -----------------------------------------

func (d *Daemon) gateRoutes() {
	d.mux.HandleFunc("PUT /v1/policy", handler(d.ownerPolicySet))
	d.mux.HandleFunc("GET /v1/policy", handler(d.ownerPolicyShow))
	d.mux.HandleFunc("GET /v1/alerts", handler(d.ownerAlerts))
	d.mux.HandleFunc("GET /v1/gate/ca", d.ownerGateCA)
	d.mux.HandleFunc("POST /v1/worlds/{name}/resume", handler(d.ownerWorldResume))
}

func (d *Daemon) ownerGateCA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(d.gate.CA().CertPEM())
}

// ownerWorldResume lifts a pause of a world's egress. Only the owner socket
// leads here.
func (d *Daemon) ownerWorldResume(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if !d.worlds.Exists(name) {
		return nil, errNotFound("no such world: %s", name)
	}
	before, err := d.gate.Resume(name)
	if err != nil {
		return nil, err
	}
	return map[string]any{"world": name, "was_paused": before.Paused, "reason": before.Reason, "egress": d.gate.Egress(name)}, nil
}

// worldInfo tells the gatekeeper about a world.
func (d *Daemon) worldInfo(name string) (gate.WorldInfo, bool) {
	if d.worlds == nil {
		return gate.WorldInfo{}, false
	}
	info, err := d.worlds.Get(name)
	if err != nil {
		return gate.WorldInfo{}, false
	}
	root, err := d.worlds.Root(name)
	if err != nil {
		return gate.WorldInfo{}, false
	}
	return gate.WorldInfo{Name: name, Policy: root, Kind: info.Kind, Labels: info.Labels}, true
}
