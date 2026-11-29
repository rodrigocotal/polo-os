package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// The circuit breaker. Three denials in a row, or twenty in a session, pause
// a world's egress and alert the owner. While paused every request is
// refused. Only the owner can resume.
//
// A denial is a request the gatekeeper refused with decision "deny". The row
// is broken by a request that actually went out. A session starts when the
// world starts or when the owner resumes it.
const (
	maxConsecutiveDenials = 3
	maxSessionDenials     = 20
)

type breaker struct {
	Consecutive int    `json:"consecutive_denials"`
	Session     int    `json:"session_denials"`
	Paused      bool   `json:"paused"`
	Reason      string `json:"reason,omitempty"`
	Since       string `json:"since,omitempty"`
}

// EgressState is the state of a world's circuit breaker, for the owner and
// for the agent.
type EgressState struct {
	Paused      bool   `json:"paused"`
	Reason      string `json:"reason,omitempty"`
	Since       string `json:"since,omitempty"`
	Consecutive int    `json:"consecutive_denials"`
	Session     int    `json:"session_denials"`
}

// breakerLocked returns the breaker of a world, creating it. g.mu is held.
func (g *Gate) breakerLocked(world string) *breaker {
	b := g.breakers[world]
	if b == nil {
		b = &breaker{}
		g.breakers[world] = b
	}
	return b
}

func (g *Gate) paused(world string) (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.breakerLocked(world)
	return b.Paused, b.Reason
}

// Egress returns the state of a world's circuit breaker.
func (g *Gate) Egress(world string) EgressState {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.breakerLocked(world)
	return EgressState{Paused: b.Paused, Reason: b.Reason, Since: b.Since, Consecutive: b.Consecutive, Session: b.Session}
}

// countDenial feeds one denial to a world's breaker and trips it if a limit
// is reached.
func (g *Gate) countDenial(world, cause string) {
	g.mu.Lock()
	b := g.breakerLocked(world)
	if b.Paused {
		g.mu.Unlock()
		return
	}
	b.Consecutive++
	b.Session++
	reason := ""
	switch {
	case b.Consecutive >= maxConsecutiveDenials:
		reason = "three denials in a row"
	case b.Session >= maxSessionDenials:
		reason = "twenty denials in a session"
	}
	if reason == "" {
		g.mu.Unlock()
		return
	}
	b.Paused, b.Reason, b.Since = true, reason, time.Now().UTC().Format(time.RFC3339)
	consecutive, session := b.Consecutive, b.Session
	g.mu.Unlock()

	g.saveBreakers()
	detail := map[string]any{
		"reason":              reason,
		"consecutive_denials": int64(consecutive),
		"session_denials":     int64(session),
		"last_cause":          cause,
	}
	if _, err := g.cfg.Record.Append("breaker.trip", world, detail); err != nil {
		g.cfg.Log.Printf("record: %v", err)
	}
	if g.cfg.Alert != nil {
		g.cfg.Alert(world, "egress_paused", fmt.Sprintf("egress of world %s is paused: %s", world, reason), detail)
	}
}

// noteForwarded tells the breaker that a request of the world went out,
// which ends a row of denials.
func (g *Gate) noteForwarded(world string) {
	g.mu.Lock()
	g.breakerLocked(world).Consecutive = 0
	g.mu.Unlock()
}

// Resume lifts a pause and starts a new session. It is called for the owner
// only; nothing a world can reach leads here.
func (g *Gate) Resume(world string) (EgressState, error) {
	g.mu.Lock()
	b := g.breakerLocked(world)
	before := EgressState{Paused: b.Paused, Reason: b.Reason, Since: b.Since, Consecutive: b.Consecutive, Session: b.Session}
	*b = breaker{}
	g.mu.Unlock()
	if err := g.saveBreakers(); err != nil {
		return before, err
	}
	if _, err := g.cfg.Record.Append("breaker.resume", world, map[string]any{
		"was_paused": before.Paused, "reason": before.Reason,
		"consecutive_denials": int64(before.Consecutive), "session_denials": int64(before.Session),
	}); err != nil {
		return before, err
	}
	return before, nil
}

// Only pauses are persisted: a restart of polod must not act as a resume.
func (g *Gate) saveBreakers() error {
	if g.cfg.StatePath == "" {
		return nil
	}
	g.mu.Lock()
	paused := map[string]*breaker{}
	for world, b := range g.breakers {
		if b.Paused {
			paused[world] = &breaker{Paused: true, Reason: b.Reason, Since: b.Since, Consecutive: b.Consecutive, Session: b.Session}
		}
	}
	g.mu.Unlock()
	data, err := json.MarshalIndent(paused, "", "  ")
	if err != nil {
		return err
	}
	tmp := g.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.cfg.StatePath)
}

func (g *Gate) loadBreakers() error {
	if g.cfg.StatePath == "" {
		return nil
	}
	data, err := os.ReadFile(g.cfg.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	loaded := map[string]*breaker{}
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("%s: %w", g.cfg.StatePath, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for world, b := range loaded {
		if b != nil && b.Paused {
			g.breakers[world] = b
		}
	}
	return nil
}
