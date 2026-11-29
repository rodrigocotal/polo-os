// Package grants holds the owner's decisions: pending approvals and the
// grants that a "yes" turns into.
//
// Both live in polod, keyed to a world. An agent never holds a token that
// stands for a grant, so there is nothing it could forge, copy or pass on;
// it can only send a request again and find that polod now lets it through.
//
// A grant is bound to one world, destination, method, path (or path
// pattern) and purpose, and has a scope:
//
//	once      exactly one request, and exactly the one the owner saw
//	          (same query, same body)
//	task      until the world's current task ends
//	until     until a time
//	standing  until revoked
//
// Matching is exact. A world may delegate a grant to its fork with a scope
// and expiry no wider than its own. A delegated grant is valid only while
// the grant it came from is, so revoking the parent's revokes the fork's.
package grants

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"polo/internal/policy"
)

// Scopes.
const (
	Once     = "once"
	Task     = "task"
	Until    = "until"
	Standing = "standing"
)

// Request is what a grant is matched against.
type Request struct {
	World      string `json:"world"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Query      string `json:"query,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
	BodySHA256 string `json:"body_sha256,omitempty"`
}

// Approval is one "ask" waiting for, or decided by, the owner. It carries
// the full description of the request, as the gatekeeper saw it.
type Approval struct {
	ID     string `json:"id"`
	Status string `json:"status"` // pending, approved, denied, cancelled
	Request
	// URL is the request's target for people.
	URL string `json:"url"`
	// Reason says why the owner is asked.
	Reason string `json:"reason"`
	Rule   string `json:"rule,omitempty"`
	// Labels are the world's taint labels when it asked.
	Labels []string `json:"labels"`
	// Headers are the request's headers; surrogate tokens are masked.
	Headers     map[string][]string `json:"headers,omitempty"`
	BodyBytes   int                 `json:"body_bytes"`
	BodyPreview string              `json:"body_preview,omitempty"`
	// Via says how the request arrived; Connector and Action name a
	// connector call.
	Via       string `json:"via,omitempty"`
	Connector string `json:"connector,omitempty"`
	Action    string `json:"action,omitempty"`
	Created   string `json:"created"`
	Decided   string `json:"decided,omitempty"`
	GrantID   string `json:"grant_id,omitempty"`
	Note      string `json:"note,omitempty"`
	RecordSeq int64  `json:"record_seq,omitempty"`
}

// Grant is a decision of the owner that lets requests through.
type Grant struct {
	ID string `json:"id"`
	Request
	// PathPattern, if set, replaces the exact Path.
	PathPattern string `json:"path_pattern,omitempty"`
	Scope       string `json:"scope"`
	// Expires is set for scope "until".
	Expires string `json:"expires,omitempty"`
	// TaskID is the world's task the grant belongs to, for scope "task".
	TaskID string `json:"task,omitempty"`
	// Parent is the grant this one was delegated from.
	Parent        string `json:"parent,omitempty"`
	ApprovalID    string `json:"approval_id,omitempty"`
	Created       string `json:"created"`
	Uses          int    `json:"uses"`
	Revoked       bool   `json:"revoked,omitempty"`
	RevokedReason string `json:"revoked_reason,omitempty"`
	RecordSeq     int64  `json:"record_seq,omitempty"`
}

// GrantView is a grant with its current validity, for listings.
type GrantView struct {
	Grant
	Valid      bool   `json:"valid"`
	WhyInvalid string `json:"why_invalid,omitempty"`
}

type state struct {
	NextApproval int         `json:"next_approval"`
	NextGrant    int         `json:"next_grant"`
	Approvals    []*Approval `json:"approvals"`
	Grants       []*Grant    `json:"grants"`
}

// Recorder writes to the record.
type Recorder func(typ, world string, payload map[string]any) (int64, error)

// Store holds approvals and grants.
type Store struct {
	mu     sync.Mutex
	path   string
	data   state
	record Recorder
	// task returns a world's current task and whether the world exists.
	task func(world string) (string, bool)
	now  func() time.Time
}

// MaxPending bounds the approvals one world can have waiting.
const MaxPending = 32

// ErrQueueFull is returned when a world has too many approvals waiting.
var ErrQueueFull = errors.New("too many approvals are already waiting for the owner")

// Open loads the store at path.
func Open(path string, record Recorder, task func(world string) (string, bool)) (*Store, error) {
	s := &Store{path: path, record: record, task: task, now: time.Now}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func (s *Store) save() error {
	data, err := json.MarshalIndent(&s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) stamp() string { return s.now().UTC().Format(time.RFC3339) }

// --- approvals --------------------------------------------------------------

// Ask files an approval for the owner and returns its id. A request that is
// identical to one already waiting gets that one's id.
func (s *Store) Ask(a Approval) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := 0
	for _, old := range s.data.Approvals {
		if old.Status != "pending" || old.World != a.World {
			continue
		}
		pending++
		if old.Request == a.Request {
			return old.ID, nil
		}
	}
	if pending >= MaxPending {
		return "", ErrQueueFull
	}
	s.data.NextApproval++
	a.ID = fmt.Sprintf("ap-%d", s.data.NextApproval)
	a.Status = "pending"
	a.Created = s.stamp()
	if a.Labels == nil {
		a.Labels = []string{}
	}
	seq, err := s.record("approval.pending", a.World, map[string]any{
		"approval": a.ID, "method": a.Method, "scheme": a.Scheme, "host": a.Host, "port": int64(a.Port), "path": a.Path,
		"purpose": a.Purpose, "reason": a.Reason, "rule": a.Rule, "labels": a.Labels,
		"body_bytes": int64(a.BodyBytes), "body_sha256": a.BodySHA256, "connector": a.Connector, "action": a.Action,
	})
	if err != nil {
		return "", err
	}
	a.RecordSeq = seq
	s.data.Approvals = append(s.data.Approvals, &a)
	if err := s.save(); err != nil {
		return "", err
	}
	return a.ID, nil
}

func (s *Store) findApproval(id string) *Approval {
	for _, a := range s.data.Approvals {
		if a.ID == id {
			return a
		}
	}
	return nil
}

// Approval returns one approval.
func (s *Store) Approval(id string) (Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.findApproval(id); a != nil {
		return *a, true
	}
	return Approval{}, false
}

// Approvals lists approvals: of one world or, with an empty name, of all;
// only the pending ones unless all is set.
func (s *Store) Approvals(world string, all bool) []Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Approval{}
	for _, a := range s.data.Approvals {
		if (world == "" || a.World == world) && (all || a.Status == "pending") {
			out = append(out, *a)
		}
	}
	return out
}

// Approve turns a pending approval into a grant.
//
// With scope "once" the grant covers exactly the request the owner saw. With
// a wider scope the owner may give a path pattern; it must cover the request
// that was shown.
func (s *Store) Approve(id, scope string, until time.Time, pathPattern string) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.findApproval(id)
	if a == nil {
		return Grant{}, fmt.Errorf("no approval %s", id)
	}
	if a.Status != "pending" {
		return Grant{}, fmt.Errorf("approval %s is already %s", id, a.Status)
	}
	g := &Grant{Request: a.Request, Scope: scope, ApprovalID: a.ID}
	switch scope {
	case Once:
		if pathPattern != "" {
			return Grant{}, errors.New("a once-grant covers exactly the request that was shown; it takes no path pattern")
		}
	case Task:
		task, ok := s.task(a.World)
		if !ok {
			return Grant{}, fmt.Errorf("world %s is gone", a.World)
		}
		if task == "" {
			return Grant{}, fmt.Errorf("world %s has no current task; start one with \"polo world task %s NAME\"", a.World, a.World)
		}
		g.TaskID = task
	case Until:
		if until.IsZero() || !until.After(s.now()) {
			return Grant{}, errors.New("scope \"until\" needs a time in the future")
		}
		g.Expires = until.UTC().Format(time.RFC3339)
	case Standing:
	default:
		return Grant{}, fmt.Errorf("unknown scope %q (once, task, until, standing)", scope)
	}
	if scope != Once {
		// Only a once-grant is tied to the exact query and body.
		g.Query, g.BodySHA256 = "", ""
	}
	if pathPattern != "" {
		if err := policy.CheckPathPattern(pathPattern); err != nil {
			return Grant{}, err
		}
		if !policy.MatchPath(pathPattern, a.Path) {
			return Grant{}, fmt.Errorf("path pattern %q does not cover the path of the request that was shown (%s)", pathPattern, a.Path)
		}
		g.PathPattern, g.Path = pathPattern, ""
	}
	s.data.NextGrant++
	g.ID = fmt.Sprintf("gr-%d", s.data.NextGrant)
	g.Created = s.stamp()
	seq, err := s.record("approval.approved", a.World, map[string]any{"approval": a.ID, "grant": g.ID, "scope": scope})
	if err != nil {
		return Grant{}, err
	}
	if _, err := s.record("grant.create", g.World, grantPayload(g)); err != nil {
		return Grant{}, err
	}
	g.RecordSeq = seq
	a.Status, a.Decided, a.GrantID = "approved", s.stamp(), g.ID
	s.data.Grants = append(s.data.Grants, g)
	if err := s.save(); err != nil {
		return Grant{}, err
	}
	return *g, nil
}

func grantPayload(g *Grant) map[string]any {
	path := g.Path
	if g.PathPattern != "" {
		path = g.PathPattern
	}
	return map[string]any{
		"grant": g.ID, "scope": g.Scope, "method": g.Method, "scheme": g.Scheme, "host": g.Host, "port": int64(g.Port),
		"path": path, "purpose": g.Purpose, "expires": g.Expires, "task": g.TaskID, "parent": g.Parent, "approval": g.ApprovalID,
	}
}

// Deny records the owner's "no".
func (s *Store) Deny(id, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.findApproval(id)
	if a == nil {
		return fmt.Errorf("no approval %s", id)
	}
	if a.Status != "pending" {
		return fmt.Errorf("approval %s is already %s", id, a.Status)
	}
	if _, err := s.record("approval.denied", a.World, map[string]any{"approval": a.ID, "note": note}); err != nil {
		return err
	}
	a.Status, a.Decided, a.Note = "denied", s.stamp(), note
	return s.save()
}

// --- grants -----------------------------------------------------------------

func (s *Store) findGrant(id string) *Grant {
	for _, g := range s.data.Grants {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// validLocked reports whether a grant can be used now, and if not, why.
func (s *Store) validLocked(g *Grant, depth int) (bool, string) {
	if depth > 16 {
		return false, "its chain of delegations is too long"
	}
	if g.Revoked {
		return false, "revoked: " + g.RevokedReason
	}
	task, exists := s.task(g.World)
	if !exists {
		return false, "its world is gone"
	}
	switch g.Scope {
	case Once:
		if g.Uses >= 1 {
			return false, "used"
		}
	case Task:
		if task != g.TaskID {
			return false, "its task has ended"
		}
	case Until:
		expires, err := time.Parse(time.RFC3339, g.Expires)
		if err != nil || !s.now().Before(expires) {
			return false, "expired"
		}
	case Standing:
	default:
		return false, "unknown scope"
	}
	if g.Parent != "" {
		parent := s.findGrant(g.Parent)
		if parent == nil {
			return false, "the grant it was delegated from is gone"
		}
		if ok, why := s.validLocked(parent, depth+1); !ok {
			return false, "the grant it was delegated from (" + parent.ID + ") is no longer valid: " + why
		}
	}
	return true, ""
}

func (g *Grant) covers(r Request) bool {
	if g.World != r.World || g.Scheme != r.Scheme || g.Host != r.Host || g.Port != r.Port || g.Method != r.Method || g.Purpose != r.Purpose {
		return false
	}
	if g.PathPattern != "" {
		if !policy.MatchPath(g.PathPattern, r.Path) {
			return false
		}
	} else if g.Path != r.Path {
		return false
	}
	if g.Scope == Once && (g.Query != r.Query || g.BodySHA256 != r.BodySHA256) {
		return false
	}
	return true
}

// Use finds a valid grant that covers the request and uses it. Finding and
// using are one step, so two requests cannot both take a once-grant.
func (s *Store) Use(r Request) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.data.Grants {
		if !g.covers(r) {
			continue
		}
		if ok, _ := s.validLocked(g, 0); !ok {
			continue
		}
		if _, err := s.record("grant.use", g.World, map[string]any{"grant": g.ID, "scope": g.Scope, "use": int64(g.Uses + 1)}); err != nil {
			return "", false
		}
		g.Uses++
		// A delegated once-grant and the once-grant it came from are one
		// use in total.
		for p := s.findGrant(g.Parent); p != nil && p.Scope == Once; p = s.findGrant(p.Parent) {
			p.Uses++
		}
		if err := s.save(); err != nil {
			return "", false
		}
		return g.ID, true
	}
	return "", false
}

// Grants lists grants; only the valid ones unless all is set.
func (s *Store) Grants(world string, all bool) []GrantView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []GrantView{}
	for _, g := range s.data.Grants {
		if world != "" && g.World != world {
			continue
		}
		ok, why := s.validLocked(g, 0)
		if ok || all {
			out = append(out, GrantView{Grant: *g, Valid: ok, WhyInvalid: why})
		}
	}
	return out
}

// Revoke ends a grant and every grant delegated from it.
func (s *Store) Revoke(id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.findGrant(id)
	if g == nil {
		return fmt.Errorf("no grant %s", id)
	}
	if g.Revoked {
		return fmt.Errorf("grant %s is already revoked", id)
	}
	if reason == "" {
		reason = "by the owner"
	}
	if err := s.revokeLocked(g, reason); err != nil {
		return err
	}
	return s.save()
}

func (s *Store) revokeLocked(g *Grant, reason string) error {
	if g.Revoked {
		return nil
	}
	if _, err := s.record("grant.revoke", g.World, map[string]any{"grant": g.ID, "reason": reason}); err != nil {
		return err
	}
	g.Revoked, g.RevokedReason = true, reason
	for _, child := range s.data.Grants {
		if child.Parent == g.ID {
			if err := s.revokeLocked(child, "the grant it was delegated from ("+g.ID+") was revoked"); err != nil {
				return err
			}
		}
	}
	return nil
}

// rank orders scopes for delegation: a grant may be delegated with a scope
// of the same or a lower rank.
var rank = map[string]int{Once: 1, Task: 2, Until: 3, Standing: 4}

// effectiveExpiry is the earliest expiry along a grant's chain, or zero.
func (s *Store) effectiveExpiry(g *Grant) time.Time {
	var earliest time.Time
	for depth := 0; g != nil && depth < 16; depth++ {
		if g.Expires != "" {
			if t, err := time.Parse(time.RFC3339, g.Expires); err == nil && (earliest.IsZero() || t.Before(earliest)) {
				earliest = t
			}
		}
		g = s.findGrant(g.Parent)
	}
	return earliest
}

// Delegate gives the fork toWorld a grant derived from a grant of fromWorld.
// The caller has checked that toWorld is a fork of fromWorld. The new grant
// covers the same requests; its scope and expiry may be narrower, never
// wider.
func (s *Store) Delegate(fromWorld, grantID, toWorld, scope string, until time.Time) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	parent := s.findGrant(grantID)
	if parent == nil || parent.World != fromWorld {
		// The same answer for "no such grant" and "not yours".
		return Grant{}, fmt.Errorf("world %s has no grant %s", fromWorld, grantID)
	}
	if ok, why := s.validLocked(parent, 0); !ok {
		return Grant{}, fmt.Errorf("grant %s is no longer valid: %s", grantID, why)
	}
	if rank[scope] == 0 {
		return Grant{}, fmt.Errorf("unknown scope %q (once, task, until, standing)", scope)
	}
	if rank[scope] > rank[parent.Scope] {
		return Grant{}, fmt.Errorf("a %q grant cannot be delegated as %q: that would be wider", parent.Scope, scope)
	}
	child := &Grant{Request: parent.Request, PathPattern: parent.PathPattern, Scope: scope, Parent: parent.ID}
	child.World = toWorld
	limit := s.effectiveExpiry(parent)
	switch scope {
	case Until:
		if until.IsZero() || !until.After(s.now()) {
			return Grant{}, errors.New("scope \"until\" needs a time in the future")
		}
		if !limit.IsZero() && until.After(limit) {
			return Grant{}, fmt.Errorf("the delegated grant would expire at %s, later than the grant it comes from (%s)",
				until.UTC().Format(time.RFC3339), limit.UTC().Format(time.RFC3339))
		}
		child.Expires = until.UTC().Format(time.RFC3339)
	case Task:
		task, ok := s.task(toWorld)
		if !ok || task == "" {
			return Grant{}, fmt.Errorf("world %s has no current task", toWorld)
		}
		child.TaskID = task
	}
	s.data.NextGrant++
	child.ID = fmt.Sprintf("gr-%d", s.data.NextGrant)
	child.Created = s.stamp()
	payload := grantPayload(child)
	payload["from_world"] = fromWorld
	seq, err := s.record("grant.delegate", toWorld, payload)
	if err != nil {
		return Grant{}, err
	}
	child.RecordSeq = seq
	s.data.Grants = append(s.data.Grants, child)
	if err := s.save(); err != nil {
		return Grant{}, err
	}
	return *child, nil
}

// ForgetWorld ends everything that belongs to a discarded world: its grants
// are revoked and its pending approvals cancelled.
func (s *Store) ForgetWorld(world string) error {
	_, err := s.endSince(world, 0, "its world was discarded")
	return err
}

// EndSince revokes the grants of a world that were made after a position in
// the record, and cancels its approvals that are pending or were filed after
// it. A rollback uses it: what was asked and granted in the undone stretch
// of time does not carry over. It returns the ids of the grants it revoked.
func (s *Store) EndSince(world string, seq int64, reason string) ([]string, error) {
	return s.endSince(world, seq, reason)
}

func (s *Store) endSince(world string, seq int64, reason string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ended := []string{}
	for _, g := range s.data.Grants {
		if g.World == world && g.RecordSeq > seq && !g.Revoked {
			if err := s.revokeLocked(g, reason); err != nil {
				return nil, err
			}
			ended = append(ended, g.ID)
		}
	}
	for _, a := range s.data.Approvals {
		if a.World == world && a.Status == "pending" {
			if _, err := s.record("approval.cancelled", world, map[string]any{"approval": a.ID, "reason": reason}); err != nil {
				return nil, err
			}
			a.Status, a.Decided, a.Note = "cancelled", s.stamp(), reason
		}
	}
	return ended, s.save()
}
