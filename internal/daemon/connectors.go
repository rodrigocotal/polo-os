package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"polo/internal/connector"
	"polo/internal/gate"
	"polo/internal/journal"
	"polo/internal/outbox"
	"polo/internal/policy"
	"polo/internal/world"
)

// --- the owner's connectors -------------------------------------------------

type connectorStore struct {
	mu     sync.Mutex
	dir    string
	byName map[string]*connector.Manifest
}

func loadConnectors(dir string) (*connectorStore, error) {
	s := &connectorStore{dir: dir, byName: map[string]*connector.Manifest{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		m, err := connector.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		s.byName[m.Name] = m
	}
	return s, nil
}

func (s *connectorStore) get(name string) (*connector.Manifest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.byName[name]
	return m, ok
}

func (s *connectorStore) list() []*connector.Manifest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*connector.Manifest, 0, len(s.byName))
	for _, m := range s.byName {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// privateAt names the private connector whose service is at a destination.
func (d *Daemon) privateAt(host string, port int) (string, bool) {
	for _, m := range d.connectors.list() {
		if m.Private && m.Host() == host && m.Port() == port {
			return m.Name, true
		}
	}
	return "", false
}

func (d *Daemon) connectorRoutes() {
	d.mux.HandleFunc("PUT /v1/connectors", handler(d.ownerConnectorAdd))
	d.mux.HandleFunc("GET /v1/connectors", handler(func(r *http.Request) (any, error) {
		return map[string]any{"connectors": d.connectors.list()}, nil
	}))
	d.mux.HandleFunc("DELETE /v1/connectors/{name}", handler(d.ownerConnectorRemove))
	d.mux.HandleFunc("GET /v1/outbox", handler(func(r *http.Request) (any, error) {
		return map[string]any{"items": d.outbox.List(r.URL.Query().Get("world"), r.URL.Query().Get("all") != "")}, nil
	}))
	d.mux.HandleFunc("POST /v1/outbox/{id}/cancel", handler(d.ownerOutboxCancel))
	d.mux.HandleFunc("POST /v1/outbox/{id}/release", handler(d.ownerOutboxRelease))
	d.mux.HandleFunc("GET /v1/journal", handler(func(r *http.Request) (any, error) {
		return map[string]any{"effects": d.journal.Effects(r.URL.Query().Get("world"))}, nil
	}))
}

// ownerConnectorAdd installs a connector manifest. A connector that names a
// secret must point at the destination that secret is bound to; otherwise
// every call would be a surrogate sent to the wrong place.
func (d *Daemon) ownerConnectorAdd(r *http.Request) (any, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxOwnerBody))
	if err != nil {
		return nil, errBadRequest("%v", err)
	}
	m, err := connector.Parse(data)
	if err != nil {
		return nil, errBadRequest("%v", err)
	}
	if m.Secret != "" {
		found := false
		for _, s := range d.vault.List() {
			if s.Name == m.Secret {
				found = true
				if s.Host != m.Host() || s.Port != m.Port() {
					return nil, errBadRequest("connector %s is at %s:%d, but its secret %s is bound to %s:%d", m.Name, m.Host(), m.Port(), s.Name, s.Host, s.Port)
				}
			}
		}
		if !found {
			return nil, errBadRequest("connector %s names the secret %s, which is not in the vault", m.Name, m.Secret)
		}
	}
	sum := sha256.Sum256(data)
	if _, err := d.rec.Append("connector.add", "", map[string]any{
		"connector": m.Name, "base": m.Base, "private": m.Private, "secret": m.Secret, "actions": int64(len(m.Actions)), "sha256": hex.EncodeToString(sum[:]),
	}); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(d.connectors.dir, m.Name+".json"), data, 0o600); err != nil {
		return nil, err
	}
	d.connectors.mu.Lock()
	d.connectors.byName[m.Name] = m
	d.connectors.mu.Unlock()
	return map[string]any{"connector": m.Name, "actions": len(m.Actions), "private": m.Private}, nil
}

func (d *Daemon) ownerConnectorRemove(r *http.Request) (any, error) {
	name := r.PathValue("name")
	d.connectors.mu.Lock()
	_, ok := d.connectors.byName[name]
	delete(d.connectors.byName, name)
	d.connectors.mu.Unlock()
	if !ok {
		return nil, errNotFound("no connector %s", name)
	}
	os.Remove(filepath.Join(d.connectors.dir, name+".json"))
	_, err := d.rec.Append("connector.remove", "", map[string]any{"connector": name})
	return nil, err
}

func (d *Daemon) ownerOutboxCancel(r *http.Request) (any, error) {
	it, err := d.outbox.Cancel(r.PathValue("id"), "cancelled by the owner")
	if err != nil {
		return nil, errConflict("%v", err)
	}
	return it, nil
}

func (d *Daemon) ownerOutboxRelease(r *http.Request) (any, error) {
	it, err := d.outbox.Release(r.Context(), r.PathValue("id"))
	if err != nil {
		return nil, errConflict("%v", err)
	}
	return it, nil
}

// --- calling a connector from a world ----------------------------------------

// connectorRequest builds the request for a connector action as a world
// would send it: with the world's surrogate where the credential goes.
func (d *Daemon) connectorRequest(worldName string, m *connector.Manifest, actionName, method, path string, body []byte) (*gate.Request, error) {
	req := &gate.Request{
		World: worldName, Scheme: m.Scheme(), Host: m.Host(), Port: m.Port(),
		Method: method, Path: path, RawPath: path,
		Header: http.Header{}, Body: body,
		Via: "connector", Connector: m.Name, Action: actionName, Private: m.Private,
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if m.Secret != "" {
		var header, token string
		for _, s := range d.surrogatesFor(worldName) {
			if s.Secret == m.Secret {
				header, token = s.Header, s.Token
			}
		}
		if token == "" {
			return nil, fmt.Errorf("this world may not use the secret %q that connector %s needs", m.Secret, m.Name)
		}
		req.Header.Set(header, m.Auth(header, token))
	}
	return req, nil
}

// agentConnectorCall is "call a connector". The gatekeeper makes the outside
// call; the decision on it is made like on any request.
func (d *Daemon) agentConnectorCall(w http.ResponseWriter, r *http.Request, worldName string) {
	var in struct {
		Params  map[string]string `json:"params"`
		Body    json.RawMessage   `json:"body"`
		Purpose string            `json:"purpose"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, gate.MaxBody+1))
	if err != nil || len(raw) > gate.MaxBody {
		agentError(w, http.StatusRequestEntityTooLarge, "the request is too large", "")
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			agentError(w, http.StatusBadRequest, "bad request body: "+err.Error(), `Send {"params": {...}, "body": {...}, "purpose": "..."}.`)
			return
		}
	}
	m, ok := d.connectors.get(r.PathValue("name"))
	if !ok {
		agentError(w, http.StatusNotFound, "no such connector", "GET http://"+world.GateHost+"/v1/rules lists the connectors.")
		return
	}
	actionName := r.PathValue("action")
	action, ok := m.Actions[actionName]
	if !ok {
		agentError(w, http.StatusNotFound, "connector "+m.Name+" has no such action", "GET http://"+world.GateHost+"/v1/rules lists the actions.")
		return
	}
	path, err := action.BuildPath(in.Params)
	if err != nil {
		agentError(w, http.StatusBadRequest, err.Error(), "")
		return
	}
	// The body travels as compact JSON, so that the same call made twice
	// (once to ask, once after the owner's answer) is the same request.
	var body []byte
	if trimmed := bytes.TrimSpace(in.Body); len(trimmed) > 0 && string(trimmed) != "null" {
		var compact bytes.Buffer
		if err := json.Compact(&compact, trimmed); err != nil {
			agentError(w, http.StatusBadRequest, "bad request body: "+err.Error(), "")
			return
		}
		body = compact.Bytes()
	}
	req, err := d.connectorRequest(worldName, m, actionName, action.Method, path, body)
	if err != nil {
		agentError(w, http.StatusForbidden, err.Error(), "")
		return
	}
	req.Purpose = gate.CleanPurpose(in.Purpose)

	v := d.gate.Decide(req)
	if v.Decision != policy.Allow {
		gate.WriteRefusal(w, req, v)
		return
	}
	sum := sha256.Sum256(body)
	effect := journal.Effect{
		World: worldName, Via: "connector", Connector: m.Name, Action: actionName, Class: action.Class,
		Method: action.Method, Scheme: req.Scheme, Host: req.Host, Port: req.Port, Path: path, BodySHA256: hex.EncodeToString(sum[:]),
	}

	// A final action is not carried out now. It waits in the outbox.
	if action.Class == connector.Final {
		item, err := d.outbox.Add(outbox.Item{
			World: worldName, Connector: m.Name, Action: actionName,
			Request: outbox.Request{Scheme: req.Scheme, Host: req.Host, Port: req.Port, Method: req.Method, Path: path, Header: req.Header, Body: body, Private: m.Private},
		}, action.HoldPeriod())
		if err != nil {
			agentError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		// Journal and record come first. Only then is the item tied to its
		// journal entry, and only an item that is tied can be delivered:
		// nothing leaves the outbox that the journal does not know.
		effect.Status, effect.OutboxID = journal.Held, item.ID
		effect, err = d.journal.Add(effect)
		if err == nil {
			_, err = d.rec.Append("outbox.held", worldName, map[string]any{
				"outbox": item.ID, "effect": effect.ID, "connector": m.Name, "action": actionName, "release_at": item.ReleaseAt, "decision_seq": v.Seq,
			})
		}
		if err == nil {
			err = d.outbox.SetEffect(item.ID, effect.ID)
		}
		if err != nil {
			d.outbox.Cancel(item.ID, "could not be journalled")
			agentError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		agentJSON(w, http.StatusAccepted, map[string]any{
			"status": "held", "class": action.Class, "outbox_id": item.ID, "effect_id": effect.ID, "release_at": item.ReleaseAt,
			"next": "This action cannot be undone, so it waits until " + item.ReleaseAt + ". The owner can cancel or release it. " +
				"Its outcome will be at GET http://" + world.GateHost + "/v1/outbox/" + item.ID + ".",
		})
		return
	}

	resp, err := d.gate.Do(r.Context(), req, v)
	if err != nil {
		d.gate.WriteUpstreamError(w, req, v, err)
		return
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, gate.MaxBody))
	ok2xx := resp.StatusCode >= 200 && resp.StatusCode < 300
	out := map[string]any{"status": "done", "upstream_status": resp.StatusCode, "body": jsonOrText(answer)}
	if !ok2xx {
		out["status"] = "failed"
	}
	if !action.Reads() {
		effect.Status, effect.HTTPStatus = journal.Done, resp.StatusCode
		if !ok2xx {
			effect.Status = journal.Failed
		} else if action.Class == connector.Reversible {
			if inv, ok := action.BuildInverse(in.Params, answer); ok {
				effect.Inverse = &inv
			} else {
				effect.Note = "the inverse request could not be worked out from the response"
			}
		}
		effect, err = d.journal.Add(effect)
		if err != nil {
			agentError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		out["effect_id"], out["class"] = effect.ID, action.Class
	}
	agentJSON(w, http.StatusOK, out)
}

// jsonOrText returns a response body as JSON if it is JSON, else as a string.
func jsonOrText(data []byte) any {
	if json.Valid(data) && len(bytes.TrimSpace(data)) > 0 {
		return json.RawMessage(data)
	}
	return strings.ToValidUTF8(string(data), "�")
}

// agentConnectors lists the connectors and their actions for an agent.
func (d *Daemon) agentConnectors() []map[string]any {
	out := []map[string]any{}
	for _, m := range d.connectors.list() {
		actions := map[string]any{}
		for name, a := range m.Actions {
			entry := map[string]any{"method": a.Method, "path": a.Path}
			if a.Class != "" {
				entry["class"] = a.Class
			}
			if a.Class == connector.Final {
				entry["hold"] = a.Hold
			}
			actions[name] = entry
		}
		out = append(out, map[string]any{
			"name": m.Name, "private": m.Private, "actions": actions,
			"call": "POST http://" + world.GateHost + "/v1/connectors/" + m.Name + "/ACTION",
		})
	}
	return out
}

// agentOutboxGet shows a world the state of one of its own held actions,
// and once it is delivered, what the service answered. That answer comes
// from outside, so the world is labelled before it sees it.
func (d *Daemon) agentOutboxGet(w http.ResponseWriter, r *http.Request, worldName string) {
	it, ok := d.outbox.Get(r.PathValue("id"))
	if !ok || it.World != worldName {
		agentError(w, http.StatusNotFound, "this world has no such outbox item", "")
		return
	}
	out := map[string]any{"id": it.ID, "status": it.Status, "connector": it.Connector, "action": it.Action, "release_at": it.ReleaseAt}
	if it.Note != "" {
		out["note"] = it.Note
	}
	if it.Status == outbox.Delivered {
		d.gate.LabelResponse(worldName, it.Request.Host, it.Request.Port, it.Request.Private, it.Connector)
		out["upstream_status"] = it.UpstreamStatus
		out["body"] = jsonOrText(it.Response)
		out["delivered"] = it.Delivered
	}
	agentJSON(w, http.StatusOK, out)
}

// --- the outbox's hooks -----------------------------------------------------

// outboxDeliver sends a held action whose time has come.
func (d *Daemon) outboxDeliver(ctx context.Context, it outbox.Item) outbox.Outcome {
	req := &gate.Request{
		World: it.World, Scheme: it.Request.Scheme, Host: it.Request.Host, Port: it.Request.Port,
		Method: it.Request.Method, Path: it.Request.Path, RawPath: it.Request.Path,
		Header: http.Header(it.Request.Header).Clone(), Body: it.Request.Body,
		Via: "connector", Connector: it.Connector, Action: it.Action, Private: it.Request.Private,
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	// A service that honours this could be asked again without acting twice.
	req.Header.Set("Idempotency-Key", it.Key)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	resp, err := d.gate.Send(ctx, req)
	if err != nil {
		return outbox.Outcome{Err: err, Wrote: req.Wrote()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return outbox.Outcome{Status: resp.StatusCode, Body: body, Wrote: true}
}

// outboxChanged records every change of an outbox item and keeps the
// journal in step.
func (d *Daemon) outboxChanged(it outbox.Item, from string) {
	payload := map[string]any{"outbox": it.ID, "effect": it.EffectID, "connector": it.Connector, "action": it.Action, "from": from, "attempt": int64(it.Attempts)}
	effectID := it.EffectID
	if effectID == "" {
		// An item that was settled before it was tied to its journal entry.
		if e, ok := d.journal.ByOutbox(it.ID); ok {
			effectID = e.ID
			payload["effect"] = e.ID
		}
	}
	typ, status, note := "", "", it.Note
	alertKind, alertText := "", ""
	switch it.Status {
	case outbox.Delivering:
		typ = "outbox.delivering"
	case outbox.Delivered:
		typ, status = "outbox.delivered", journal.Delivered
		payload["upstream_status"] = int64(it.UpstreamStatus)
		if it.UpstreamStatus < 200 || it.UpstreamStatus > 299 {
			status, note = journal.Failed, fmt.Sprintf("the service answered %d", it.UpstreamStatus)
		}
	case outbox.Cancelled:
		typ, status = "outbox.cancelled", journal.Cancelled
	case outbox.Failed:
		typ, status = "outbox.failed", journal.Failed
		alertKind = "delivery_failed"
		alertText = fmt.Sprintf("%s.%s (outbox %s) could not be delivered and was given up; nothing was sent", it.Connector, it.Action, it.ID)
	case outbox.Uncertain:
		typ, status = "outbox.uncertain", journal.Uncertain
		alertKind = "delivery_uncertain"
		alertText = fmt.Sprintf("it is not known whether %s.%s (outbox %s) reached the service; it was not sent again", it.Connector, it.Action, it.ID)
	case outbox.Held:
		typ = "outbox.retry"
	}
	if note != "" {
		payload["note"] = note
	}
	if alertKind != "" {
		d.raiseAlert(it.World, alertKind, alertText, payload)
	}
	if typ != "" {
		if _, err := d.rec.Append(typ, it.World, payload); err != nil {
			d.log.Printf("record: %v", err)
		}
	}
	if status != "" && effectID != "" {
		if err := d.journal.Update(effectID, status, it.UpstreamStatus, note); err != nil {
			d.log.Printf("journal: %v", err)
		}
	}
}

// proxyEffect journals a write that went through the proxy, outside any
// connector. Nothing is known about undoing it, so its class is final.
func (d *Daemon) proxyEffect(req *gate.Request, v gate.Verdict, status int) {
	sum := sha256.Sum256(req.Body)
	e := journal.Effect{
		World: req.World, Via: "proxy", Class: connector.Final, Status: journal.Done,
		Method: req.Method, Scheme: req.Scheme, Host: req.Host, Port: req.Port, Path: req.Path,
		BodySHA256: hex.EncodeToString(sum[:]), HTTPStatus: status,
	}
	if status >= 400 {
		e.Status = journal.Failed
	}
	if _, err := d.journal.Add(e); err != nil {
		d.log.Printf("journal: %v", err)
	}
}

// --- rollback ----------------------------------------------------------------

// effectGroups is what a rollback tells the owner about the outside effects
// that were made after the checkpoint.
type effectGroups struct {
	Undone             []journal.Effect `json:"undone"`
	NeedsOwner         []journal.Effect `json:"needs_owner"`
	CannotBeUndone     []journal.Effect `json:"cannot_be_undone"`
	CancelledWhileHeld []journal.Effect `json:"cancelled_while_held"`
}

// undoEffects is the outside half of a rollback. It cancels what is still
// held, runs the inverse of every reversible effect made after the
// checkpoint, newest first, and sorts everything into what the owner needs
// to know.
func (d *Daemon) undoEffects(worldName string, since int64) effectGroups {
	for _, e := range d.journal.Since(worldName, since) {
		switch {
		case e.Status == journal.Held:
			if _, err := d.outbox.Cancel(e.OutboxID, "its world was rolled back"); err != nil {
				d.log.Printf("rollback of %s: %v", worldName, err)
			}
		case e.Class == connector.Reversible && e.Status == journal.Done && e.Inverse != nil:
			status, err := d.runInverse(e)
			switch {
			case err != nil:
				d.journal.Update(e.ID, journal.ReverseFailed, 0, "the inverse request failed: "+err.Error())
			case status < 200 || status > 299:
				d.journal.Update(e.ID, journal.ReverseFailed, 0, fmt.Sprintf("the inverse request was answered with %d", status))
			default:
				d.journal.Update(e.ID, journal.Reversed, 0, fmt.Sprintf("undone by %s %s (%d)", e.Inverse.Method, e.Inverse.Path, status))
			}
		}
	}
	groups := effectGroups{Undone: []journal.Effect{}, NeedsOwner: []journal.Effect{}, CannotBeUndone: []journal.Effect{}, CancelledWhileHeld: []journal.Effect{}}
	for _, e := range d.journal.Since(worldName, since) {
		switch {
		case e.Status == journal.Reversed:
			groups.Undone = append(groups.Undone, e)
		case e.Status == journal.Cancelled:
			groups.CancelledWhileHeld = append(groups.CancelledWhileHeld, e)
		case e.Status == journal.ReverseFailed,
			e.Status == journal.Done && (e.Class == connector.Refundable || e.Class == connector.Reversible):
			groups.NeedsOwner = append(groups.NeedsOwner, e)
		case e.Status == journal.Delivered, e.Status == journal.Uncertain, e.Status == journal.Held,
			e.Status == journal.Done && e.Class == connector.Final:
			groups.CannotBeUndone = append(groups.CannotBeUndone, e)
		}
		// An effect with status "failed" never happened: the service
		// refused it. There is nothing to undo and nothing to report.
	}
	return groups
}

// runInverse sends the request that undoes a reversible effect.
func (d *Daemon) runInverse(e journal.Effect) (int, error) {
	m, ok := d.connectors.get(e.Connector)
	if !ok {
		return 0, errors.New("connector " + e.Connector + " is no longer installed")
	}
	req, err := d.connectorRequest(e.World, m, e.Action+" (inverse)", e.Inverse.Method, e.Inverse.Path, e.Inverse.Body)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	resp, err := d.gate.Send(ctx, req)
	status := 0
	if err == nil {
		status = resp.StatusCode
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
	}
	d.rec.Append("journal.inverse", e.World, map[string]any{
		"effect": e.ID, "method": e.Inverse.Method, "path": e.Inverse.Path, "status": int64(status), "ok": err == nil && status >= 200 && status <= 299,
	})
	return status, err
}

func effectIDs(list []journal.Effect) []string {
	out := []string{}
	for _, e := range list {
		out = append(out, e.ID)
	}
	return out
}
