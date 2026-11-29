// Package journal is polod's list of outside effects.
//
// Every request that changed something outside a world is an effect, and
// every effect has a class that says what can be done about it afterwards:
// reversible (polod knows the inverse request), refundable (a person can
// undo it) or final (nothing can). A rollback of a world's files reads the
// journal to undo what can be undone and to tell the owner what cannot.
package journal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"polo/internal/connector"
)

// Statuses of an effect.
const (
	Held          = "held"           // a final action waiting in the outbox
	Cancelled     = "cancelled"      // cancelled while held; it never happened
	Delivered     = "delivered"      // a final action that left the outbox
	Done          = "done"           // carried out at once
	Failed        = "failed"         // the service refused it; nothing happened
	Reversed      = "reversed"       // undone by its inverse request
	ReverseFailed = "reverse_failed" // the inverse request did not succeed
	Uncertain     = "uncertain"      // polod stopped while sending it
)

// Effect is one outside effect.
type Effect struct {
	ID    string `json:"id"`
	World string `json:"world"`
	Time  string `json:"time"`
	// RecordSeq is the effect's position in the record. An effect with a
	// higher sequence number than a checkpoint was made after it.
	RecordSeq int64 `json:"record_seq"`
	// Via is "connector" or "proxy".
	Via       string `json:"via"`
	Connector string `json:"connector,omitempty"`
	Action    string `json:"action,omitempty"`
	Class     string `json:"class"`
	Status    string `json:"status"`

	Method     string `json:"method"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Path       string `json:"path"`
	BodySHA256 string `json:"body_sha256,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`

	// Inverse is the resolved request that undoes a reversible effect.
	Inverse  *connector.Inverse `json:"inverse,omitempty"`
	OutboxID string             `json:"outbox_id,omitempty"`
	Note     string             `json:"note,omitempty"`
	Updated  string             `json:"updated,omitempty"`
}

// Recorder writes to the record.
type Recorder func(typ, world string, payload map[string]any) (int64, error)

// Journal is the open journal.
type Journal struct {
	mu     sync.Mutex
	path   string
	record Recorder
	Next   int       `json:"next"`
	List   []*Effect `json:"effects"`
}

// Open loads the journal at path.
func Open(path string, record Recorder) (*Journal, error) {
	j := &Journal{path: path, record: record}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, j); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return j, nil
}

func (j *Journal) save() error {
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	tmp := j.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, j.path)
}

func stamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// Add journals a new effect and returns it with its id.
func (j *Journal) Add(e Effect) (Effect, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Next++
	e.ID = fmt.Sprintf("ef-%d", j.Next)
	e.Time = stamp()
	payload := map[string]any{
		"effect": e.ID, "class": e.Class, "status": e.Status, "via": e.Via, "connector": e.Connector, "action": e.Action,
		"method": e.Method, "host": e.Host, "port": int64(e.Port), "path": e.Path, "http_status": int64(e.HTTPStatus), "outbox": e.OutboxID,
	}
	if e.Inverse != nil {
		payload["inverse"] = e.Inverse.Method + " " + e.Inverse.Path
	}
	seq, err := j.record("journal.effect", e.World, payload)
	if err != nil {
		j.Next--
		return Effect{}, err
	}
	e.RecordSeq = seq
	j.List = append(j.List, &e)
	if err := j.save(); err != nil {
		return Effect{}, err
	}
	return e, nil
}

func (j *Journal) find(id string) *Effect {
	for _, e := range j.List {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// Get returns one effect.
func (j *Journal) Get(id string) (Effect, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := j.find(id); e != nil {
		return *e, true
	}
	return Effect{}, false
}

// Update changes an effect's status.
func (j *Journal) Update(id, status string, httpStatus int, note string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	e := j.find(id)
	if e == nil {
		return fmt.Errorf("no effect %s", id)
	}
	if _, err := j.record("journal.update", e.World, map[string]any{
		"effect": e.ID, "class": e.Class, "from": e.Status, "status": status, "http_status": int64(httpStatus), "note": note,
	}); err != nil {
		return err
	}
	e.Status, e.Updated = status, stamp()
	if httpStatus != 0 {
		e.HTTPStatus = httpStatus
	}
	if note != "" {
		e.Note = note
	}
	return j.save()
}

// Effects lists the effects of one world, or of all with an empty name, in
// the order they were made.
func (j *Journal) Effects(world string) []Effect {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := []Effect{}
	for _, e := range j.List {
		if world == "" || e.World == world {
			out = append(out, *e)
		}
	}
	return out
}

// Since lists the effects of a world made after a position in the record,
// newest first: the order in which a rollback undoes them.
func (j *Journal) Since(world string, seq int64) []Effect {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []Effect
	for i := len(j.List) - 1; i >= 0; i-- {
		if e := j.List[i]; e.World == world && e.RecordSeq > seq {
			out = append(out, *e)
		}
	}
	return out
}

// ByOutbox returns the effect that belongs to an outbox item.
func (j *Journal) ByOutbox(outboxID string) (Effect, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, e := range j.List {
		if e.OutboxID == outboxID {
			return *e, true
		}
	}
	return Effect{}, false
}
