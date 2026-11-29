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
	"sort"
	"sync"
	"time"

	"polo/internal/gate"
	"polo/internal/schema"
	"polo/internal/world"
)

// Quarantine forks asked for by an agent.
//
// A world that wants untrusted content read asks for a fork with a task and
// a result schema. The fork is a copy of the world with no surrogates and a
// read-only policy. It reads, and hands back one JSON result, which polod
// checks against the schema the parent supplied. If the result is made only
// of typed, bounded fields, the parent stays unlabelled when it fetches it;
// if the schema has a free-text field, fetching it labels the parent
// "untrusted".

// forkTask is what polod remembers about one such fork.
type forkTask struct {
	Fork     string          `json:"fork"`
	Parent   string          `json:"parent"`
	Task     json.RawMessage `json:"task"`
	Schema   json.RawMessage `json:"schema"`
	Status   string          `json:"status"` // running, done, failed
	Result   json.RawMessage `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
	Created  string          `json:"created"`
	Attempts int             `json:"attempts"`
}

type forkStore struct {
	mu    sync.Mutex
	path  string
	Forks map[string]*forkTask `json:"forks"`
}

func loadForks(path string) (*forkStore, error) {
	s := &forkStore{path: path, Forks: map[string]*forkTask{}}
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
	if s.Forks == nil {
		s.Forks = map[string]*forkTask{}
	}
	return s, nil
}

// saveLocked persists the store; the caller holds s.mu.
func (s *forkStore) saveLocked() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, append(data, '\n'), 0o600)
}

func (s *forkStore) get(name string) (forkTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.Forks[name]
	if !ok {
		return forkTask{}, false
	}
	return *t, true
}

func (s *forkStore) forget(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Forks[name]; ok {
		delete(s.Forks, name)
		s.saveLocked()
	}
}

// Limits on what an agent may ask for.
const (
	maxLiveForks    = 4
	maxTaskBytes    = 16 << 10
	maxResultTries  = 20
	maxSchemaBytes  = 16 << 10
	forkRequestBody = 64 << 10
)

// label puts a taint label on a world and records it the first time.
func (d *Daemon) label(worldName, label, cause string) {
	if d.worlds == nil {
		return
	}
	added, err := d.worlds.AddLabel(worldName, label)
	if err != nil {
		d.log.Printf("label %s on %s: %v", label, worldName, err)
		return
	}
	if added {
		if _, err := d.rec.Append("taint.add", worldName, map[string]any{"label": label, "cause": cause}); err != nil {
			d.log.Printf("record: %v", err)
		}
	}
}

// agentForkCreate is "ask for a fork with a task and a result schema".
func (d *Daemon) agentForkCreate(w http.ResponseWriter, r *http.Request, parent string) {
	var in struct {
		Task   json.RawMessage `json:"task"`
		Schema json.RawMessage `json:"schema"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, forkRequestBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body: "+err.Error(), "")
		return
	}
	if len(in.Task) == 0 || len(in.Task) > maxTaskBytes || len(in.Schema) == 0 || len(in.Schema) > maxSchemaBytes {
		agentError(w, http.StatusBadRequest, "a fork needs a task and a result schema", "")
		return
	}
	sch, err := schema.Parse(in.Schema)
	if err != nil {
		agentError(w, http.StatusBadRequest, err.Error(), "Every field of a result schema needs a type and a bound.")
		return
	}
	info, err := d.worlds.Get(parent)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "this world is not known", "")
		return
	}
	if info.Kind == world.KindQuarantine {
		agentError(w, http.StatusForbidden, "a quarantine fork cannot ask for forks", "")
		return
	}
	if d.gate.Egress(parent).Paused {
		agentError(w, http.StatusForbidden, "this world's egress is paused; only the owner can resume it", "")
		return
	}
	d.forks.mu.Lock()
	live := 0
	for _, t := range d.forks.Forks {
		if t.Parent == parent && d.worlds.Exists(t.Fork) {
			live++
		}
	}
	d.forks.mu.Unlock()
	if live >= maxLiveForks {
		agentError(w, http.StatusTooManyRequests, fmt.Sprintf("this world already has %d forks", live),
			"Discard a fork you no longer need: DELETE http://"+world.GateHost+"/v1/forks/NAME")
		return
	}

	forkInfo, err := d.worlds.Fork(parent, "", "", world.KindQuarantine, "asked for by the agent in "+parent)
	if err != nil {
		agentError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	task := &forkTask{Fork: forkInfo.Name, Parent: parent, Task: in.Task, Schema: in.Schema, Status: "running", Created: time.Now().UTC().Format(time.RFC3339)}
	taskSum, schemaSum := sha256.Sum256(in.Task), sha256.Sum256(in.Schema)
	if _, err := d.rec.Append("fork.request", forkInfo.Name, map[string]any{
		"parent": parent, "checkpoint": forkInfo.ForkPoint, "typed_schema": sch.Typed(),
		"task_sha256": hex.EncodeToString(taskSum[:]), "schema_sha256": hex.EncodeToString(schemaSum[:]),
	}); err != nil {
		d.worlds.Discard(forkInfo.Name)
		agentError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	d.forks.mu.Lock()
	d.forks.Forks[forkInfo.Name] = task
	err = d.forks.saveLocked()
	d.forks.mu.Unlock()
	if err == nil {
		err = d.worlds.Start(forkInfo.Name)
	}
	if err != nil {
		d.forks.forget(forkInfo.Name)
		d.worlds.Discard(forkInfo.Name)
		agentError(w, http.StatusInternalServerError, "the fork could not be started: "+err.Error(), "")
		return
	}
	d.startAgentIn(forkInfo.Name)
	agentJSON(w, http.StatusOK, map[string]any{
		"fork": forkInfo.Name, "status": "running", "typed_schema": sch.Typed(),
		"next": "Fetch the result with GET http://" + world.GateHost + "/v1/forks/" + forkInfo.Name + ". " +
			"A result of typed, bounded fields does not label this world; a result with free text does.",
	})
}

// agentForkList lists the forks a world asked for.
func (d *Daemon) agentForkList(w http.ResponseWriter, r *http.Request, parent string) {
	d.forks.mu.Lock()
	out := []map[string]any{}
	for _, t := range d.forks.Forks {
		if t.Parent == parent {
			out = append(out, map[string]any{"fork": t.Fork, "status": t.Status, "created": t.Created})
		}
	}
	d.forks.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i]["fork"].(string) < out[j]["fork"].(string) })
	agentJSON(w, http.StatusOK, map[string]any{"forks": out})
}

// agentForkGet is "fetch a fork's result". This is the moment the result
// enters the parent, so this is where the parent is labelled: before the
// result is written to it.
func (d *Daemon) agentForkGet(w http.ResponseWriter, r *http.Request, parent string) {
	task, ok := d.forks.get(r.PathValue("name"))
	if !ok || task.Parent != parent {
		agentError(w, http.StatusNotFound, "this world has no such fork", "")
		return
	}
	out := map[string]any{"fork": task.Fork, "status": task.Status}
	switch task.Status {
	case "done":
		sch, err := schema.Parse(task.Schema)
		labelled := []string{}
		if err != nil || !sch.Typed() {
			why := "a free-text field"
			if err == nil && !sch.FreeText() {
				why = "more content than a typed result may carry"
			}
			d.label(parent, gate.LabelUntrusted, "the result of quarantine fork "+task.Fork+" has "+why)
			labelled = append(labelled, gate.LabelUntrusted)
		}
		// What a fork learned from private data is private in the parent
		// too, typed or not.
		if labels, err := d.worlds.Labels(task.Fork); err == nil {
			for _, l := range labels {
				if l == gate.LabelPrivate {
					d.label(parent, gate.LabelPrivate, "the result of fork "+task.Fork+", which held private data")
					labelled = append(labelled, gate.LabelPrivate)
				}
			}
		}
		if _, err := d.rec.Append("fork.result.fetch", parent, map[string]any{"fork": task.Fork, "labels": labelled}); err != nil {
			agentError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		out["result"] = task.Result
		out["labels_added"] = labelled
	case "failed":
		out["error"] = task.Error
	}
	agentJSON(w, http.StatusOK, out)
}

// agentForkDelete discards a fork the world asked for.
func (d *Daemon) agentForkDelete(w http.ResponseWriter, r *http.Request, parent string) {
	name := r.PathValue("name")
	task, ok := d.forks.get(name)
	if !ok || task.Parent != parent {
		agentError(w, http.StatusNotFound, "this world has no such fork", "")
		return
	}
	if err := d.discardWorld(name); err != nil {
		agentError(w, http.StatusConflict, err.Error(), "")
		return
	}
	agentJSON(w, http.StatusOK, map[string]any{"discarded": name})
}

// agentResult is how a quarantine fork hands in its result. The caller is
// the fork itself: the request arrived on the fork's own listener.
func (d *Daemon) agentResult(w http.ResponseWriter, r *http.Request, fork string) {
	data, err := io.ReadAll(io.LimitReader(r.Body, schema.MaxResult+1))
	if err != nil {
		agentError(w, http.StatusBadRequest, "the result could not be read", "")
		return
	}
	d.forks.mu.Lock()
	task, ok := d.forks.Forks[fork]
	if !ok {
		d.forks.mu.Unlock()
		agentError(w, http.StatusNotFound, "this world was not asked for a result", "")
		return
	}
	if task.Status != "running" {
		d.forks.mu.Unlock()
		agentError(w, http.StatusConflict, "the result of this fork is already "+task.Status, "")
		return
	}
	sch, err := schema.Parse(task.Schema)
	if err == nil {
		err = sch.Validate(data)
	}
	if err != nil {
		task.Attempts++
		failed := task.Attempts >= maxResultTries
		if failed {
			task.Status, task.Error = "failed", "the fork did not produce a result that fits the schema"
		}
		d.forks.saveLocked()
		d.forks.mu.Unlock()
		d.rec.Append("fork.result.rejected", fork, map[string]any{"attempt": int64(task.Attempts), "gave_up": failed})
		agentError(w, http.StatusUnprocessableEntity, "the result does not fit the schema: "+err.Error(),
			"Hand in JSON that fits the schema in /run/polod/task.json exactly: the named fields only, each of its type and within its bounds.")
		return
	}
	sum := sha256.Sum256(data)
	if _, err := d.rec.Append("fork.result", fork, map[string]any{
		"parent": task.Parent, "bytes": int64(len(data)), "sha256": hex.EncodeToString(sum[:]), "typed": sch.Typed(),
	}); err != nil {
		d.forks.mu.Unlock()
		agentError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	task.Status, task.Result = "done", json.RawMessage(data)
	d.forks.saveLocked()
	d.forks.mu.Unlock()
	agentJSON(w, http.StatusOK, map[string]any{"accepted": true, "next": "The result is with polod. This fork has done its work and will be stopped."})
	// The fork's work is done.
	go func() {
		time.Sleep(100 * time.Millisecond)
		d.worlds.Stop(fork)
	}()
}

// discardWorld discards a world and everything polod holds for it.
func (d *Daemon) discardWorld(name string) error {
	if err := d.worlds.Discard(name); err != nil {
		return err
	}
	d.gate.Forget(name)
	d.forks.forget(name)
	// What the world still had waiting to be sent is not sent.
	d.outbox.CancelWorld(name, "its world was discarded")
	if err := d.vault.UnbindWorld(name); err != nil {
		return err
	}
	return d.grants.ForgetWorld(name)
}

// startAgentIn runs the agent's own command in a fork, if the owner has set
// one for the world. It is filled in with the agent API's last pieces.
func (d *Daemon) startAgentIn(fork string) {}

// forkRunFiles are the files a fork with a task finds under /run.
func (d *Daemon) forkRunFiles(worldName string) map[string]world.RunFile {
	task, ok := d.forks.get(worldName)
	if !ok {
		return nil
	}
	data, _ := json.MarshalIndent(map[string]any{
		"task":   task.Task,
		"schema": task.Schema,
		"result": "POST http://" + world.GateHost + "/v1/result with JSON that fits the schema",
		"note":   "This world is a quarantine fork: it has no credentials and may only read.",
	}, "", "  ")
	return map[string]world.RunFile{"polod/task.json": {Content: string(data) + "\n", Mode: 0o644}}
}
