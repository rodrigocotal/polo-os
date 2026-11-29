package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"polo/internal/world"
)

// The last pieces of the agent API: asking for a checkpoint, sending a
// report to the owner, and the agent's own command, which polod starts in a
// fork the agent asked for.

// --- asking for a checkpoint ---------------------------------------------

// maxAgentCheckpoints is how many of a world's checkpoints may have been
// asked for by its agent. The rest of the world's allowance stays the
// owner's: an agent must not be able to leave the owner unable to
// checkpoint.
const maxAgentCheckpoints = 16

// agentCheckpoint is "ask for a checkpoint". The agent can ask; going back
// to a checkpoint is the owner's decision alone.
func (d *Daemon) agentCheckpoint(w http.ResponseWriter, r *http.Request, worldName string) {
	var in struct {
		Note string `json:"note"`
	}
	if !agentRead(w, r, &in) {
		return
	}
	if len(in.Note) > 200 {
		agentError(w, http.StatusBadRequest, "the note is longer than 200 bytes", "")
		return
	}
	info, err := d.worlds.Get(worldName)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "this world is not known", "")
		return
	}
	if info.Kind == world.KindQuarantine {
		agentError(w, http.StatusForbidden, "a quarantine fork reads and reports a result; it has no checkpoints", "")
		return
	}
	byAgent := 0
	for _, cp := range info.Checkpoints {
		if cp.By == "agent" {
			byAgent++
		}
	}
	if byAgent >= maxAgentCheckpoints {
		agentError(w, http.StatusTooManyRequests, fmt.Sprintf("this world already has %d checkpoints that its agent asked for", byAgent),
			"The earlier checkpoints are still there. More are for the owner to make; say so in a report if one is needed.")
		return
	}
	cp, err := d.worlds.Checkpoint(worldName, cleanLine(in.Note, 200), "agent")
	if err != nil {
		agentError(w, http.StatusConflict, err.Error(), "")
		return
	}
	agentJSON(w, http.StatusOK, map[string]any{
		"checkpoint": cp.ID, "tree_hash": cp.TreeHash, "labels": cp.Labels,
		"next": "The owner can roll this world back to " + cp.ID + ". Nothing inside a world can.",
	})
}

// cleanLine makes one line of text from a world fit to store: no control
// characters, bounded length.
func cleanLine(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > max {
		s = s[:max]
	}
	return strings.TrimSpace(s)
}

// --- reports to the owner --------------------------------------------------

// Report is something an agent told the owner. It is text from a world: the
// owner's tool shows where it came from and what that world had read, and
// makes it safe for a terminal.
type Report struct {
	ID    string `json:"id"`
	Time  string `json:"time"`
	World string `json:"world"`
	// Labels are the world's taint labels when it sent the report.
	Labels []string `json:"labels"`
	Title  string   `json:"title"`
	Body   string   `json:"body"`
}

const (
	maxReportTitle = 200
	maxReportBody  = 16 << 10
	maxReports     = 500
	// A world may send this many reports before the owner has to look.
	maxReportsPerWorld = 100
)

type reportStore struct {
	mu      sync.Mutex
	path    string
	Next    int      `json:"next"`
	Reports []Report `json:"reports"`
}

func loadReports(path string) (*reportStore, error) {
	s := &reportStore{path: path}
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

func (s *reportStore) list(worldName string) []Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Report{}
	for _, r := range s.Reports {
		if worldName == "" || r.World == worldName {
			out = append(out, r)
		}
	}
	return out
}

// agentReport is "send a report to the owner".
func (d *Daemon) agentReport(w http.ResponseWriter, r *http.Request, worldName string) {
	var in struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if !agentRead(w, r, &in) {
		return
	}
	info, err := d.worlds.Get(worldName)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "this world is not known", "")
		return
	}
	if info.Kind == world.KindQuarantine {
		// A quarantine fork is expected to be turned. Its only word to
		// anyone is its result, checked against its parent's schema.
		agentError(w, http.StatusForbidden, "a quarantine fork cannot send reports to the owner", "Hand in the result with POST http://"+world.GateHost+"/v1/result.")
		return
	}
	title := cleanLine(in.Title, maxReportTitle+1)
	if title == "" || len(title) > maxReportTitle || len(in.Body) > maxReportBody {
		agentError(w, http.StatusBadRequest, fmt.Sprintf("a report needs a title of at most %d bytes and a body of at most %d", maxReportTitle, maxReportBody), "")
		return
	}
	// A surrogate token is of no use to the owner and does not belong in
	// what polod stores.
	body := maskTokens(strings.ToValidUTF8(in.Body, "?"))
	title = maskTokens(title)

	d.reports.mu.Lock()
	defer d.reports.mu.Unlock()
	mine := 0
	for _, rep := range d.reports.Reports {
		if rep.World == worldName {
			mine++
		}
	}
	if mine >= maxReportsPerWorld {
		agentError(w, http.StatusTooManyRequests, "this world has sent as many reports as are kept", "")
		return
	}
	d.reports.Next++
	rep := Report{
		ID: fmt.Sprintf("rp-%d", d.reports.Next), Time: time.Now().UTC().Format(time.RFC3339),
		World: worldName, Labels: append([]string{}, info.Labels...), Title: title, Body: body,
	}
	// The record notes that a report was made, not what it says: its text
	// is a world's and stays out of the record.
	if _, err := d.rec.Append("agent.report", worldName, map[string]any{
		"report": rep.ID, "labels": rep.Labels, "title_bytes": int64(len(title)), "body_bytes": int64(len(body)),
	}); err != nil {
		d.reports.Next--
		agentError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	d.reports.Reports = append(d.reports.Reports, rep)
	if len(d.reports.Reports) > maxReports {
		d.reports.Reports = d.reports.Reports[len(d.reports.Reports)-maxReports:]
	}
	if data, err := json.MarshalIndent(d.reports, "", "  "); err == nil {
		writeFileAtomic(d.reports.path, append(data, '\n'), 0o600)
	}
	agentJSON(w, http.StatusOK, map[string]any{"report": rep.ID, "next": "The owner will see this report. A world cannot read reports back."})
}

// --- the agent's own command -------------------------------------------------

// agentStore holds, for each world, the command that is its agent. The owner
// sets it. polod runs it in the forks the world's agent asks for.
type agentStore struct {
	mu       sync.Mutex
	path     string
	Commands map[string][]string `json:"commands"`
}

func loadAgents(path string) (*agentStore, error) {
	s := &agentStore{path: path, Commands: map[string][]string{}}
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
	if s.Commands == nil {
		s.Commands = map[string][]string{}
	}
	return s, nil
}

func (s *agentStore) get(worldName string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.Commands[worldName]...)
}

func (s *agentStore) set(worldName string, argv []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(argv) == 0 {
		delete(s.Commands, worldName)
	} else {
		s.Commands[worldName] = argv
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, append(data, '\n'), 0o600)
}

func (d *Daemon) agentRoutes() {
	d.mux.HandleFunc("GET /v1/worlds/{name}/agent", handler(func(r *http.Request) (any, error) {
		return map[string]any{"world": r.PathValue("name"), "argv": d.agents.get(r.PathValue("name"))}, nil
	}))
	d.mux.HandleFunc("PUT /v1/worlds/{name}/agent", handler(func(r *http.Request) (any, error) {
		if err := d.needWorlds(); err != nil {
			return nil, err
		}
		var in struct {
			Argv []string `json:"argv"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		name := r.PathValue("name")
		if !d.worlds.Exists(name) {
			return nil, errNotFound("no world %s", name)
		}
		if len(in.Argv) > 64 {
			return nil, errBadRequest("the command has too many arguments")
		}
		if err := d.agents.set(name, in.Argv); err != nil {
			return nil, err
		}
		_, err := d.rec.Append("agent.command", name, map[string]any{"command": clipText(strings.Join(in.Argv, " "), 300)})
		return map[string]any{"world": name, "argv": in.Argv}, err
	}))
	d.mux.HandleFunc("GET /v1/reports", handler(func(r *http.Request) (any, error) {
		return map[string]any{"reports": d.reports.list(r.URL.Query().Get("world"))}, nil
	}))
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// agentRunLimit is how long the agent's command may run in a fork.
const agentRunLimit = 10 * time.Minute

// startAgentIn runs the agent's command in a fork that the agent of the
// fork's parent asked for. The command is the parent's, as the owner set
// it; without one the fork just waits for whoever drives it.
//
// What the command prints is dropped. A quarantine fork's only word is its
// result.
func (d *Daemon) startAgentIn(fork string) {
	task, ok := d.forks.get(fork)
	if !ok {
		return
	}
	argv := d.agents.get(task.Parent)
	if len(argv) == 0 {
		return
	}
	if _, err := d.rec.Append("agent.start", fork, map[string]any{"parent": task.Parent, "command": clipText(strings.Join(argv, " "), 300)}); err != nil {
		d.log.Printf("record: %v", err)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), agentRunLimit)
		defer cancel()
		res, err := d.worlds.Exec(ctx, fork, world.ExecRequest{Argv: argv})
		payload := map[string]any{"exit_code": int64(res.Code), "killed": res.Killed}
		if err != nil {
			payload["error"] = clipText(err.Error(), 200)
		}
		if _, err := d.rec.Append("agent.exit", fork, payload); err != nil {
			d.log.Printf("record: %v", err)
		}
		// An agent that ended without handing in a result has failed its
		// task. The parent is told, rather than left waiting.
		d.forks.mu.Lock()
		if t, ok := d.forks.Forks[fork]; ok && t.Status == "running" {
			t.Status, t.Error = "failed", "the agent in the fork ended without handing in a result"
			d.forks.saveLocked()
		}
		d.forks.mu.Unlock()
		d.worlds.Stop(fork)
	}()
}
