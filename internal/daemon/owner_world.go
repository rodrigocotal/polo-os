package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"polo/internal/gate"
	"polo/internal/world"
)

func (d *Daemon) worldRoutes() {
	d.mux.HandleFunc("POST /v1/worlds", handler(d.ownerWorldCreate))
	d.mux.HandleFunc("GET /v1/worlds", handler(d.ownerWorldList))
	d.mux.HandleFunc("GET /v1/worlds/{name}", handler(d.ownerWorldShow))
	d.mux.HandleFunc("DELETE /v1/worlds/{name}", handler(d.ownerWorldDiscard))
	d.mux.HandleFunc("POST /v1/worlds/{name}/start", handler(d.ownerWorldStart))
	d.mux.HandleFunc("POST /v1/worlds/{name}/stop", handler(d.ownerWorldStop))
	d.mux.HandleFunc("POST /v1/worlds/{name}/exec", d.ownerWorldExec)
	d.mux.HandleFunc("POST /v1/worlds/{name}/checkpoint", handler(d.ownerWorldCheckpoint))
	d.mux.HandleFunc("POST /v1/worlds/{name}/rollback", handler(d.ownerWorldRollback))
	d.mux.HandleFunc("POST /v1/worlds/{name}/fork", handler(d.ownerWorldFork))
	d.mux.HandleFunc("GET /v1/worlds/{name}/diff", handler(d.ownerWorldDiff))
	d.mux.HandleFunc("POST /v1/worlds/{name}/merge", handler(d.ownerWorldMerge))
	d.mux.HandleFunc("GET /v1/worlds/{name}/hash", handler(d.ownerWorldHash))
	d.mux.HandleFunc("PUT /v1/worlds/{name}/files", handler(d.ownerWorldPut))
}

// maxPutFile bounds a file the owner copies into a world.
const maxPutFile = 512 << 20

// ownerWorldPut copies a file from the owner into a world.
func (d *Daemon) ownerWorldPut(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	dest := r.URL.Query().Get("path")
	if !strings.HasPrefix(dest, "/") {
		return nil, errBadRequest("path must be absolute")
	}
	mode := uint64(0o644)
	if s := r.URL.Query().Get("mode"); s != "" {
		var err error
		if mode, err = strconv.ParseUint(s, 8, 32); err != nil || mode > 0o777 {
			return nil, errBadRequest("mode must be octal permission bits")
		}
	}
	sum, size, err := d.worlds.PutFile(r.PathValue("name"), dest, http.MaxBytesReader(nil, r.Body, maxPutFile), fs.FileMode(mode))
	if err != nil {
		return nil, worldErr(err)
	}
	return map[string]any{"path": dest, "size": size, "sha256": sum}, nil
}

// worldErr gives world errors their HTTP status.
func worldErr(err error) error {
	if err == nil {
		return nil
	}
	var conflict *world.ConflictError
	switch {
	case errors.Is(err, world.ErrNotFound):
		return errNotFound("%v", err)
	case errors.As(err, &conflict):
		return &apiError{status: http.StatusConflict, msg: err.Error(), detail: map[string]any{"conflicts": conflict.Paths}}
	}
	var ae *apiError
	if errors.As(err, &ae) {
		return err
	}
	return errStatus(http.StatusUnprocessableEntity, "%v", err)
}

func (d *Daemon) needWorlds() error {
	if d.worlds == nil {
		return errStatus(http.StatusServiceUnavailable, "worlds are unavailable: %s", d.worldsWhy)
	}
	return nil
}

func (d *Daemon) ownerWorldCreate(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	info, err := d.worlds.Create(in.Name)
	return info, worldErr(err)
}

func (d *Daemon) ownerWorldList(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	return map[string]any{"worlds": d.worlds.List()}, nil
}

// worldView is a world as the owner sees it: what the manager knows plus the
// state of its egress.
type worldView struct {
	world.Info
	Egress gate.EgressState `json:"egress"`
}

func (d *Daemon) ownerWorldShow(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	info, err := d.worlds.Get(r.PathValue("name"))
	if err != nil {
		return nil, worldErr(err)
	}
	return worldView{Info: info, Egress: d.gate.Egress(info.Name)}, nil
}

func (d *Daemon) ownerWorldDiscard(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	if err := d.discardWorld(r.PathValue("name")); err != nil {
		return nil, worldErr(err)
	}
	return nil, nil
}

func (d *Daemon) ownerWorldStart(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if err := d.worlds.Start(name); err != nil {
		return nil, worldErr(err)
	}
	info, err := d.worlds.Get(name)
	return info, worldErr(err)
}

func (d *Daemon) ownerWorldStop(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	return nil, worldErr(d.worlds.Stop(r.PathValue("name")))
}

func (d *Daemon) ownerWorldCheckpoint(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	var in struct {
		Note string `json:"note"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	cp, err := d.worlds.Checkpoint(r.PathValue("name"), in.Note, "owner")
	return cp, worldErr(err)
}

func (d *Daemon) ownerWorldRollback(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	var in struct {
		Checkpoint string `json:"checkpoint"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	// The outside half of the rollback runs while the world is stopped and
	// its files are back: what is held is cancelled, what has an inverse is
	// undone, and the grants given since the checkpoint end.
	var effects effectGroups
	var ended []string
	res, err := d.worlds.Rollback(name, in.Checkpoint, func(cp world.Checkpoint) (map[string]any, error) {
		effects = d.undoEffects(name, cp.RecordSeq)
		var err error
		if ended, err = d.grants.EndSince(name, cp.RecordSeq, "the world was rolled back to "+cp.ID); err != nil {
			return nil, err
		}
		return map[string]any{
			"effects_undone":        effectIDs(effects.Undone),
			"effects_needing_owner": effectIDs(effects.NeedsOwner),
			"effects_final":         effectIDs(effects.CannotBeUndone),
			"effects_cancelled":     effectIDs(effects.CancelledWhileHeld),
			"grants_ended":          ended,
		}, nil
	})
	if err != nil {
		return nil, worldErr(err)
	}
	return rollbackView{RollbackResult: res, Effects: effects, GrantsEnded: ended}, nil
}

// rollbackView is what a rollback tells the owner: what happened to the
// files, and what happened to the effects outside.
type rollbackView struct {
	world.RollbackResult
	Effects effectGroups `json:"effects"`
	// GrantsEnded are the grants given after the checkpoint. They are
	// revoked: what was granted in the undone stretch does not carry over.
	GrantsEnded []string `json:"grants_ended"`
}

func (d *Daemon) ownerWorldFork(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	var in struct {
		Name       string `json:"name"`
		Checkpoint string `json:"checkpoint"`
		Quarantine bool   `json:"quarantine"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	kind := world.KindFork
	if in.Quarantine {
		kind = world.KindQuarantine
	}
	info, err := d.worlds.Fork(r.PathValue("name"), in.Name, in.Checkpoint, kind, "")
	if err != nil {
		return nil, worldErr(err)
	}
	return map[string]any{"name": info.Name, "parent": info.Parent, "checkpoint": info.ForkPoint, "kind": info.Kind, "labels": info.Labels}, nil
}

func (d *Daemon) ownerWorldDiff(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	changes, err := d.worlds.Diff(r.PathValue("name"))
	if err != nil {
		return nil, worldErr(err)
	}
	if changes == nil {
		changes = []world.Change{}
	}
	return map[string]any{"changes": changes}, nil
}

func (d *Daemon) ownerWorldMerge(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	res, err := d.worlds.Merge(r.PathValue("name"))
	if err != nil {
		return nil, worldErr(err)
	}
	return res, nil
}

func (d *Daemon) ownerWorldHash(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	hash, entries, err := d.worlds.TreeHash(r.PathValue("name"))
	if err != nil {
		return nil, worldErr(err)
	}
	return map[string]any{"tree_hash": hash, "entries": entries}, nil
}

// execFrame is one line of the stream an exec request answers with.
type execFrame struct {
	Stream string `json:"stream,omitempty"` // "stdout" or "stderr"
	Data   []byte `json:"data,omitempty"`

	Done     bool   `json:"done,omitempty"`
	ExitCode int    `json:"exit_code"`
	Signal   string `json:"signal,omitempty"`
	Killed   bool   `json:"killed,omitempty"`
	Error    string `json:"error,omitempty"`
}

type frameWriter struct {
	mu     *sync.Mutex
	enc    *json.Encoder
	flush  func()
	stream string
}

func (f *frameWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enc.Encode(execFrame{Stream: f.stream, Data: p}); err != nil {
		return 0, err
	}
	f.flush()
	return len(p), nil
}

// ownerWorldExec runs a command in a world on the owner's behalf and streams
// its output back as JSON lines.
func (d *Daemon) ownerWorldExec(w http.ResponseWriter, r *http.Request) {
	if err := d.needWorlds(); err != nil {
		writeError(w, err)
		return
	}
	name := r.PathValue("name")
	var in struct {
		Argv    []string `json:"argv"`
		Env     []string `json:"env"`
		Dir     string   `json:"dir"`
		Stdin   []byte   `json:"stdin"`
		Timeout float64  `json:"timeout_seconds"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, err)
		return
	}
	if len(in.Argv) == 0 {
		writeError(w, errBadRequest("no command"))
		return
	}
	if info, err := d.worlds.Get(name); err != nil {
		writeError(w, worldErr(err))
		return
	} else if !info.Running {
		writeError(w, errConflict("world %s is not running", name))
		return
	}
	// The command is recorded as the owner typed it, except that surrogate
	// tokens are left out: the record names secrets, it does not hold tokens.
	shown := maskTokens(strings.Join(in.Argv, " "))
	if len(shown) > 300 {
		shown = shown[:300] + "…"
	}
	if _, err := d.rec.Append("world.exec", name, map[string]any{"by": "owner", "command": shown}); err != nil {
		writeError(w, err)
		return
	}

	ctx := r.Context()
	if in.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(in.Timeout*float64(time.Second)))
		defer cancel()
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	var mu sync.Mutex
	enc := json.NewEncoder(w)
	flush := func() { rc.Flush() }
	flush()

	res, err := d.worlds.Exec(ctx, name, world.ExecRequest{
		Argv:   in.Argv,
		Env:    in.Env,
		Dir:    in.Dir,
		Stdin:  bytes.NewReader(in.Stdin),
		Stdout: &frameWriter{&mu, enc, flush, "stdout"},
		Stderr: &frameWriter{&mu, enc, flush, "stderr"},
	})
	mu.Lock()
	defer mu.Unlock()
	final := execFrame{Done: true, ExitCode: res.Code, Killed: res.Killed}
	if res.Signal != 0 {
		final.Signal = syscall.Signal(res.Signal).String()
	}
	if err != nil {
		final.Error = err.Error()
		final.ExitCode = -1
	}
	enc.Encode(final)
	flush()
}
