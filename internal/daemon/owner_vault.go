package daemon

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"polo/internal/vault"
	"polo/internal/world"
)

func (d *Daemon) vaultRoutes() {
	d.mux.HandleFunc("PUT /v1/vault/secrets/{name}", handler(d.ownerVaultPut))
	d.mux.HandleFunc("GET /v1/vault/secrets", handler(d.ownerVaultList))
	d.mux.HandleFunc("DELETE /v1/vault/secrets/{name}", handler(d.ownerVaultDelete))
	d.mux.HandleFunc("POST /v1/vault/bind", handler(d.ownerVaultBind))
	d.mux.HandleFunc("POST /v1/vault/unbind", handler(d.ownerVaultUnbind))
}

// ownerVaultPut stores a secret. The value is the request body; it is never
// part of a URL, a command line or the record.
func (d *Daemon) ownerVaultPut(r *http.Request) (any, error) {
	name := r.PathValue("name")
	q := r.URL.Query()
	port := 0
	if s := q.Get("port"); s != "" {
		var err error
		if port, err = strconv.Atoi(s); err != nil {
			return nil, errBadRequest("bad port")
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil {
		return nil, errBadRequest("%v", err)
	}
	value := strings.TrimRight(string(raw), "\r\n")
	// Check before anything is written, so that a refused value leaves no
	// trace.
	if err := vault.CheckValue(value); err != nil {
		return nil, errBadRequest("%v", err)
	}
	secret, err := d.vault.Put(name, value, q.Get("host"), port, q.Get("header"))
	if err != nil {
		return nil, errBadRequest("%v", err)
	}
	if _, err := d.rec.Append("vault.put", "", map[string]any{
		"secret": secret.Name, "host": secret.Host, "port": int64(secret.Port), "header": secret.Header,
	}); err != nil {
		return nil, err
	}
	return secret, nil
}

func (d *Daemon) ownerVaultList(r *http.Request) (any, error) {
	return map[string]any{"secrets": d.vault.List(), "bindings": d.vault.Bindings()}, nil
}

func (d *Daemon) ownerVaultDelete(r *http.Request) (any, error) {
	name := r.PathValue("name")
	if err := d.vault.Delete(name); err != nil {
		return nil, errNotFound("%v", err)
	}
	_, err := d.rec.Append("vault.delete", "", map[string]any{"secret": name})
	return nil, err
}

type bindRequest struct {
	World  string `json:"world"`
	Secret string `json:"secret"`
}

// ownerVaultBind lets a world use a secret through a surrogate. A quarantine
// fork never gets one.
func (d *Daemon) ownerVaultBind(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	var in bindRequest
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	info, err := d.worlds.Get(in.World)
	if err != nil {
		return nil, worldErr(err)
	}
	if info.Kind == world.KindQuarantine {
		return nil, errConflict("world %s is a quarantine fork; a quarantine fork has no surrogates", in.World)
	}
	if _, err := d.vault.Bind(in.World, in.Secret); err != nil {
		return nil, errNotFound("%v", err)
	}
	if _, err := d.rec.Append("vault.bind", in.World, map[string]any{"secret": in.Secret}); err != nil {
		return nil, err
	}
	// The token itself is not returned: it reaches the world, not the owner's terminal.
	return map[string]any{"world": in.World, "secret": in.Secret, "env": vault.EnvName(in.Secret)}, nil
}

func (d *Daemon) ownerVaultUnbind(r *http.Request) (any, error) {
	var in bindRequest
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := d.vault.Unbind(in.World, in.Secret); err != nil {
		return nil, errNotFound("%v", err)
	}
	_, err := d.rec.Append("vault.unbind", in.World, map[string]any{"secret": in.Secret})
	return nil, err
}

// surrogatesFor returns the surrogates a world may hold. A quarantine fork
// holds none, whatever the bindings say.
func (d *Daemon) surrogatesFor(worldName string) []vault.Surrogate {
	if d.worlds == nil {
		return nil
	}
	info, err := d.worlds.Get(worldName)
	if err != nil || info.Kind == world.KindQuarantine {
		return nil
	}
	return d.vault.SurrogatesOf(worldName)
}

// worldEnv is the environment polod adds to commands in a world: its
// surrogate tokens. Real values never come near this function.
func (d *Daemon) worldEnv(worldName string) []string {
	var env []string
	for _, s := range d.surrogatesFor(worldName) {
		env = append(env, s.Env+"="+s.Token)
	}
	return env
}

// worldRunFiles are the files polod places under /run when a world starts.
func (d *Daemon) worldRunFiles(worldName string) map[string]world.RunFile {
	surrogates := d.surrogatesFor(worldName)
	if surrogates == nil {
		surrogates = []vault.Surrogate{}
	}
	data, _ := json.MarshalIndent(map[string]any{
		"note":    "These are surrogate tokens. Each works only from this world, towards its host, in its header. The gatekeeper puts the real value in.",
		"secrets": surrogates,
	}, "", "  ")
	files := map[string]world.RunFile{
		"polod/secrets.json": {Content: string(data) + "\n", Mode: 0o600},
	}
	for name, f := range d.forkRunFiles(worldName) {
		files[name] = f
	}
	return files
}

// maskTokens replaces surrogate tokens in text that is about to be recorded
// or shown.
func maskTokens(s string) string {
	return vault.TokenPattern.ReplaceAllString(s, "sgt_[redacted]")
}
