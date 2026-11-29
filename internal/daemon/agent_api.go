package daemon

import (
	"encoding/json"
	"net/http"

	"polo/internal/world"
)

// The agent API: what a world reaches at http://gate.polo.internal/.
//
// It is served on a listener that lives inside the world's network
// namespace, so the world is known from the listener and not from anything
// the caller says. Everything that arrives here is untrusted. The agent API
// can read what applies to its world and can ask; it cannot approve, resume,
// release, read a secret or touch the record.

func agentJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func agentError(w http.ResponseWriter, status int, msg, next string) {
	body := map[string]any{"error": msg}
	if next != "" {
		body["next"] = next
	}
	agentJSON(w, status, body)
}

// agentAPI returns the agent API of one world.
func (d *Daemon) agentAPI(worldName string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/rules", func(w http.ResponseWriter, r *http.Request) { d.agentRules(w, r, worldName) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		agentError(w, http.StatusNotFound, "no such endpoint in the agent API",
			"GET http://"+world.GateHost+"/v1/rules describes what this world may do.")
	})
	return mux
}

// agentRules tells the agent the rules that apply to its world.
func (d *Daemon) agentRules(w http.ResponseWriter, r *http.Request, worldName string) {
	info, ok := d.worldInfo(worldName)
	if !ok {
		agentError(w, http.StatusServiceUnavailable, "this world is not known", "")
		return
	}
	pol := d.currentPolicy()
	agentJSON(w, http.StatusOK, map[string]any{
		"world":  worldName,
		"kind":   info.Kind,
		"labels": info.Labels,
		"egress": d.gate.Egress(worldName),
		"policy": map[string]any{
			"default": "deny",
			"rules":   pol.RulesFor(info.Policy),
			"trusted": pol.Trusted,
			"note":    "The first rule that matches a request decides it. A request that no rule matches is denied.",
		},
		"proxy": "http://" + world.GateHost + ":3128",
	})
}
