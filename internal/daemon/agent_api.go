package daemon

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"polo/internal/grants"
	"polo/internal/mcp"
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
	mux.HandleFunc("GET /v1/approvals", func(w http.ResponseWriter, r *http.Request) { d.agentApprovalList(w, r, worldName) })
	mux.HandleFunc("GET /v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) { d.agentApproval(w, r, worldName) })
	mux.HandleFunc("GET /v1/grants", func(w http.ResponseWriter, r *http.Request) { d.agentGrantList(w, r, worldName) })
	mux.HandleFunc("POST /v1/grants/{id}/delegate", func(w http.ResponseWriter, r *http.Request) { d.agentDelegate(w, r, worldName) })
	mux.HandleFunc("POST /v1/forks", func(w http.ResponseWriter, r *http.Request) { d.agentForkCreate(w, r, worldName) })
	mux.HandleFunc("GET /v1/forks", func(w http.ResponseWriter, r *http.Request) { d.agentForkList(w, r, worldName) })
	mux.HandleFunc("GET /v1/forks/{name}", func(w http.ResponseWriter, r *http.Request) { d.agentForkGet(w, r, worldName) })
	mux.HandleFunc("DELETE /v1/forks/{name}", func(w http.ResponseWriter, r *http.Request) { d.agentForkDelete(w, r, worldName) })
	mux.HandleFunc("POST /v1/result", func(w http.ResponseWriter, r *http.Request) { d.agentResult(w, r, worldName) })
	mux.HandleFunc("POST /v1/connectors/{name}/{action}", func(w http.ResponseWriter, r *http.Request) { d.agentConnectorCall(w, r, worldName) })
	mux.HandleFunc("GET /v1/outbox/{id}", func(w http.ResponseWriter, r *http.Request) { d.agentOutboxGet(w, r, worldName) })
	mux.HandleFunc("POST /v1/checkpoints", func(w http.ResponseWriter, r *http.Request) { d.agentCheckpoint(w, r, worldName) })
	mux.HandleFunc("POST /v1/reports", func(w http.ResponseWriter, r *http.Request) { d.agentReport(w, r, worldName) })
	// The same API in the shape of the Model Context Protocol; see
	// agent_mcp.go. The handler answers every method itself: the protocol
	// says what a GET or a DELETE on this path gets.
	mux.Handle("/mcp", d.agentMCP(worldName))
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
		// What the owner has been asked and has granted, for this world.
		"pending_approvals": d.agentApprovals(worldName),
		"grants":            d.agentGrants(worldName),
		"policy": map[string]any{
			"default": "deny",
			"rules":   pol.RulesFor(info.Policy),
			"trusted": pol.Trusted,
			"note":    "The first rule that matches a request decides it. A request that no rule matches is denied.",
		},
		"proxy": "http://" + world.GateHost + ":3128",
		// What else this API offers.
		"api": map[string]string{
			"call a connector":       "POST /v1/connectors/NAME/ACTION  {\"params\": {...}, \"body\": {...}, \"purpose\": \"...\"}",
			"state of a held action": "GET /v1/outbox/ID",
			"ask for a fork":         "POST /v1/forks  {\"task\": ..., \"schema\": {...}}",
			"fetch a fork's result":  "GET /v1/forks/NAME",
			"ask for a checkpoint":   "POST /v1/checkpoints  {\"note\": \"...\"}",
			"report to the owner":    "POST /v1/reports  {\"title\": \"...\", \"body\": \"...\"}",
			"approvals and grants":   "GET /v1/approvals, GET /v1/grants, POST /v1/grants/ID/delegate",
			"all of it through MCP":  "POST /mcp  (Model Context Protocol " + mcp.Revision + ", Streamable HTTP; one tool for each call above)",
		},
		// Services the owner has described as connectors. A call is decided
		// by the policy above, like any request to the same address.
		"connectors": d.agentConnectors(),
	})
}

// maxAgentBody bounds a request body on the agent API.
const maxAgentBody = 256 << 10

// agentRead decodes a bounded JSON body from a world. Unknown fields are
// refused: a world does not get to slip extra meaning into a request.
func agentRead(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxAgentBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body: "+err.Error(), "")
		return false
	}
	return true
}

// agentApprovalView is what a world may know about its own approvals: that
// they exist and how they were decided.
type agentApprovalView struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Method  string `json:"method"`
	URL     string `json:"url"`
	Purpose string `json:"purpose,omitempty"`
	Created string `json:"created"`
	Decided string `json:"decided,omitempty"`
	Next    string `json:"next"`
}

func approvalView(a grants.Approval) agentApprovalView {
	v := agentApprovalView{ID: a.ID, Status: a.Status, Method: a.Method, URL: a.URL, Purpose: a.Purpose, Created: a.Created, Decided: a.Decided}
	switch a.Status {
	case "pending":
		v.Next = "The owner has not decided yet. Wait and look again."
	case "approved":
		v.Next = "The owner approved. Send the same request again."
	default:
		v.Next = "The owner did not approve. Do not send the request again."
	}
	return v
}

// agentApprovals lists a world's own approvals: the pending ones and the
// most recently decided.
func (d *Daemon) agentApprovals(worldName string) []agentApprovalView {
	all := d.grants.Approvals(worldName, true)
	if len(all) > 50 {
		all = all[len(all)-50:]
	}
	out := make([]agentApprovalView, 0, len(all))
	for _, a := range all {
		out = append(out, approvalView(a))
	}
	return out
}

func (d *Daemon) agentApprovalList(w http.ResponseWriter, r *http.Request, worldName string) {
	agentJSON(w, http.StatusOK, map[string]any{"approvals": d.agentApprovals(worldName)})
}

func (d *Daemon) agentGrantList(w http.ResponseWriter, r *http.Request, worldName string) {
	agentJSON(w, http.StatusOK, map[string]any{"grants": d.agentGrants(worldName)})
}

func (d *Daemon) agentApproval(w http.ResponseWriter, r *http.Request, worldName string) {
	a, ok := d.grants.Approval(r.PathValue("id"))
	// An approval of another world does not exist, as far as this one is
	// concerned.
	if !ok || a.World != worldName {
		agentError(w, http.StatusNotFound, "no such approval", "")
		return
	}
	agentJSON(w, http.StatusOK, approvalView(a))
}

func (d *Daemon) agentGrants(worldName string) []grants.GrantView {
	return d.grants.Grants(worldName, false)
}

// agentDelegate lets a world pass one of its grants to one of its own forks,
// with a scope and expiry no wider than its own. This is the only thing the
// agent API can do with a grant, and it can only narrow.
func (d *Daemon) agentDelegate(w http.ResponseWriter, r *http.Request, worldName string) {
	var in struct {
		Fork  string `json:"fork"`
		Scope string `json:"scope"`
		Until string `json:"until"`
	}
	if !agentRead(w, r, &in) {
		return
	}
	fork, err := d.worlds.Get(in.Fork)
	if err != nil || fork.Parent != worldName {
		agentError(w, http.StatusForbidden, "a grant can only be delegated to a fork of this world", "")
		return
	}
	if fork.Kind == world.KindQuarantine {
		agentError(w, http.StatusForbidden, "a quarantine fork has a read-only policy and takes no grants", "")
		return
	}
	var until time.Time
	if in.Until != "" {
		if until, err = time.Parse(time.RFC3339, in.Until); err != nil {
			agentError(w, http.StatusBadRequest, "until must be an RFC 3339 time", "")
			return
		}
	}
	g, err := d.grants.Delegate(worldName, r.PathValue("id"), in.Fork, in.Scope, until)
	if err != nil {
		agentError(w, http.StatusForbidden, err.Error(), "A delegated grant may have the same or a narrower scope and the same or an earlier expiry.")
		return
	}
	agentJSON(w, http.StatusOK, map[string]any{"grant_id": g.ID, "world": g.World, "scope": g.Scope, "expires": g.Expires, "parent": g.Parent})
}
