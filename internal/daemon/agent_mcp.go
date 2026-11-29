package daemon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"polo/internal/gate"
	"polo/internal/mcp"
	"polo/internal/version"
	"polo/internal/world"
)

// The agent API as an MCP server: http://gate.polo.internal/mcp.
//
// This is a second shape for the same API, for agents that speak the Model
// Context Protocol. It adds no authority. Every tool is one call of the
// agent API, and a tool call is carried out by handing a request to the very
// handler that serves that call over plain HTTP: the same checks, the same
// decision by the gatekeeper, the same entries in the record. What the
// handler answers is the tool's result; an answer that is a refusal is a
// tool error, with the refusal as its text, so that a model reads why and
// what to do next.
//
// There is deliberately no tool here that the agent API has no call for. The
// world is still known from the listener the request arrived on, never from
// anything in the request.

// mcpTool is one tool: what a client is told about it and how a call is
// handed to the agent API.
type mcpTool struct {
	name        string
	title       string
	description string
	args        []mcp.Arg
	// readOnly is set for tools that change nothing, not even a label.
	readOnly bool
	run      func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs)
}

// mcpArgs are the arguments of a call, already checked against the tool's
// list: every string is a string, every object an object.
type mcpArgs map[string]json.RawMessage

func (a mcpArgs) str(name string) string {
	var s string
	json.Unmarshal(a[name], &s)
	return s
}

// object builds a JSON object from the arguments that were given, under the
// names the agent API uses: pairs of (name in the body, name of the argument).
func (a mcpArgs) object(pairs ...string) []byte {
	out := map[string]json.RawMessage{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if raw, ok := a[pairs[i+1]]; ok && string(bytes.TrimSpace(raw)) != "null" {
			out[pairs[i]] = raw
		}
	}
	data, _ := json.Marshal(out)
	return data
}

// inner is the request an agent API handler is given for a tool call: a
// body, and the values the HTTP API takes from the path. They are set
// directly; no path is built from an argument and none is parsed.
func inner(r *http.Request, method string, body []byte, pathValues ...string) *http.Request {
	req, _ := http.NewRequestWithContext(r.Context(), method, "/", bytes.NewReader(body))
	for i := 0; i+1 < len(pathValues); i += 2 {
		req.SetPathValue(pathValues[i], pathValues[i+1])
	}
	return req
}

const mcpGate = "http://" + world.GateHost

// mcpTools is the tool table. The order is the order tools/list gives.
var mcpTools = []mcpTool{
	{
		name: "rules", title: "The rules of this world", readOnly: true,
		description: "What this world may do: its policy rules in order, its labels, the state of its egress, its pending approvals and grants, and the connectors the owner has set up. Call this first. Same as GET " + mcpGate + "/v1/rules.",
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentRules(w, inner(r, http.MethodGet, nil), worldName)
		},
	},
	{
		name: "connector_call", title: "Call a connector",
		description: "Call an action of a connector. The gatekeeper decides the call by this world's policy, makes it with the real credentials, and returns the service's answer. An action that cannot be undone is not carried out at once: it is held, and the result names an outbox item to look at with outbox_status. A refusal says why and what to do next. Same as POST " + mcpGate + "/v1/connectors/NAME/ACTION.",
		args: []mcp.Arg{
			{Name: "connector", Type: "string", Required: true, MaxLen: 64, Description: "The connector's name, as listed by rules."},
			{Name: "action", Type: "string", Required: true, MaxLen: 64, Description: "The action's name, as listed by rules."},
			{Name: "params", Type: "object", Description: "Values for the placeholders in the action's path. Each is a string."},
			{Name: "body", Description: "The JSON body to send to the service, for actions that take one."},
			{Name: "purpose", Type: "string", MaxLen: 200, Description: "Why this call is made. The owner sees it when asked to approve."},
		},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentConnectorCall(w, inner(r, http.MethodPost, a.object("params", "params", "body", "body", "purpose", "purpose"),
				"name", a.str("connector"), "action", a.str("action")), worldName)
		},
	},
	{
		name: "outbox_status", title: "State of a held action",
		description: "The state of an action of this world that is held in the outbox, and once it was delivered, what the service answered. Same as GET " + mcpGate + "/v1/outbox/ID.",
		args:        []mcp.Arg{{Name: "id", Type: "string", Required: true, MaxLen: 128, Description: "The outbox item's id, from the result of connector_call."}},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentOutboxGet(w, inner(r, http.MethodGet, nil, "id", a.str("id")), worldName)
		},
	},
	{
		name: "fork_create", title: "Ask for a quarantine fork",
		description: "Ask for a disposable copy of this world to read something untrusted in. The fork has no secrets and a read-only policy, and its only word back is a result that fits the schema given here. A schema of typed, bounded fields (booleans, bounded integers, enums) keeps this world clean; a schema with free text labels it when the result is fetched. Same as POST " + mcpGate + "/v1/forks.",
		args: []mcp.Arg{
			{Name: "task", Required: true, Description: "The task for the agent in the fork: any JSON value. It is left for it at /run/polod/task.json."},
			{Name: "schema", Type: "object", Required: true, Description: "The result schema: an object schema whose every property has a type and a bound."},
		},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentForkCreate(w, inner(r, http.MethodPost, a.object("task", "task", "schema", "schema")), worldName)
		},
	},
	{
		name: "fork_list", title: "The forks this world asked for", readOnly: true,
		description: "The forks this world asked for and their state. Same as GET " + mcpGate + "/v1/forks.",
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentForkList(w, inner(r, http.MethodGet, nil), worldName)
		},
	},
	{
		name: "fork_result", title: "Fetch a fork's result",
		description: "Fetch the result a fork handed in. This is the moment the result enters this world: if it has free text, or the fork held private data, this world is labelled accordingly, and the result says so. Same as GET " + mcpGate + "/v1/forks/NAME.",
		args:        []mcp.Arg{{Name: "fork", Type: "string", Required: true, MaxLen: 64, Description: "The fork's name, from fork_create or fork_list."}},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentForkGet(w, inner(r, http.MethodGet, nil, "name", a.str("fork")), worldName)
		},
	},
	{
		name: "fork_discard", title: "Discard a fork",
		description: "Discard a fork this world asked for, with everything in it. Same as DELETE " + mcpGate + "/v1/forks/NAME.",
		args:        []mcp.Arg{{Name: "fork", Type: "string", Required: true, MaxLen: 64, Description: "The fork's name."}},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentForkDelete(w, inner(r, http.MethodDelete, nil, "name", a.str("fork")), worldName)
		},
	},
	{
		name: "result_submit", title: "Hand in this fork's result",
		description: "In a quarantine fork: hand in the result of the task. It must fit the schema in /run/polod/task.json exactly: the named fields only, each of its type and within its bounds. Same as POST " + mcpGate + "/v1/result.",
		args:        []mcp.Arg{{Name: "result", Required: true, Description: "The result: the JSON value that the schema describes."}},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentResult(w, inner(r, http.MethodPost, a["result"]), worldName)
		},
	},
	{
		name: "checkpoint", title: "Ask for a checkpoint",
		description: "Ask for a checkpoint of this world's files as they are now. The owner can roll the world back to it; nothing inside a world can. Same as POST " + mcpGate + "/v1/checkpoints.",
		args:        []mcp.Arg{{Name: "note", Type: "string", MaxLen: 200, Description: "A line to remember the checkpoint by."}},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentCheckpoint(w, inner(r, http.MethodPost, a.object("note", "note")), worldName)
		},
	},
	{
		name: "report", title: "Report to the owner",
		description: "Send a report to the owner. The owner sees which world it came from and what that world had read. A world cannot read reports back. Same as POST " + mcpGate + "/v1/reports.",
		args: []mcp.Arg{
			{Name: "title", Type: "string", Required: true, MaxLen: maxReportTitle, Description: "One line."},
			{Name: "body", Type: "string", MaxLen: maxReportBody, Description: "The report."},
		},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentReport(w, inner(r, http.MethodPost, a.object("title", "title", "body", "body")), worldName)
		},
	},
	{
		name: "approvals", title: "This world's approvals", readOnly: true,
		description: "The requests of this world that the owner was asked to approve, and how each was decided. Only the owner can decide one. Same as GET " + mcpGate + "/v1/approvals.",
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentApprovalList(w, inner(r, http.MethodGet, nil), worldName)
		},
	},
	{
		name: "approval_status", title: "State of one approval", readOnly: true,
		description: "Whether the owner has decided one of this world's approvals, and what to do next. Same as GET " + mcpGate + "/v1/approvals/ID.",
		args:        []mcp.Arg{{Name: "id", Type: "string", Required: true, MaxLen: 128, Description: "The approval's id, from a refusal that asked the owner."}},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentApproval(w, inner(r, http.MethodGet, nil, "id", a.str("id")), worldName)
		},
	},
	{
		name: "grants", title: "This world's grants", readOnly: true,
		description: "The grants the owner has given this world: what each covers and until when. Same as GET " + mcpGate + "/v1/grants.",
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentGrantList(w, inner(r, http.MethodGet, nil), worldName)
		},
	},
	{
		name: "grant_delegate", title: "Pass a grant to a fork",
		description: "Pass one of this world's grants to one of its own forks, with the same or a narrower scope and the same or an earlier expiry. A grant can only be narrowed, and never passed to a quarantine fork. Same as POST " + mcpGate + "/v1/grants/ID/delegate.",
		args: []mcp.Arg{
			{Name: "grant", Type: "string", Required: true, MaxLen: 128, Description: "The grant's id, from grants."},
			{Name: "fork", Type: "string", Required: true, MaxLen: 64, Description: "The fork to pass it to."},
			{Name: "scope", Type: "string", Required: true, MaxLen: 32, Description: "once, task, until or standing; no wider than the grant's own."},
			{Name: "until", Type: "string", MaxLen: 64, Description: "For the scope until: an RFC 3339 time, no later than the grant's own."},
		},
		run: func(d *Daemon, w http.ResponseWriter, r *http.Request, worldName string, a mcpArgs) {
			d.agentDelegate(w, inner(r, http.MethodPost, a.object("fork", "fork", "scope", "scope", "until", "until"), "id", a.str("grant")), worldName)
		},
	},
}

// mcpToolList is what tools/list gives, built once from the table.
var mcpToolList, mcpToolByName = func() ([]mcp.Tool, map[string]*mcpTool) {
	list := make([]mcp.Tool, 0, len(mcpTools))
	byName := map[string]*mcpTool{}
	for i := range mcpTools {
		t := &mcpTools[i]
		tool := mcp.Tool{Name: t.name, Title: t.title, Description: t.description, InputSchema: mcp.Schema(t.args)}
		if t.readOnly {
			tool.Annotations = map[string]any{"readOnlyHint": true}
		}
		list = append(list, tool)
		byName[t.name] = t
	}
	return list, byName
}()

const mcpInstructions = "These tools are the agent API of the world this client runs in. What the world may do is decided by the gatekeeper's policy: call rules first to read it. " +
	"Each tool is one call of that API, named in its description, and its result is that call's answer. A tool error is a refusal: it says why and, in its next field, what to do. " +
	"Where a next field names an HTTP call, the tool whose description names the same call does the same thing. " +
	"Nothing here can approve a request, lift a pause, release a held action or roll the world back; those are the owner's to do."

// captured takes what an agent API handler writes.
type captured struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *captured) Header() http.Header { return c.header }

func (c *captured) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *captured) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

// toolRefusal is a tool error in the shape of the agent API's own errors.
func toolRefusal(msg, next string) mcp.CallResult {
	body := map[string]any{"error": msg}
	if next != "" {
		body["next"] = next
	}
	data, _ := json.MarshalIndent(body, "", "  ")
	return mcp.TextResult(string(data), true)
}

// agentMCP is the MCP endpoint of one world.
func (d *Daemon) agentMCP(worldName string) http.Handler {
	return &mcp.Server{
		Name:         "polod",
		Version:      version.String(),
		Instructions: mcpInstructions,
		// The endpoint's own origin, and no other.
		Origins: []string{mcpGate},
		Tools:   mcpToolList,
		// A connector call may carry a body as large as the gatekeeper lets
		// a world send out; the rest is room for the request around it.
		MaxBody: gate.MaxBody + 1<<20,
		Fresh:   5 * time.Minute,
		Call: func(r *http.Request, name string, arguments map[string]json.RawMessage) (mcp.CallResult, error) {
			tool := mcpToolByName[name]
			// How fast a world may call tools is bounded, per world.
			if !d.mcpLimits.allow(worldName) {
				return toolRefusal("too many tool calls: this world is making them faster than it may",
					"Wait a second and call again. Calls are counted for this world only."), nil
			}
			if wrong := mcp.Check(name, tool.args, arguments); wrong != "" {
				return toolRefusal(wrong, "tools/list describes the arguments of every tool."), nil
			}
			out := &captured{header: http.Header{}}
			tool.run(d, out, r, worldName, mcpArgs(arguments))
			if out.status == 0 {
				out.status = http.StatusOK
			}
			return mcp.TextResult(out.body.String(), out.status < 200 || out.status > 299), nil
		},
	}
}

// --- how fast a world may call tools ----------------------------------------

const (
	// mcpBurst is how many tool calls a world may make at once, and
	// mcpPerSecond how many more it earns each second.
	mcpBurst     = 100
	mcpPerSecond = 20
)

type mcpBucket struct {
	tokens float64
	last   time.Time
}

// mcpLimiter counts tool calls per world.
type mcpLimiter struct {
	mu     sync.Mutex
	worlds map[string]*mcpBucket
}

func (l *mcpLimiter) allow(worldName string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.worlds[worldName]
	if b == nil {
		if l.worlds == nil {
			l.worlds = map[string]*mcpBucket{}
		}
		b = &mcpBucket{tokens: mcpBurst, last: now}
		l.worlds[worldName] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * mcpPerSecond
	if b.tokens > mcpBurst {
		b.tokens = mcpBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// forget drops what is kept about a world that no longer exists.
func (l *mcpLimiter) forget(worldName string) {
	l.mu.Lock()
	delete(l.worlds, worldName)
	l.mu.Unlock()
}
