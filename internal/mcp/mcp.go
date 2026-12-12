// Package mcp is a small server for the Model Context Protocol, revision
// 2026-07-28, over the protocol's Streamable HTTP transport. It serves one
// thing: a fixed set of tools.
//
// What this revision of the protocol is, and what the code below follows:
//
//   - There is no handshake and no session. Every request says which
//     revision it speaks and what its client can do, in the "_meta" member
//     of its parameters. A request without that is malformed.
//   - Over HTTP every message is one POST with one JSON-RPC request or
//     notification in it, answered here with one JSON object. The protocol
//     version, the method and, for a tool call, the tool's name are repeated
//     in HTTP headers, and a request whose headers and body disagree is
//     refused: nothing between the client and here can be told one thing
//     while this server is told another.
//   - Every result says what kind of result it is ("resultType") and which
//     server made it. The results of server/discover and tools/list also
//     say how long they stay fresh.
//   - A problem with the request is a JSON-RPC error with the HTTP status
//     the specification names. A problem with a tool's arguments, or
//     anything the tool itself refuses, is a result with "isError": the
//     model on the other side is meant to read it and try again.
//
// The package knows nothing of PoloOS. Everything that reaches it comes
// from a world and is untrusted: bodies are bounded, and nothing is carried
// out for a message that is not a well-formed request.
package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Revision is the protocol revision this server speaks. It speaks no other.
const Revision = "2026-07-28"

// JSON-RPC and MCP error codes.
const (
	CodeParseError         = -32700
	CodeInvalidRequest     = -32600
	CodeMethodNotFound     = -32601
	CodeInvalidParams      = -32602
	CodeInternalError      = -32603
	CodeHeaderMismatch     = -32020
	CodeUnsupportedVersion = -32022
)

// Keys of "_meta" that the protocol reserves.
const (
	metaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	metaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo         = "io.modelcontextprotocol/serverInfo"
)

// Tool is a tool as tools/list describes it.
type Tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

// Content is one block of a tool's result. This server only sends text.
type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallResult is the result of a tool call.
type CallResult struct {
	Content []Content `json:"content"`
	// Structured is the result as a JSON value, when it is one.
	Structured json.RawMessage `json:"structuredContent,omitempty"`
	// IsError says that the tool did not do what was asked. Content says why.
	IsError bool `json:"isError"`
}

// TextResult is a result that is one piece of text. If the text is JSON it
// is given as structured content too.
func TextResult(text string, isError bool) CallResult {
	res := CallResult{Content: []Content{{Type: "text", Text: text}}, IsError: isError}
	if trimmed := strings.TrimSpace(text); json.Valid([]byte(trimmed)) && trimmed != "" {
		res.Structured = json.RawMessage(trimmed)
	}
	return res
}

// Server serves a fixed set of tools. The fields are set once, before use.
type Server struct {
	// Name and Version identify the server software in every result.
	Name    string
	Version string
	// Instructions is guidance for a model on how to use the tools.
	Instructions string
	// Origins are the values of an Origin header that are acceptable. A
	// request without the header is accepted; one with any other value is
	// refused, which is what keeps a web page from driving this server.
	Origins []string
	// Tools are listed in this order.
	Tools []Tool
	// Call runs the tool with that name; the name is one of Tools. The
	// arguments are the members of the "arguments" object, not yet checked.
	// An error is a failure of the server, not of the tool.
	Call func(r *http.Request, name string, arguments map[string]json.RawMessage) (CallResult, error)
	// MaxBody bounds a request body.
	MaxBody int64
	// Fresh is how long the answers to server/discover and tools/list may be
	// reused by a client.
	Fresh time.Duration
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// httpStatus is the HTTP status that goes with a JSON-RPC error code.
func httpStatus(code int) int {
	switch code {
	case CodeMethodNotFound:
		return http.StatusNotFound
	case CodeInternalError:
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// fail answers with a JSON-RPC error. id is nil when the request's id could
// not be read.
func fail(w http.ResponseWriter, status int, id json.RawMessage, code int, data any, format string, args ...any) {
	reply := map[string]any{"jsonrpc": "2.0", "error": rpcError{Code: code, Message: fmt.Sprintf(format, args...), Data: data}}
	if id != nil {
		reply["id"] = id
	}
	if status == 0 {
		status = httpStatus(code)
	}
	writeJSON(w, status, reply)
}

// validID reports whether raw is a JSON-RPC id this protocol allows: a
// string or an integer, and not null.
func validID(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return false
	}
	if s[0] == '"' {
		var str string
		return json.Unmarshal(raw, &str) == nil
	}
	if s[0] == '-' {
		s = s[1:]
	}
	if s == "" || len(s) > 19 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// oneHeader returns the single value of a header. ok is false when the
// header is absent, empty or given more than once.
func oneHeader(r *http.Request, name string) (value string, ok bool) {
	values := r.Header.Values(name)
	if len(values) != 1 || values[0] == "" {
		return "", false
	}
	return values[0], true
}

// decodeHeader undoes the encoding the protocol defines for header values
// that are not plain ASCII: Base64 between "=?base64?" and "?=".
func decodeHeader(v string) (string, bool) {
	const prefix, suffix = "=?base64?", "?="
	if !strings.HasPrefix(v, prefix) || !strings.HasSuffix(v, suffix) || len(v) < len(prefix)+len(suffix) {
		return v, true
	}
	data, err := base64.StdEncoding.DecodeString(v[len(prefix) : len(v)-len(suffix)])
	if err != nil {
		return "", false
	}
	return string(data), true
}

// legacyHint is added to errors a client of an earlier revision may be
// reading: it has no other way to learn what to speak.
func legacyHint(method string) string {
	if method == "initialize" {
		return " This server speaks MCP revision " + Revision + " only. That revision has no initialize handshake: every request names the revision in the MCP-Protocol-Version header and in _meta."
	}
	return ""
}

func (s *Server) originOK(origin string) bool {
	for _, o := range s.Origins {
		if origin == o {
			return true
		}
	}
	return false
}

// ServeHTTP serves the MCP endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A request that a browser sends on behalf of a page from somewhere
	// else carries that page's origin.
	if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || !s.originOK(origins[0])) {
		fail(w, http.StatusForbidden, nil, CodeInvalidRequest, nil, "this origin may not use this server")
		return
	}
	// One endpoint, POST only: this revision has no stream to open with GET
	// and no session to end with DELETE.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, nil, "the MCP endpoint takes POST only")
		return
	}
	max := s.MaxBody
	if max <= 0 {
		max = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		fail(w, http.StatusBadRequest, nil, CodeParseError, nil, "the request body could not be read")
		return
	}
	if int64(len(body)) > max {
		fail(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, nil, "the request body is larger than %d bytes", max)
		return
	}

	// The message: one JSON-RPC request or notification. Not a batch, and
	// not a response.
	trimmed := bytes.TrimSpace(body)
	if !json.Valid(trimmed) || len(trimmed) == 0 {
		fail(w, 0, nil, CodeParseError, nil, "the request body is not JSON")
		return
	}
	if trimmed[0] != '{' {
		fail(w, 0, nil, CodeInvalidRequest, nil, "the request body must be one JSON-RPC request; batches are not part of this protocol")
		return
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		fail(w, 0, nil, CodeParseError, nil, "the request body is not JSON")
		return
	}
	id, hasID := msg["id"]
	if hasID && !validID(id) {
		fail(w, 0, nil, CodeInvalidRequest, nil, "the request id must be a string or an integer")
		return
	}
	var version, method string
	if json.Unmarshal(msg["jsonrpc"], &version) != nil || version != "2.0" {
		fail(w, 0, id, CodeInvalidRequest, nil, "the message is not JSON-RPC 2.0")
		return
	}
	if json.Unmarshal(msg["method"], &method) != nil || method == "" {
		fail(w, 0, id, CodeInvalidRequest, nil, "the message has no method; a client sends requests and notifications, not responses")
		return
	}
	if !hasID {
		// A notification. This revision defines none for a client to send
		// over HTTP; one that arrives anyway is accepted and dropped, as a
		// notification is. Anything else without an id is a request that
		// could not be answered, and it is not carried out.
		if strings.HasPrefix(method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		fail(w, 0, nil, CodeInvalidRequest, nil, "a request needs an id; %s is not a notification", method)
		return
	}

	// The headers that repeat the body. The version comes first, so that a
	// client of another revision is told which one to speak.
	headerVersion, ok := oneHeader(r, "MCP-Protocol-Version")
	if !ok {
		fail(w, 0, id, CodeHeaderMismatch, map[string]any{"supported": []string{Revision}},
			"Header mismatch: the MCP-Protocol-Version header is missing.%s", legacyHint(method))
		return
	}
	if headerVersion != Revision {
		fail(w, 0, id, CodeUnsupportedVersion, map[string]any{"supported": []string{Revision}, "requested": headerVersion}, "Unsupported protocol version")
		return
	}
	headerMethod, ok := oneHeader(r, "Mcp-Method")
	if !ok {
		fail(w, 0, id, CodeHeaderMismatch, nil, "Header mismatch: the Mcp-Method header is missing.%s", legacyHint(method))
		return
	}
	if headerMethod != method {
		fail(w, 0, id, CodeHeaderMismatch, nil, "Header mismatch: the Mcp-Method header does not match the method in the request body")
		return
	}

	// The request's own metadata: its revision and its client's
	// capabilities are required, on every request.
	var params map[string]json.RawMessage
	if raw, ok := msg["params"]; ok {
		if err := json.Unmarshal(raw, &params); err != nil {
			fail(w, 0, id, CodeInvalidParams, nil, "params must be an object")
			return
		}
	}
	var meta map[string]json.RawMessage
	if raw, ok := params["_meta"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil {
			fail(w, 0, id, CodeInvalidParams, nil, "params._meta must be an object")
			return
		}
	}
	var bodyVersion string
	if raw, ok := meta[metaProtocolVersion]; !ok || json.Unmarshal(raw, &bodyVersion) != nil || bodyVersion == "" {
		fail(w, 0, id, CodeInvalidParams, nil, "params._meta lacks %s.%s", metaProtocolVersion, legacyHint(method))
		return
	}
	if bodyVersion != headerVersion {
		fail(w, 0, id, CodeHeaderMismatch, nil, "Header mismatch: the MCP-Protocol-Version header does not match the protocol version in the request body")
		return
	}
	var capabilities map[string]json.RawMessage
	if raw, ok := meta[metaClientCapabilities]; !ok || json.Unmarshal(raw, &capabilities) != nil || capabilities == nil {
		fail(w, 0, id, CodeInvalidParams, nil, "params._meta lacks %s, or it is not an object", metaClientCapabilities)
		return
	}

	switch method {
	case "server/discover":
		s.result(w, id, map[string]any{
			"supportedVersions": []string{Revision},
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"instructions":      s.Instructions,
		}, true)
	case "tools/list":
		// The list has one page.
		if _, ok := params["cursor"]; ok {
			fail(w, 0, id, CodeInvalidParams, nil, "this cursor is not one this server gave out: the list of tools has one page")
			return
		}
		tools := s.Tools
		if tools == nil {
			tools = []Tool{}
		}
		s.result(w, id, map[string]any{"tools": tools}, true)
	case "tools/call":
		s.call(w, r, id, params)
	default:
		fail(w, 0, id, CodeMethodNotFound, nil, "Method not found: %s.%s", clip(method, 80), legacyHint(method))
	}
}

func (s *Server) call(w http.ResponseWriter, r *http.Request, id json.RawMessage, params map[string]json.RawMessage) {
	var name string
	if raw, ok := params["name"]; !ok || json.Unmarshal(raw, &name) != nil || name == "" {
		fail(w, 0, id, CodeInvalidParams, nil, "a tools/call request needs the name of a tool")
		return
	}
	// The name in the header is the name in the body, or the call is not made.
	headerName, ok := oneHeader(r, "Mcp-Name")
	if !ok {
		fail(w, 0, id, CodeHeaderMismatch, nil, "Header mismatch: the Mcp-Name header is missing")
		return
	}
	decoded, ok := decodeHeader(headerName)
	if !ok || decoded != name {
		fail(w, 0, id, CodeHeaderMismatch, nil, "Header mismatch: the Mcp-Name header does not match the tool name in the request body")
		return
	}
	known := false
	for _, t := range s.Tools {
		if t.Name == name {
			known = true
			break
		}
	}
	if !known {
		fail(w, 0, id, CodeInvalidParams, nil, "Unknown tool: %s", clip(name, 80))
		return
	}
	arguments := map[string]json.RawMessage{}
	if raw, ok := params["arguments"]; ok {
		if err := json.Unmarshal(raw, &arguments); err != nil || arguments == nil {
			fail(w, 0, id, CodeInvalidParams, nil, "the arguments of a tool call must be an object")
			return
		}
	}
	res, err := s.Call(r, name, arguments)
	if err != nil {
		fail(w, 0, id, CodeInternalError, nil, "the tool could not be run")
		return
	}
	if res.Content == nil {
		res.Content = []Content{}
	}
	out := map[string]any{"content": res.Content, "isError": res.IsError}
	if res.Structured != nil {
		out["structuredContent"] = res.Structured
	}
	s.result(w, id, out, false)
}

// result answers with a result. Every result says that it is complete and
// which server made it; a cacheable one also says how long it stays fresh.
func (s *Server) result(w http.ResponseWriter, id json.RawMessage, result map[string]any, cacheable bool) {
	result["resultType"] = "complete"
	result["_meta"] = map[string]any{metaServerInfo: map[string]any{"name": s.Name, "version": s.Version}}
	if cacheable {
		fresh := s.Fresh
		if fresh < 0 {
			fresh = 0
		}
		result["ttlMs"] = fresh.Milliseconds()
		// The same for every caller: nothing in it depends on who asks.
		result["cacheScope"] = "public"
	}
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Arg describes one argument of a tool: enough to write the tool's input
// schema and to check a call against it. Both come from the same list, so
// the schema a client is shown is the check a call gets.
type Arg struct {
	Name string
	// Type is "string", "object" or "" for any JSON value.
	Type        string
	Description string
	Required    bool
	// MaxLen bounds a string, in bytes. Zero means 1024.
	MaxLen int
}

// Schema is the input schema of a tool with these arguments. It names every
// argument the tool takes and allows no other.
func Schema(args []Arg) map[string]any {
	properties := map[string]any{}
	required := []string{}
	for _, a := range args {
		p := map[string]any{"description": a.Description}
		switch a.Type {
		case "string":
			p["type"] = "string"
			p["maxLength"] = a.maxLen()
		case "object":
			p["type"] = "object"
		}
		properties[a.Name] = p
		if a.Required {
			required = append(required, a.Name)
		}
	}
	schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func (a Arg) maxLen() int {
	if a.MaxLen > 0 {
		return a.MaxLen
	}
	return 1024
}

// Check compares the arguments of a call with what the tool takes. It
// returns an empty string, or what is wrong, in words for the caller.
func Check(tool string, args []Arg, got map[string]json.RawMessage) string {
	known := map[string]Arg{}
	for _, a := range args {
		known[a.Name] = a
	}
	for name := range got {
		if _, ok := known[name]; !ok {
			return fmt.Sprintf("%s takes no argument named %q", tool, clip(name, 60))
		}
	}
	for _, a := range args {
		raw, ok := got[a.Name]
		if !ok || string(bytes.TrimSpace(raw)) == "null" {
			if a.Required {
				return fmt.Sprintf("%s needs the argument %q", tool, a.Name)
			}
			continue
		}
		switch a.Type {
		case "string":
			var v string
			if json.Unmarshal(raw, &v) != nil {
				return fmt.Sprintf("the argument %q of %s must be a string", a.Name, tool)
			}
			if len(v) > a.maxLen() {
				return fmt.Sprintf("the argument %q of %s is longer than %d bytes", a.Name, tool, a.maxLen())
			}
		case "object":
			var v map[string]json.RawMessage
			if json.Unmarshal(raw, &v) != nil || v == nil {
				return fmt.Sprintf("the argument %q of %s must be an object", a.Name, tool)
			}
		}
	}
	return ""
}
