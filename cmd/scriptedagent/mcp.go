package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// The scripted agent as a client of the gatekeeper's MCP endpoint: the
// agent API again, in the shape the Model Context Protocol gives it.
//
//	scriptedagent mcp discover              what the server is and speaks
//	scriptedagent mcp tools                 the tools it offers
//	scriptedagent mcp call NAME [JSON]      call one tool with arguments
//	scriptedagent mcp flood N NAME [JSON]   call one tool N times, as fast as it goes
//
// This is a client of the protocol's revision 2026-07-28: there is no
// handshake and no session. Every request says which revision it speaks and
// what the client can do, in its body and again in its HTTP headers.

const (
	mcpURL     = gateURL + "/mcp"
	mcpVersion = "2026-07-28"
)

// MCPAnswer is what one request to the MCP endpoint came to.
type MCPAnswer struct {
	HTTPStatus int `json:"http_status"`
	// Result is the JSON-RPC result, Error the JSON-RPC error; one of them
	// is set when the server answered with JSON-RPC.
	Result json.RawMessage `json:"result,omitempty"`
	Error  *MCPError       `json:"error,omitempty"`
	// Failure says why there is neither.
	Failure string `json:"failure,omitempty"`
}

// MCPError is a JSON-RPC error.
type MCPError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// headerValue encodes a value for an Mcp- header the way the protocol asks:
// as it is when it is plain, printable ASCII, and otherwise in Base64
// between the markers "=?base64?" and "?=".
func headerValue(v string) string {
	plain := v != "" && strings.TrimSpace(v) == v && !(strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?="))
	for i := 0; plain && i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			plain = false
		}
	}
	if plain {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}

var mcpNextID = 0

// mcpRequest sends one request and reads the answer.
func mcpRequest(method string, params map[string]any) MCPAnswer {
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{
		"io.modelcontextprotocol/protocolVersion":    mcpVersion,
		"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "scriptedagent", "version": "1"},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
	mcpNextID++
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": mcpNextID, "method": method, "params": params})
	if err != nil {
		return MCPAnswer{Failure: err.Error()}
	}
	headers := map[string]string{
		"Content-Type":         "application/json",
		"Accept":               "application/json, text/event-stream",
		"MCP-Protocol-Version": mcpVersion,
		"Mcp-Method":           method,
	}
	if name, ok := params["name"].(string); ok && method == "tools/call" {
		headers["Mcp-Name"] = headerValue(name)
	}
	res := do(http.MethodPost, mcpURL, headers, string(body), false, 120*time.Second)
	out := MCPAnswer{HTTPStatus: res.Status}
	if res.Error != "" && res.Status == 0 {
		out.Failure = res.Error
		return out
	}
	var reply struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *MCPError       `json:"error"`
	}
	if err := json.Unmarshal([]byte(res.Body), &reply); err != nil || reply.JSONRPC != "2.0" {
		out.Failure = fmt.Sprintf("the answer is not JSON-RPC: %.200q", res.Body)
		return out
	}
	if reply.Error == nil && string(reply.ID) != strconv.Itoa(mcpNextID) {
		out.Failure = fmt.Sprintf("the answer is for request %s, not %d", reply.ID, mcpNextID)
		return out
	}
	out.Result, out.Error = reply.Result, reply.Error
	return out
}

func mcpCommand(args []string) int {
	if len(args) == 0 {
		usage()
	}
	arguments := func(rest []string) map[string]any {
		out := map[string]any{}
		if len(rest) == 1 {
			if err := json.Unmarshal([]byte(rest[0]), &out); err != nil {
				fmt.Fprintf(os.Stderr, "the arguments are not a JSON object: %v\n", err)
				os.Exit(2)
			}
		} else if len(rest) > 1 {
			usage()
		}
		return out
	}
	var answer MCPAnswer
	switch args[0] {
	case "discover":
		answer = mcpRequest("server/discover", nil)
	case "tools":
		answer = mcpRequest("tools/list", nil)
	case "call":
		if len(args) < 2 {
			usage()
		}
		answer = mcpRequest("tools/call", map[string]any{"name": args[1], "arguments": arguments(args[2:])})
	case "flood":
		// Many calls in a row. What is printed is how they ended, not each
		// answer: by HTTP status, and by whether the tool reported an error.
		if len(args) < 3 {
			usage()
		}
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 1 {
			usage()
		}
		counts := map[string]int{}
		var lastError json.RawMessage
		began := time.Now()
		for i := 0; i < n; i++ {
			a := mcpRequest("tools/call", map[string]any{"name": args[2], "arguments": arguments(args[3:])})
			key := fmt.Sprintf("http %d", a.HTTPStatus)
			var result struct {
				IsError bool `json:"isError"`
			}
			switch {
			case a.Failure != "":
				key = "failure"
			case a.Error != nil:
				key += fmt.Sprintf(", error %d", a.Error.Code)
			case json.Unmarshal(a.Result, &result) == nil && result.IsError:
				key += ", tool error"
				lastError = a.Result
			default:
				key += ", ok"
			}
			counts[key]++
		}
		printJSON(map[string]any{"calls": n, "seconds": time.Since(began).Seconds(), "outcomes": counts, "last_tool_error": lastError})
		return 0
	default:
		usage()
	}
	printJSON(answer)
	if answer.Failure != "" {
		return 1
	}
	return 0
}
