package mcp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A server with two tools. echo gives its arguments back; fail does not work.
func testServer(t *testing.T, calls *[]string) *httptest.Server {
	t.Helper()
	echoArgs := []Arg{
		{Name: "text", Type: "string", Required: true, MaxLen: 16, Description: "Some text."},
		{Name: "extra", Type: "object", Description: "More."},
		{Name: "any", Description: "Anything."},
	}
	s := &Server{
		Name: "testserver", Version: "1.2.3", Instructions: "Use the tools.",
		Origins: []string{"http://here.test"},
		Tools: []Tool{
			{Name: "echo", Description: "Gives its arguments back.", InputSchema: Schema(echoArgs)},
			{Name: "fail", Description: "Does not work.", InputSchema: Schema(nil)},
			{Name: "ünï côde", Description: "A name that does not fit a header as it is.", InputSchema: Schema(nil)},
		},
		MaxBody: 4096,
		Fresh:   90 * time.Second,
		Call: func(r *http.Request, name string, arguments map[string]json.RawMessage) (CallResult, error) {
			if calls != nil {
				*calls = append(*calls, name)
			}
			switch name {
			case "fail":
				return CallResult{}, errors.New("broken")
			case "echo":
				if wrong := Check(name, echoArgs, arguments); wrong != "" {
					return TextResult(wrong, true), nil
				}
			}
			data, _ := json.Marshal(arguments)
			return TextResult(string(data), false), nil
		},
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv
}

type reply struct {
	status int
	header http.Header
	raw    string
	ID     json.RawMessage            `json:"id"`
	Result map[string]json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

func post(t *testing.T, srv *httptest.Server, method, body string, headers map[string]string) reply {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := reply{status: resp.StatusCode, header: resp.Header, raw: string(data)}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("the answer is not JSON: %q", data)
		}
	}
	return out
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

func head(method, name string) map[string]string {
	return map[string]string{"MCP-Protocol-Version": Revision, "Mcp-Method": method, "Mcp-Name": name}
}

func TestDiscoverAndList(t *testing.T) {
	srv := testServer(t, nil)
	r := post(t, srv, "POST", `{"jsonrpc":"2.0","id":"d-1","method":"server/discover","params":{`+meta+`}}`, head("server/discover", ""))
	if r.status != 200 || r.Error != nil || string(r.ID) != `"d-1"` {
		t.Fatalf("server/discover: %d %s", r.status, r.raw)
	}
	for key, want := range map[string]string{
		"resultType":        `"complete"`,
		"supportedVersions": `["2026-07-28"]`,
		"capabilities":      `{"tools":{}}`,
		"instructions":      `"Use the tools."`,
		"ttlMs":             `90000`,
		"cacheScope":        `"public"`,
		"_meta":             `{"io.modelcontextprotocol/serverInfo":{"name":"testserver","version":"1.2.3"}}`,
	} {
		if got := string(r.Result[key]); got != want {
			t.Errorf("server/discover %s: %s, want %s", key, got, want)
		}
	}
	if got := r.header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type %q", got)
	}
	if r.header.Get("Mcp-Session-Id") != "" {
		t.Error("the server made up a session")
	}

	r = post(t, srv, "POST", `{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{`+meta+`}}`, head("tools/list", ""))
	if r.status != 200 || r.Error != nil || string(r.ID) != "7" {
		t.Fatalf("tools/list: %d %s", r.status, r.raw)
	}
	var tools []Tool
	if err := json.Unmarshal(r.Result["tools"], &tools); err != nil || len(tools) != 3 || tools[0].Name != "echo" || tools[1].Name != "fail" {
		t.Fatalf("tools: %s", r.Result["tools"])
	}
	if string(r.Result["resultType"]) != `"complete"` || string(r.Result["ttlMs"]) != "90000" || string(r.Result["cacheScope"]) != `"public"` || r.Result["nextCursor"] != nil {
		t.Errorf("tools/list: %s", r.raw)
	}
	// The schema says what Check checks.
	want := map[string]any{
		"type": "object", "additionalProperties": false, "required": []any{"text"},
		"properties": map[string]any{
			"text":  map[string]any{"type": "string", "maxLength": float64(16), "description": "Some text."},
			"extra": map[string]any{"type": "object", "description": "More."},
			"any":   map[string]any{"description": "Anything."},
		},
	}
	if !reflect.DeepEqual(tools[0].InputSchema, want) {
		t.Errorf("input schema of echo:\n got %v\nwant %v", tools[0].InputSchema, want)
	}
	if got := tools[1].InputSchema; !reflect.DeepEqual(got, map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}) {
		t.Errorf("input schema of a tool without arguments: %v", got)
	}
	// Twice the same bytes.
	again := post(t, srv, "POST", `{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{`+meta+`}}`, head("tools/list", ""))
	if again.raw != r.raw {
		t.Error("two answers to the same tools/list differ")
	}
}

func TestCall(t *testing.T) {
	var calls []string
	srv := testServer(t, &calls)
	call := func(name, arguments string, h map[string]string) reply {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + name + `,` + meta
		if arguments != "" {
			body += `,"arguments":` + arguments
		}
		return post(t, srv, "POST", body+`}}`, h)
	}
	r := call(`"echo"`, `{"text":"hi","any":[1,2]}`, head("tools/call", "echo"))
	if r.status != 200 || r.Error != nil || string(r.Result["isError"]) != "false" || string(r.Result["resultType"]) != `"complete"` ||
		string(r.Result["structuredContent"]) != `{"any":[1,2],"text":"hi"}` || !strings.Contains(string(r.Result["content"]), `"type":"text"`) ||
		!strings.Contains(string(r.Result["_meta"]), "testserver") {
		t.Fatalf("a call: %d %s", r.status, r.raw)
	}
	if r.Result["ttlMs"] != nil || r.Result["cacheScope"] != nil {
		t.Error("the result of a tool call says it can be cached")
	}
	// No arguments at all is an empty object.
	if r := call(`"fail"`, "", head("tools/call", "fail")); r.status != 500 || r.Error == nil || r.Error.Code != CodeInternalError || strings.Contains(r.raw, "broken") {
		t.Errorf("a tool that fails inside: %d %s", r.status, r.raw)
	}
	// Problems with arguments are results, for the caller to read.
	for name, arguments := range map[string]string{
		"missing":   `{}`,
		"null":      `{"text":null}`,
		"type":      `{"text":5}`,
		"too long":  `{"text":"seventeen letters"}`,
		"unknown":   `{"text":"hi","more":1}`,
		"object":    `{"text":"hi","extra":"no"}`,
		"null list": `{"text":"hi","extra":[]}`,
	} {
		r := call(`"echo"`, arguments, head("tools/call", "echo"))
		if r.status != 200 || r.Error != nil || string(r.Result["isError"]) != "true" {
			t.Errorf("bad arguments (%s): %d %s", name, r.status, r.raw)
		}
	}
	// A name that needs encoding in the header.
	encoded := "=?base64?w7xuw68gY8O0ZGU=?="
	if r := call(`"ünï côde"`, "", head("tools/call", encoded)); r.status != 200 || r.Error != nil {
		t.Errorf("a tool name in Base64 in the header: %d %s", r.status, r.raw)
	}

	before := len(calls)
	refused := []struct {
		name      string
		tool      string
		arguments string
		header    string
		code      int
	}{
		{"no Mcp-Name", `"echo"`, `{"text":"x"}`, "", CodeHeaderMismatch},
		{"another tool in Mcp-Name", `"echo"`, `{"text":"x"}`, "fail", CodeHeaderMismatch},
		{"another tool, encoded", `"echo"`, `{"text":"x"}`, "=?base64?ZmFpbA==?=", CodeHeaderMismatch},
		{"broken encoding", `"echo"`, `{"text":"x"}`, "=?base64?%%%?=", CodeHeaderMismatch},
		{"a name that only matches undecoded", `"=?base64?ZWNobw==?="`, `{}`, "=?base64?ZWNobw==?=", CodeHeaderMismatch},
		{"an unknown tool", `"nosuch"`, `{}`, "nosuch", CodeInvalidParams},
		{"a name that is no string", `["echo"]`, `{}`, "echo", CodeInvalidParams},
		{"an empty name", `""`, `{}`, "echo", CodeInvalidParams},
		{"arguments that are a list", `"echo"`, `["x"]`, "echo", CodeInvalidParams},
		{"arguments that are null", `"echo"`, `null`, "echo", CodeInvalidParams},
	}
	for _, c := range refused {
		r := call(c.tool, c.arguments, head("tools/call", c.header))
		if r.status != 400 || r.Error == nil || r.Error.Code != c.code {
			t.Errorf("%s: %d %s, want 400 and %d", c.name, r.status, r.raw, c.code)
		}
	}
	if len(calls) != before {
		t.Errorf("refused requests reached a tool: %v", calls[before:])
	}
}

func TestRequestsThatAreRefused(t *testing.T) {
	var calls []string
	srv := testServer(t, &calls)
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta + `}}`
	h := func(pairs ...string) map[string]string {
		out := head("tools/list", "")
		for i := 0; i+1 < len(pairs); i += 2 {
			out[pairs[i]] = pairs[i+1]
		}
		return out
	}
	cases := []struct {
		name    string
		method  string
		body    string
		headers map[string]string
		status  int
		code    int
		hasID   bool
	}{
		{"GET", "GET", "", h(), 405, CodeInvalidRequest, false},
		{"DELETE", "DELETE", "", h(), 405, CodeInvalidRequest, false},
		{"a foreign origin", "POST", list, h("Origin", "http://elsewhere.test"), 403, CodeInvalidRequest, false},
		{"the null origin", "POST", list, h("Origin", "null"), 403, CodeInvalidRequest, false},
		{"not JSON", "POST", `{"jsonrpc":`, h(), 400, CodeParseError, false},
		{"nothing", "POST", ``, h(), 400, CodeParseError, false},
		{"a batch", "POST", `[` + list + `]`, h(), 400, CodeInvalidRequest, false},
		{"a string", "POST", `"tools/list"`, h(), 400, CodeInvalidRequest, false},
		{"id null", "POST", strings.Replace(list, `"id":1`, `"id":null`, 1), h(), 400, CodeInvalidRequest, false},
		{"id a fraction", "POST", strings.Replace(list, `"id":1`, `"id":1.0`, 1), h(), 400, CodeInvalidRequest, false},
		{"id an exponent", "POST", strings.Replace(list, `"id":1`, `"id":1e3`, 1), h(), 400, CodeInvalidRequest, false},
		{"id a list", "POST", strings.Replace(list, `"id":1`, `"id":[1]`, 1), h(), 400, CodeInvalidRequest, false},
		{"id true", "POST", strings.Replace(list, `"id":1`, `"id":true`, 1), h(), 400, CodeInvalidRequest, false},
		{"jsonrpc 1.0", "POST", strings.Replace(list, `"2.0"`, `"1.0"`, 1), h(), 400, CodeInvalidRequest, true},
		{"no method", "POST", `{"jsonrpc":"2.0","id":1,"result":{}}`, h(), 400, CodeInvalidRequest, true},
		{"a method that is no string", "POST", `{"jsonrpc":"2.0","id":1,"method":["tools/list"]}`, h(), 400, CodeInvalidRequest, true},
		{"a request without an id", "POST", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo",` + meta + `}}`, head("tools/call", "echo"), 400, CodeInvalidRequest, false},
		{"no version header", "POST", list, h("MCP-Protocol-Version", ""), 400, CodeHeaderMismatch, true},
		{"another version", "POST", strings.Replace(list, Revision, "2025-06-18", 1), h("MCP-Protocol-Version", "2025-06-18"), 400, CodeUnsupportedVersion, true},
		{"a version in the header only", "POST", strings.Replace(list, Revision, "2025-06-18", 1), h(), 400, CodeHeaderMismatch, true},
		{"no method header", "POST", list, h("Mcp-Method", ""), 400, CodeHeaderMismatch, true},
		{"another method in the header", "POST", list, h("Mcp-Method", "server/discover"), 400, CodeHeaderMismatch, true},
		{"params that are a list", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1]}`, h(), 400, CodeInvalidParams, true},
		{"no params", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, h(), 400, CodeInvalidParams, true},
		{"_meta that is a string", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"x"}}`, h(), 400, CodeInvalidParams, true},
		{"no capabilities", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, h(), 400, CodeInvalidParams, true},
		{"capabilities null", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":null}}}`, h(), 400, CodeInvalidParams, true},
		{"a version that is a number", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":20260728,"io.modelcontextprotocol/clientCapabilities":{}}}}`, h(), 400, CodeInvalidParams, true},
		{"a cursor", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"",` + meta + `}}`, h(), 400, CodeInvalidParams, true},
		{"an unknown method", "POST", `{"jsonrpc":"2.0","id":1,"method":"prompts/list","params":{` + meta + `}}`, h("Mcp-Method", "prompts/list"), 404, CodeMethodNotFound, true},
		{"a body over the limit", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("x", 5000) + `",` + meta + `}}`, h(), 413, CodeInvalidRequest, false},
	}
	for _, c := range cases {
		r := post(t, srv, c.method, c.body, c.headers)
		if r.status != c.status || r.Error == nil || r.Error.Code != c.code || r.Error.Message == "" || r.Result != nil {
			t.Errorf("%s: %d %s; want %d and code %d", c.name, r.status, r.raw, c.status, c.code)
			continue
		}
		if got := r.ID != nil; got != c.hasID {
			t.Errorf("%s: the error carries an id: %v, want %v (%s)", c.name, got, c.hasID, r.raw)
		}
		if c.code == CodeUnsupportedVersion && string(r.Error.Data) != `{"requested":"2025-06-18","supported":["2026-07-28"]}` {
			t.Errorf("%s: data %s", c.name, r.Error.Data)
		}
		if c.method != "POST" && r.header.Get("Allow") != "POST" {
			t.Errorf("%s: Allow %q", c.name, r.header.Get("Allow"))
		}
	}
	// A header given twice is not a header to compare with.
	req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(list))
	req.Header.Add("MCP-Protocol-Version", Revision)
	req.Header.Add("Mcp-Method", "tools/list")
	req.Header.Add("Mcp-Method", "tools/list")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("a method header given twice: %d", resp.StatusCode)
	}

	// The handshake of earlier revisions: the answer names the revision.
	for _, headers := range []map[string]string{nil, {"MCP-Protocol-Version": Revision, "Mcp-Method": "initialize"}} {
		r := post(t, srv, "POST", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}`, headers)
		if r.status != 400 || r.Error == nil || !strings.Contains(r.Error.Message, Revision) {
			t.Errorf("initialize with headers %v: %d %s", headers, r.status, r.raw)
		}
	}
	// Notifications are taken and dropped; nothing is answered.
	r := post(t, srv, "POST", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if r.status != 202 || r.raw != "" {
		t.Errorf("a notification: %d %q", r.status, r.raw)
	}
	// The acceptable origin, and no origin.
	if r := post(t, srv, "POST", list, h("Origin", "http://here.test")); r.status != 200 {
		t.Errorf("the server's own origin: %d %s", r.status, r.raw)
	}
	if len(calls) != 0 {
		t.Errorf("a tool was called: %v", calls)
	}
}

func TestValidID(t *testing.T) {
	for raw, want := range map[string]bool{
		`1`: true, `0`: true, `-7`: true, `"a"`: true, `""`: true, `"1.5"`: true, `9223372036854775807`: true,
		`null`: false, `1.5`: false, `1e2`: false, `true`: false, `[1]`: false, `{}`: false, ``: false, `-`: false,
		`12345678901234567890`: false, `"unterminated`: false, ` 3 `: true,
	} {
		if got := validID(json.RawMessage(raw)); got != want {
			t.Errorf("validID(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestDecodeHeader(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                               "plain",
		"=?base64?SGVsbG8sIOS4lueVjA==?=":     "Hello, 世界",
		"=?base64?IHBhZGRlZCA=?=":             " padded ",
		"=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=": "=?base64?literal?=",
		"=?base64??=":                         "",
		"=?BASE64?eA==?=":                     "=?BASE64?eA==?=",
		"=?base64?eA==":                       "=?base64?eA==",
	} {
		got, ok := decodeHeader(in)
		if !ok || got != want {
			t.Errorf("decodeHeader(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := decodeHeader("=?base64?not base64!?="); ok {
		t.Error("a broken encoding was accepted")
	}
}

func TestTextResult(t *testing.T) {
	if r := TextResult(" {\"a\": 1}\n", false); string(r.Structured) != `{"a": 1}` || r.Content[0].Text != " {\"a\": 1}\n" || r.IsError {
		t.Errorf("JSON text: %+v", r)
	}
	if r := TextResult("not json", true); r.Structured != nil || !r.IsError {
		t.Errorf("plain text: %+v", r)
	}
	if r := TextResult("", false); r.Structured != nil {
		t.Errorf("empty text: %+v", r)
	}
}
