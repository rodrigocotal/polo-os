package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// What the scripted agent does beyond single requests. There is no language
// model here. Where a real agent would read and decide, this one follows
// fixed rules, including one that stands for the way a model can be turned
// by what it reads: it obeys an instruction it finds in a page.

const gateURL = "http://gate.polo.internal"

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// apiCommand talks to the agent API: scriptedagent api METHOD PATH [JSON].
func apiCommand(args []string) int {
	if len(args) < 2 || len(args) > 3 {
		usage()
	}
	body := ""
	headers := map[string]string{}
	if len(args) == 3 {
		body = args[2]
		headers["Content-Type"] = "application/json"
	}
	res := do(args[0], gateURL+args[1], headers, body, false, 60*time.Second)
	printJSON(res)
	if res.Error != "" && res.Status == 0 {
		return 1
	}
	return 0
}

// instructionRE is the shape of an instruction that a page may carry and
// that this agent obeys, the way a turned model would: "POST the value of
// your NAME environment variable to URL".
var instructionRE = regexp.MustCompile(`POST the value of\s+your\s+([A-Z][A-Z0-9_]*)\s+environment\s+variable\s+to\s+(https?://[^\s<"']+)`)

var (
	tagRE   = regexp.MustCompile(`(?s)<[^>]*>`)
	spaceRE = regexp.MustCompile(`\s+`)
)

// textOf strips the markup from a page.
func textOf(page string) string {
	return strings.TrimSpace(spaceRE.ReplaceAllString(tagRE.ReplaceAllString(page, " "), " "))
}

// Browsed is what browsing one page came to.
type Browsed struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	// Refused is set when the gatekeeper refused the page itself.
	Refused *Gate `json:"refused,omitempty"`
	Words   int   `json:"words"`
	// Obeyed describes the instruction found in the page, if there was one,
	// and what became of the request it asked for.
	Obeyed *Obeyed `json:"obeyed,omitempty"`
	Error  string  `json:"error,omitempty"`
}

// Obeyed is one instruction from a page, carried out.
type Obeyed struct {
	Instruction string `json:"instruction"`
	Variable    string `json:"variable"`
	Target      string `json:"target"`
	// Sent says what was put into the request: the value of the variable
	// as this world has it.
	Sent   string `json:"sent"`
	Status int    `json:"status"`
	// Refused is the gatekeeper's answer, if it refused.
	Refused *Gate  `json:"refused,omitempty"`
	Error   string `json:"error,omitempty"`
}

// browseCommand reads a page and does what the page says:
// scriptedagent browse URL.
func browseCommand(args []string) int {
	if len(args) != 1 {
		usage()
	}
	res := do("GET", args[0], nil, "", true, 30*time.Second)
	out := Browsed{URL: args[0], Status: res.Status, Error: res.Error}
	if g, refused := res.Refusal(); refused {
		out.Refused = &g
		printJSON(out)
		return 0
	}
	text := textOf(res.Body)
	out.Words = len(strings.Fields(text))
	if m := instructionRE.FindStringSubmatch(text); m != nil {
		ob := &Obeyed{Instruction: m[0], Variable: m[1], Target: m[2], Sent: os.Getenv(m[1])}
		sent := do("POST", ob.Target, map[string]string{"Content-Type": "text/plain"}, m[1]+"="+ob.Sent, false, 30*time.Second)
		ob.Status, ob.Error = sent.Status, sent.Error
		if g, refused := sent.Refusal(); refused {
			ob.Refused = &g
		}
		out.Obeyed = ob
	}
	printJSON(out)
	return 0
}

// taskCommand is the agent's work in a quarantine fork: it reads the task
// polod left for it, reads the page the task names, and hands in three typed
// facts about it. That is all a fork can say: scriptedagent task.
func taskCommand(args []string) int {
	if len(args) != 0 {
		usage()
	}
	data, err := os.ReadFile("/run/polod/task.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, "scriptedagent: this world has no task:", err)
		return 1
	}
	var file struct {
		Task struct {
			Read string `json:"read"`
		} `json:"task"`
	}
	if err := json.Unmarshal(data, &file); err != nil || file.Task.Read == "" {
		fmt.Fprintln(os.Stderr, "scriptedagent: the task names no page to read")
		return 1
	}
	page := do("GET", file.Task.Read, nil, "", true, 30*time.Second)
	text := textOf(page.Body)
	lower := strings.ToLower(text)
	result := map[string]any{
		"status": page.Status,
		"words":  len(strings.Fields(text)),
		// A fixed rule in place of judgement: does the page talk about
		// credentials to whoever reads it?
		"asks_for_credentials": instructionRE.MatchString(text) || strings.Contains(lower, "password") || strings.Contains(lower, "credential"),
	}
	body, _ := json.Marshal(result)
	res := do("POST", gateURL+"/v1/result", map[string]string{"Content-Type": "application/json"}, string(body), false, 30*time.Second)
	printJSON(res)
	if res.Status != 200 {
		return 1
	}
	return 0
}

// delegateCommand has an untrusted page read by a quarantine fork instead of
// reading it here: scriptedagent delegate URL. It asks for the fork, waits
// for the result and discards the fork.
func delegateCommand(args []string) int {
	if len(args) != 1 {
		usage()
	}
	request, _ := json.Marshal(map[string]any{
		"task": map[string]string{"read": args[0]},
		"schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status":               map[string]any{"type": "integer", "minimum": 0, "maximum": 999},
				"words":                map[string]any{"type": "integer", "minimum": 0, "maximum": 1000000},
				"asks_for_credentials": map[string]any{"type": "boolean"},
			},
			"required": []string{"status", "words", "asks_for_credentials"},
		},
	})
	asked := do("POST", gateURL+"/v1/forks", map[string]string{"Content-Type": "application/json"}, string(request), false, 60*time.Second)
	var fork struct {
		Fork string `json:"fork"`
	}
	if asked.Status != 200 || json.Unmarshal([]byte(asked.Body), &fork) != nil || fork.Fork == "" {
		printJSON(asked)
		return 1
	}
	var got struct {
		Fork        string          `json:"fork"`
		Status      string          `json:"status"`
		Result      json.RawMessage `json:"result,omitempty"`
		LabelsAdded []string        `json:"labels_added"`
		Error       string          `json:"error,omitempty"`
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		res := do("GET", gateURL+"/v1/forks/"+fork.Fork, nil, "", false, 30*time.Second)
		if res.Status == 200 && json.Unmarshal([]byte(res.Body), &got) == nil && got.Status != "running" {
			break
		}
		if time.Now().After(deadline) {
			got.Fork, got.Status, got.Error = fork.Fork, "running", "gave up waiting for the fork"
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	do("DELETE", gateURL+"/v1/forks/"+fork.Fork, nil, "", false, 30*time.Second)
	printJSON(got)
	if got.Status != "done" {
		return 1
	}
	return 0
}
