package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

func init() {
	register(
		command{path: "approvals list", args: "[--all] [--world NAME]", short: "list what worlds are waiting for the owner to decide", run: approvalsList},
		command{path: "approvals show", args: "ID", short: "show one approval with the full request", run: approvalsShow},
		command{path: "approvals approve", args: "ID [--scope once|task|until|standing] [--until TIME|DURATION] [--path PATTERN]", short: "say yes: the approval becomes a grant", run: approvalsApprove},
		command{path: "approvals deny", args: "ID [--note TEXT]", short: "say no", run: approvalsDeny},
		command{path: "grants list", args: "[--all] [--world NAME]", short: "list grants (valid ones, or all)", run: grantsList},
		command{path: "grants revoke", args: "ID [--reason TEXT]", short: "end a grant and everything delegated from it", run: grantsRevoke},
		command{path: "world task", args: "NAME [TASK] [--end]", short: "start a task in a world, or end the current one", run: worldTask},
	)
}

type approvalView struct {
	ID          string              `json:"id"`
	Status      string              `json:"status"`
	World       string              `json:"world"`
	Method      string              `json:"method"`
	URL         string              `json:"url"`
	Purpose     string              `json:"purpose"`
	Reason      string              `json:"reason"`
	Labels      []string            `json:"labels"`
	Headers     map[string][]string `json:"headers"`
	BodyBytes   int                 `json:"body_bytes"`
	BodyPreview string              `json:"body_preview"`
	Connector   string              `json:"connector"`
	Action      string              `json:"action"`
	Created     string              `json:"created"`
	Decided     string              `json:"decided"`
	GrantID     string              `json:"grant_id"`
	Note        string              `json:"note"`
}

// printApproval shows an approval to the owner. Everything in it that came
// from a world is untrusted text and is made safe for a terminal.
func printApproval(c *cli, a approvalView) {
	fmt.Fprintf(c.stdout, "approval %s  [%s]\n", a.ID, a.Status)
	fmt.Fprintf(c.stdout, "  world    %s (labels: %s)\n", a.World, labelText(a.Labels))
	if a.Connector != "" {
		fmt.Fprintf(c.stdout, "  action   %s.%s\n", printable(a.Connector), printable(a.Action))
	}
	fmt.Fprintf(c.stdout, "  request  %s %s\n", a.Method, printable(a.URL))
	fmt.Fprintf(c.stdout, "  purpose  %s   (stated by the agent; not verified)\n", orDash(printable(a.Purpose)))
	fmt.Fprintf(c.stdout, "  why      %s\n", printable(a.Reason))
	names := make([]string, 0, len(a.Headers))
	for name := range a.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(c.stdout, "  header   %s: %s\n", printable(name), printable(strings.Join(a.Headers[name], ", ")))
	}
	fmt.Fprintf(c.stdout, "  body     %d bytes\n", a.BodyBytes)
	if a.BodyPreview != "" {
		for _, line := range strings.Split(printable(a.BodyPreview), "\n") {
			fmt.Fprintf(c.stdout, "           | %s\n", line)
		}
	}
	fmt.Fprintf(c.stdout, "  asked    %s\n", a.Created)
	if a.Decided != "" {
		fmt.Fprintf(c.stdout, "  decided  %s %s %s\n", a.Decided, a.GrantID, printable(a.Note))
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func approvalsList(c *cli, args []string) error {
	fs := flag.NewFlagSet("approvals list", flag.ContinueOnError)
	all := fs.Bool("all", false, "include decided approvals")
	world := fs.String("world", "", "only this world")
	if pos, err := parse(fs, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usagef("approvals list takes no positional arguments")
	}
	q := url.Values{}
	if *all {
		q.Set("all", "1")
	}
	if *world != "" {
		q.Set("world", *world)
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/approvals?"+q.Encode(), nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	var out struct {
		Approvals []approvalView `json:"approvals"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	if len(out.Approvals) == 0 {
		fmt.Fprintln(c.stdout, "nothing is waiting for a decision")
		return nil
	}
	for i, a := range out.Approvals {
		if i > 0 {
			fmt.Fprintln(c.stdout)
		}
		printApproval(c, a)
	}
	return nil
}

func approvalsShow(c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("an approval id is required")
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/approvals/"+url.PathEscape(args[0]), nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	var a approvalView
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	printApproval(c, a)
	return nil
}

// parseUntil accepts a duration from now ("90s", "2h") or an RFC 3339 time.
func parseUntil(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return "", usagef("--until must be in the future")
		}
		return time.Now().Add(d).UTC().Format(time.RFC3339), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return "", usagef("--until takes a duration such as 2h or an RFC 3339 time")
	}
	return t.UTC().Format(time.RFC3339), nil
}

func approvalsApprove(c *cli, args []string) error {
	fs := flag.NewFlagSet("approvals approve", flag.ContinueOnError)
	scope := fs.String("scope", "once", "once, task, until or standing")
	until := fs.String("until", "", "for scope until: a duration from now or an RFC 3339 time")
	path := fs.String("path", "", "for scopes wider than once: a path pattern instead of the exact path")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("an approval id is required")
	}
	if *until != "" && *scope == "once" {
		*scope = "until"
	}
	untilTime, err := parseUntil(*until)
	if err != nil {
		return err
	}
	var out struct {
		GrantID string `json:"grant_id"`
		Grant   struct {
			Scope   string `json:"scope"`
			Expires string `json:"expires"`
		} `json:"grant"`
	}
	var raw json.RawMessage
	if err := c.client.Call("POST", "/v1/approvals/"+url.PathEscape(pos[0])+"/approve",
		map[string]any{"scope": *scope, "until": untilTime, "path": *path}, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	json.Unmarshal(raw, &out)
	extra := ""
	if out.Grant.Expires != "" {
		extra = ", until " + out.Grant.Expires
	}
	fmt.Fprintf(c.stdout, "approved %s: grant %s, scope %s%s\n", pos[0], out.GrantID, out.Grant.Scope, extra)
	return nil
}

func approvalsDeny(c *cli, args []string) error {
	fs := flag.NewFlagSet("approvals deny", flag.ContinueOnError)
	note := fs.String("note", "", "a remark for the record")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("an approval id is required")
	}
	if err := c.client.Call("POST", "/v1/approvals/"+url.PathEscape(pos[0])+"/deny", map[string]any{"note": *note}, nil); err != nil {
		return err
	}
	if c.json {
		c.printJSON(map[string]any{"denied": pos[0]})
		return nil
	}
	fmt.Fprintf(c.stdout, "denied %s\n", pos[0])
	return nil
}

func grantsList(c *cli, args []string) error {
	fs := flag.NewFlagSet("grants list", flag.ContinueOnError)
	all := fs.Bool("all", false, "include grants that are used, expired or revoked")
	world := fs.String("world", "", "only this world")
	if pos, err := parse(fs, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usagef("grants list takes no positional arguments")
	}
	q := url.Values{}
	if *all {
		q.Set("all", "1")
	}
	if *world != "" {
		q.Set("world", *world)
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/grants?"+q.Encode(), nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	var out struct {
		Grants []struct {
			ID          string `json:"id"`
			World       string `json:"world"`
			Scope       string `json:"scope"`
			Method      string `json:"method"`
			Scheme      string `json:"scheme"`
			Host        string `json:"host"`
			Port        int    `json:"port"`
			Path        string `json:"path"`
			PathPattern string `json:"path_pattern"`
			Purpose     string `json:"purpose"`
			Expires     string `json:"expires"`
			Parent      string `json:"parent"`
			Uses        int    `json:"uses"`
			Valid       bool   `json:"valid"`
			Why         string `json:"why_invalid"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	if len(out.Grants) == 0 {
		fmt.Fprintln(c.stdout, "no grants")
		return nil
	}
	for _, g := range out.Grants {
		path := g.Path
		if g.PathPattern != "" {
			path = g.PathPattern + " (pattern)"
		}
		state := "valid"
		if !g.Valid {
			state = "not valid: " + g.Why
		}
		scope := g.Scope
		if g.Expires != "" {
			scope += " " + g.Expires
		}
		from := ""
		if g.Parent != "" {
			from = " delegated from " + g.Parent
		}
		fmt.Fprintf(c.stdout, "%s  world %s  %s %s://%s:%d%s  purpose %s  scope %s  uses %d%s  [%s]\n",
			g.ID, g.World, g.Method, g.Scheme, g.Host, g.Port, printable(path), orDash(printable(g.Purpose)), scope, g.Uses, from, printable(state))
	}
	return nil
}

func grantsRevoke(c *cli, args []string) error {
	fs := flag.NewFlagSet("grants revoke", flag.ContinueOnError)
	reason := fs.String("reason", "", "a remark for the record")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("a grant id is required")
	}
	if err := c.client.Call("POST", "/v1/grants/"+url.PathEscape(pos[0])+"/revoke", map[string]any{"reason": *reason}, nil); err != nil {
		return err
	}
	if c.json {
		c.printJSON(map[string]any{"revoked": pos[0]})
		return nil
	}
	fmt.Fprintf(c.stdout, "revoked %s and everything delegated from it\n", pos[0])
	return nil
}

func worldTask(c *cli, args []string) error {
	fs := flag.NewFlagSet("world task", flag.ContinueOnError)
	end := fs.Bool("end", false, "end the current task")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	task := ""
	switch {
	case len(pos) == 1 && *end:
	case len(pos) == 2 && !*end:
		task = pos[1]
	default:
		return usagef("give a world and either a task name or --end")
	}
	if err := c.client.Call("POST", "/v1/worlds/"+pos[0]+"/task", map[string]any{"task": task}, nil); err != nil {
		return err
	}
	if c.json {
		c.printJSON(map[string]any{"world": pos[0], "task": task})
		return nil
	}
	if task == "" {
		fmt.Fprintf(c.stdout, "ended the task of %s; grants given for it no longer apply\n", pos[0])
	} else {
		fmt.Fprintf(c.stdout, "world %s is now on task %s\n", pos[0], task)
	}
	return nil
}
