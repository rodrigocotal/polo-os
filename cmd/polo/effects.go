package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

func init() {
	register(
		command{path: "connector add", args: "FILE", short: "install a connector manifest (JSON); replaces one of the same name", run: connectorAdd},
		command{path: "connector list", short: "list the connectors and their actions", run: connectorList},
		command{path: "connector show", args: "NAME", short: "print a connector's manifest", run: connectorShow},
		command{path: "connector rm", args: "NAME", short: "remove a connector", run: connectorRemove},
		command{path: "outbox list", args: "[--all] [--world NAME]", short: "list actions waiting in the outbox (or all that ever were)", run: outboxList},
		command{path: "outbox cancel", args: "ID", short: "cancel a held action: it will not be sent", run: outboxCancel},
		command{path: "outbox release", args: "ID", short: "send a held action now, without waiting for its hold period", run: outboxRelease},
		command{path: "journal list", args: "[--world NAME]", short: "list the outside effects worlds have made, with class and status", run: journalList},
	)
}

type connectorView struct {
	Name    string `json:"name"`
	Base    string `json:"base"`
	Secret  string `json:"secret"`
	Private bool   `json:"private"`
	Actions map[string]struct {
		Method  string `json:"method"`
		Path    string `json:"path"`
		Class   string `json:"class"`
		Hold    string `json:"hold"`
		Inverse *struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"inverse"`
	} `json:"actions"`
}

func connectorAdd(c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("connector add needs one manifest file")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	resp, err := c.client.Raw(context.Background(), "PUT", "/v1/connectors", f)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		Connector string `json:"connector"`
		Actions   int    `json:"actions"`
		Private   bool   `json:"private"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "connector %s installed: %d actions, private: %v\n", out.Connector, out.Actions, out.Private)
	return nil
}

func connectors(c *cli) ([]connectorView, json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/connectors", nil, &raw); err != nil {
		return nil, nil, err
	}
	var out struct {
		Connectors []connectorView `json:"connectors"`
	}
	json.Unmarshal(raw, &out)
	return out.Connectors, raw, nil
}

func connectorList(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("connector list takes no arguments")
	}
	list, raw, err := connectors(c)
	if err != nil {
		return err
	}
	if c.json {
		c.printJSON(raw)
		return nil
	}
	if len(list) == 0 {
		fmt.Fprintln(c.stdout, "no connectors")
		return nil
	}
	for _, m := range list {
		private := ""
		if m.Private {
			private = ", private"
		}
		fmt.Fprintf(c.stdout, "%s  %s  (secret: %s%s)\n", m.Name, m.Base, orDash(m.Secret), private)
		names := make([]string, 0, len(m.Actions))
		for name := range m.Actions {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			a := m.Actions[name]
			class := a.Class
			switch {
			case class == "":
				class = "reads"
			case class == "final":
				class = "final, held " + a.Hold
			case class == "reversible" && a.Inverse != nil:
				class = "reversible by " + a.Inverse.Method + " " + a.Inverse.Path
			}
			fmt.Fprintf(c.stdout, "  %-16s %-6s %-28s %s\n", name, a.Method, a.Path, class)
		}
	}
	return nil
}

func connectorShow(c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("connector show needs a name")
	}
	_, raw, err := connectors(c)
	if err != nil {
		return err
	}
	var out struct {
		Connectors []json.RawMessage `json:"connectors"`
	}
	json.Unmarshal(raw, &out)
	for _, m := range out.Connectors {
		var name struct {
			Name string `json:"name"`
		}
		json.Unmarshal(m, &name)
		if name.Name == args[0] {
			c.printJSON(m)
			return nil
		}
	}
	return fmt.Errorf("no connector %s", args[0])
}

func connectorRemove(c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("connector rm needs a name")
	}
	if err := c.client.Call("DELETE", "/v1/connectors/"+url.PathEscape(args[0]), nil, nil); err != nil {
		return err
	}
	if !c.json {
		fmt.Fprintf(c.stdout, "connector %s removed\n", args[0])
	}
	return nil
}

type outboxView struct {
	ID             string `json:"id"`
	World          string `json:"world"`
	Connector      string `json:"connector"`
	Action         string `json:"action"`
	EffectID       string `json:"effect_id"`
	Status         string `json:"status"`
	Created        string `json:"created"`
	ReleaseAt      string `json:"release_at"`
	Attempts       int    `json:"attempts"`
	Delivered      string `json:"delivered"`
	UpstreamStatus int    `json:"upstream_status"`
	Note           string `json:"note"`
	Request        struct {
		Method string `json:"method"`
		Host   string `json:"host"`
		Path   string `json:"path"`
	} `json:"request"`
}

func outboxList(c *cli, args []string) error {
	fs := flag.NewFlagSet("outbox list", flag.ContinueOnError)
	all := fs.Bool("all", false, "also show delivered, cancelled and failed items")
	world := fs.String("world", "", "only this world")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usagef("outbox list takes no arguments")
	}
	q := url.Values{}
	if *all {
		q.Set("all", "1")
	}
	if *world != "" {
		q.Set("world", *world)
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/outbox?"+q.Encode(), nil, &raw); err != nil {
		return err
	}
	if c.json {
		c.printJSON(raw)
		return nil
	}
	var out struct {
		Items []outboxView `json:"items"`
	}
	json.Unmarshal(raw, &out)
	if len(out.Items) == 0 {
		fmt.Fprintln(c.stdout, "the outbox is empty")
		return nil
	}
	for _, it := range out.Items {
		printOutboxItem(c, it)
	}
	return nil
}

func printOutboxItem(c *cli, it outboxView) {
	when := "release at " + it.ReleaseAt
	switch it.Status {
	case "delivered":
		when = fmt.Sprintf("delivered %s, the service answered %d", it.Delivered, it.UpstreamStatus)
	case "cancelled", "failed", "uncertain", "delivering":
		when = ""
	}
	fmt.Fprintf(c.stdout, "%-6s %-10s %-10s %s.%s  %s %s%s  %s\n", it.ID, it.Status, it.World,
		printable(it.Connector), printable(it.Action), it.Request.Method, it.Request.Host, printable(it.Request.Path), when)
	if it.Note != "" {
		fmt.Fprintf(c.stdout, "       note: %s\n", printable(it.Note))
	}
}

func outboxAct(c *cli, args []string, verb, done string) error {
	if len(args) != 1 {
		return usagef("outbox %s needs the id of an outbox item", verb)
	}
	var raw json.RawMessage
	if err := c.client.Call("POST", "/v1/outbox/"+url.PathEscape(args[0])+"/"+verb, nil, &raw); err != nil {
		return err
	}
	if c.json {
		c.printJSON(raw)
		return nil
	}
	var it outboxView
	json.Unmarshal(raw, &it)
	fmt.Fprintf(c.stdout, "%s %s: %s.%s of world %s", it.ID, done, printable(it.Connector), printable(it.Action), it.World)
	if it.Status == "delivered" {
		fmt.Fprintf(c.stdout, "; the service answered %d", it.UpstreamStatus)
	}
	fmt.Fprintln(c.stdout)
	return nil
}

func outboxCancel(c *cli, args []string) error {
	return outboxAct(c, args, "cancel", "cancelled; it will not be sent")
}

func outboxRelease(c *cli, args []string) error {
	return outboxAct(c, args, "release", "released and delivered")
}

type effectView struct {
	ID         string `json:"id"`
	World      string `json:"world"`
	Time       string `json:"time"`
	Via        string `json:"via"`
	Connector  string `json:"connector"`
	Action     string `json:"action"`
	Class      string `json:"class"`
	Status     string `json:"status"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	HTTPStatus int    `json:"http_status"`
	OutboxID   string `json:"outbox_id"`
	Note       string `json:"note"`
}

// what names an effect for people: the connector action, or the bare
// request when it went through the proxy.
func (e effectView) what() string {
	request := e.Method + " " + e.Host + printable(e.Path)
	if e.Connector != "" {
		return printable(e.Connector) + "." + printable(e.Action) + "  (" + request + ")"
	}
	return request + "  (through the proxy, no connector)"
}

func journalList(c *cli, args []string) error {
	fs := flag.NewFlagSet("journal list", flag.ContinueOnError)
	world := fs.String("world", "", "only this world")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usagef("journal list takes no arguments")
	}
	q := url.Values{}
	if *world != "" {
		q.Set("world", *world)
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/journal?"+q.Encode(), nil, &raw); err != nil {
		return err
	}
	if c.json {
		c.printJSON(raw)
		return nil
	}
	var out struct {
		Effects []effectView `json:"effects"`
	}
	json.Unmarshal(raw, &out)
	if len(out.Effects) == 0 {
		fmt.Fprintln(c.stdout, "no effects")
		return nil
	}
	for _, e := range out.Effects {
		fmt.Fprintf(c.stdout, "%-6s %-10s %-10s %-14s %s\n", e.ID, e.World, e.Class, e.Status, e.what())
		if e.Note != "" {
			fmt.Fprintf(c.stdout, "       note: %s\n", printable(e.Note))
		}
	}
	return nil
}

// printEffectGroups renders the outside half of a rollback. Every group is
// printed, also when it is empty, so that "nothing" is said and not implied.
func printEffectGroups(c *cli, raw json.RawMessage) {
	var out struct {
		Effects struct {
			Undone     []effectView `json:"undone"`
			NeedsOwner []effectView `json:"needs_owner"`
			Final      []effectView `json:"cannot_be_undone"`
			Cancelled  []effectView `json:"cancelled_while_held"`
		} `json:"effects"`
		GrantsEnded []string `json:"grants_ended"`
	}
	json.Unmarshal(raw, &out)
	group := func(title, explain string, list []effectView) {
		fmt.Fprintf(c.stdout, "  %s: %s\n", title, countText(len(list), explain))
		for _, e := range list {
			fmt.Fprintf(c.stdout, "    %-6s %-10s %s\n", e.ID, e.Class, e.what())
			if e.Note != "" {
				fmt.Fprintf(c.stdout, "           %s\n", printable(e.Note))
			}
		}
	}
	fmt.Fprintln(c.stdout, "  effects outside the world, made after the checkpoint:")
	group("undone", "their inverse requests were sent and accepted", out.Effects.Undone)
	group("needs the owner", "polod could not undo these; a person can", out.Effects.NeedsOwner)
	group("cannot be undone", "these happened and stay", out.Effects.Final)
	group("cancelled while held", "these were waiting in the outbox and were never sent", out.Effects.Cancelled)
	if len(out.GrantsEnded) > 0 {
		fmt.Fprintf(c.stdout, "  grants given after the checkpoint, now revoked: %s\n", strings.Join(out.GrantsEnded, ", "))
	}
}

func countText(n int, explain string) string {
	if n == 0 {
		return "none"
	}
	return fmt.Sprintf("%d (%s)", n, explain)
}
