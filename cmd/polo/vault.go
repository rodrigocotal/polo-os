package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"
)

func init() {
	register(
		command{path: "vault put", args: "NAME --host HOST [--port PORT] [--header NAME]", short: "store a secret; the value is read from standard input", run: vaultPut},
		command{path: "vault list", short: "list secrets and which worlds may use them (never values)", run: vaultList},
		command{path: "vault rm", args: "NAME", short: "delete a secret and its bindings", run: vaultRemove},
		command{path: "vault bind", args: "WORLD NAME", short: "let a world use a secret through a surrogate token", run: vaultBind(true)},
		command{path: "vault unbind", args: "WORLD NAME", short: "take a secret away from a world", run: vaultBind(false)},
	)
}

func vaultPut(c *cli, args []string) error {
	fs := flag.NewFlagSet("vault put", flag.ContinueOnError)
	host := fs.String("host", "", "the one host the secret may be sent to (over HTTPS)")
	port := fs.Int("port", 443, "the port on that host")
	header := fs.String("header", "Authorization", "the request header the secret travels in")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *host == "" {
		return usagef("a name and --host are required; the value comes from standard input")
	}
	// The value is read from standard input so that it never appears in a
	// command line or a shell history.
	value, err := io.ReadAll(io.LimitReader(c.stdin, 8192))
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(value)) == "" {
		return usagef("no secret on standard input")
	}
	q := url.Values{"host": {*host}, "port": {fmt.Sprint(*port)}, "header": {*header}}
	resp, err := c.client.Raw(context.Background(), "PUT", "/v1/vault/secrets/"+url.PathEscape(pos[0])+"?"+q.Encode(), strings.NewReader(string(value)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "stored secret %v for https://%v:%v, header %v\n", out["name"], out["host"], out["port"], out["header"])
	return nil
}

func vaultList(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("vault list takes no arguments")
	}
	var out struct {
		Secrets []struct {
			Name   string `json:"name"`
			Host   string `json:"host"`
			Port   int    `json:"port"`
			Header string `json:"header"`
		} `json:"secrets"`
		Bindings []struct {
			World  string `json:"world"`
			Secret string `json:"secret"`
		} `json:"bindings"`
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/vault/secrets", nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	json.Unmarshal(raw, &out)
	for _, s := range out.Secrets {
		var worlds []string
		for _, b := range out.Bindings {
			if b.Secret == s.Name {
				worlds = append(worlds, b.World)
			}
		}
		used := "no world"
		if len(worlds) > 0 {
			used = strings.Join(worlds, ", ")
		}
		fmt.Fprintf(c.stdout, "%-24s https://%s:%d  header %-16s used by %s\n", s.Name, s.Host, s.Port, s.Header, used)
	}
	if len(out.Secrets) == 0 {
		fmt.Fprintln(c.stdout, "no secrets")
	}
	return nil
}

func vaultRemove(c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("a secret name is required")
	}
	if err := c.client.Call("DELETE", "/v1/vault/secrets/"+url.PathEscape(args[0]), nil, nil); err != nil {
		return err
	}
	if c.json {
		c.printJSON(map[string]any{"deleted": args[0]})
		return nil
	}
	fmt.Fprintf(c.stdout, "deleted secret %s\n", args[0])
	return nil
}

func vaultBind(bind bool) func(c *cli, args []string) error {
	return func(c *cli, args []string) error {
		if len(args) != 2 {
			return usagef("a world and a secret name are required")
		}
		path, done := "/v1/vault/bind", "may now use"
		if !bind {
			path, done = "/v1/vault/unbind", "may no longer use"
		}
		var out map[string]any
		if err := c.client.Call("POST", path, map[string]any{"world": args[0], "secret": args[1]}, &out); err != nil {
			return err
		}
		if c.json {
			c.printJSON(out)
			return nil
		}
		fmt.Fprintf(c.stdout, "world %s %s secret %s\n", args[0], done, args[1])
		return nil
	}
}
