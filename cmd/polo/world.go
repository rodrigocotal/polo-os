package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"polo/internal/ownerapi"
)

func init() {
	register(
		command{path: "world create", args: "NAME", short: "create a world from the pinned Ubuntu base", run: worldCreate},
		command{path: "world list", short: "list worlds", run: worldList},
		command{path: "world show", args: "NAME", short: "show one world and its checkpoints", run: worldShow},
		command{path: "world start", args: "NAME", short: "start a world", run: worldSimple("start", "started")},
		command{path: "world stop", args: "NAME", short: "stop a world and all its processes", run: worldSimple("stop", "stopped")},
		command{path: "world exec", args: "NAME [--env K=V] [--dir DIR] [--timeout SECONDS] [--stdin] -- COMMAND...", short: "run a command in a world", run: worldExec},
		command{path: "world checkpoint", args: "NAME [--note TEXT]", short: "freeze a copy of a world's files", run: worldCheckpoint},
		command{path: "world rollback", args: "NAME CHECKPOINT", short: "restore a world's files to a checkpoint", run: worldRollback},
		command{path: "world fork", args: "NAME [--name FORK] [--at CHECKPOINT] [--quarantine]", short: "create a disposable copy of a world", run: worldFork},
		command{path: "world diff", args: "NAME", short: "list what a world changed since it was created or forked", run: worldDiff},
		command{path: "world merge", args: "FORK", short: "apply a fork's changes to its parent; refused on conflict", run: worldMerge},
		command{path: "world discard", args: "NAME", short: "delete a world", run: worldDiscard},
		command{path: "world hash", args: "NAME", short: "hash a world's whole file tree", run: worldHash},
		command{path: "world put", args: "NAME FILE DEST [--mode 0755]", short: "copy a file from the host into a world", run: worldPut},
	)
}

// exitError makes polo exit with a command's own exit status.
type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func oneName(args []string) (string, error) {
	if len(args) != 1 {
		return "", usagef("expected exactly one world name")
	}
	return args[0], nil
}

func worldCreate(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	var out map[string]any
	if err := c.client.Call("POST", "/v1/worlds", map[string]any{"name": name}, &out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "created world %s\n", name)
	return nil
}

type worldInfo struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Parent      string   `json:"parent"`
	ForkPoint   string   `json:"fork_point"`
	Running     bool     `json:"running"`
	InitPid     int      `json:"init_pid"`
	Labels      []string `json:"labels"`
	Forks       []string `json:"forks"`
	Lowers      []string `json:"lowers"`
	Checkpoints []struct {
		ID       string    `json:"id"`
		Time     time.Time `json:"time"`
		Note     string    `json:"note"`
		By       string    `json:"by"`
		TreeHash string    `json:"tree_hash"`
		Labels   []string  `json:"labels"`
	} `json:"checkpoints"`
}

func state(running bool) string {
	if running {
		return "running"
	}
	return "stopped"
}

func labelText(labels []string) string {
	if len(labels) == 0 {
		return "-"
	}
	return strings.Join(labels, ",")
}

func worldList(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("world list takes no arguments")
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/worlds", nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	var out struct {
		Worlds []worldInfo `json:"worlds"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "%-20s %-11s %-8s %-20s %-18s %s\n", "NAME", "KIND", "STATE", "PARENT", "LABELS", "CHECKPOINTS")
	for _, w := range out.Worlds {
		parent := "-"
		if w.Parent != "" {
			parent = w.Parent + "@" + w.ForkPoint
		}
		fmt.Fprintf(c.stdout, "%-20s %-11s %-8s %-20s %-18s %d\n", w.Name, w.Kind, state(w.Running), parent, labelText(w.Labels), len(w.Checkpoints))
	}
	return nil
}

func worldShow(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/worlds/"+name, nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	var w worldInfo
	if err := json.Unmarshal(raw, &w); err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "world   %s (%s, %s)\n", w.Name, w.Kind, state(w.Running))
	if w.Parent != "" {
		fmt.Fprintf(c.stdout, "parent  %s at checkpoint %s\n", w.Parent, w.ForkPoint)
	}
	if len(w.Forks) > 0 {
		fmt.Fprintf(c.stdout, "forks   %s\n", strings.Join(w.Forks, ", "))
	}
	fmt.Fprintf(c.stdout, "labels  %s\n", labelText(w.Labels))
	fmt.Fprintf(c.stdout, "layers  %s\n", strings.Join(w.Lowers, " < "))
	for _, cp := range w.Checkpoints {
		fmt.Fprintf(c.stdout, "checkpoint %-5s %s  by %-5s labels %-12s %s  %s\n", cp.ID, cp.Time.Format(time.RFC3339), cp.By, labelText(cp.Labels), cp.TreeHash[:min(16, len(cp.TreeHash))], printable(cp.Note))
	}
	return nil
}

func worldSimple(action, done string) func(c *cli, args []string) error {
	return func(c *cli, args []string) error {
		name, err := oneName(args)
		if err != nil {
			return err
		}
		var out map[string]any
		if err := c.client.Call("POST", "/v1/worlds/"+name+"/"+action, nil, &out); err != nil {
			return err
		}
		if c.json {
			c.printJSON(out)
			return nil
		}
		fmt.Fprintf(c.stdout, "%s world %s\n", done, name)
		return nil
	}
}

type envFlags []string

func (e *envFlags) String() string     { return strings.Join(*e, ",") }
func (e *envFlags) Set(v string) error { *e = append(*e, v); return nil }

func worldExec(c *cli, args []string) error {
	// Everything after "--" is the command, untouched.
	var command []string
	for i, a := range args {
		if a == "--" {
			command = args[i+1:]
			args = args[:i]
			break
		}
	}
	fs := flag.NewFlagSet("world exec", flag.ContinueOnError)
	var env envFlags
	fs.Var(&env, "env", "environment variable KEY=value (may be repeated)")
	dir := fs.String("dir", "", "working directory inside the world")
	timeout := fs.Float64("timeout", 0, "kill the command after this many seconds")
	useStdin := fs.Bool("stdin", false, "pass standard input to the command")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || len(command) == 0 {
		return usagef("a world name and, after \"--\", a command are required")
	}
	req := map[string]any{"argv": command, "env": []string(env), "dir": *dir, "timeout_seconds": *timeout}
	if *useStdin {
		data, err := io.ReadAll(io.LimitReader(c.stdin, 8<<20))
		if err != nil {
			return err
		}
		req["stdin"] = data
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	resp, err := c.client.Raw(context.Background(), "POST", "/v1/worlds/"+pos[0]+"/exec", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	type frame struct {
		Stream   string `json:"stream"`
		Data     []byte `json:"data"`
		Done     bool   `json:"done"`
		ExitCode int    `json:"exit_code"`
		Signal   string `json:"signal"`
		Killed   bool   `json:"killed"`
		Error    string `json:"error"`
	}
	var stdout, stderr bytes.Buffer
	var final *frame
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		var f frame
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			return fmt.Errorf("bad frame from polod: %w", err)
		}
		switch {
		case f.Done:
			final = &f
		case f.Stream == "stdout" && c.json:
			stdout.Write(f.Data)
		case f.Stream == "stderr" && c.json:
			stderr.Write(f.Data)
		case f.Stream == "stdout":
			c.stdout.Write(f.Data)
		case f.Stream == "stderr":
			c.stderr.Write(f.Data)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if final == nil {
		return errors.New("polod closed the stream before the command finished")
	}
	if final.Error != "" {
		return &ownerapi.Error{Message: final.Error}
	}
	if c.json {
		// The command ran; its exit status is in the output.
		c.printJSON(map[string]any{
			"exit_code": final.ExitCode, "signal": final.Signal, "killed": final.Killed,
			"stdout": stdout.String(), "stderr": stderr.String(),
		})
		return nil
	}
	if final.ExitCode != 0 {
		return &exitError{final.ExitCode}
	}
	return nil
}

func worldCheckpoint(c *cli, args []string) error {
	fs := flag.NewFlagSet("world checkpoint", flag.ContinueOnError)
	note := fs.String("note", "", "a remark stored with the checkpoint")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneName(pos)
	if err != nil {
		return err
	}
	var out struct {
		ID       string `json:"id"`
		TreeHash string `json:"tree_hash"`
	}
	var raw json.RawMessage
	if err := c.client.Call("POST", "/v1/worlds/"+name+"/checkpoint", map[string]any{"note": *note}, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "checkpoint %s of %s, tree hash %s\n", out.ID, name, out.TreeHash)
	return nil
}

func worldRollback(c *cli, args []string) error {
	if len(args) != 2 {
		return usagef("a world name and a checkpoint are required")
	}
	var raw json.RawMessage
	if err := c.client.Call("POST", "/v1/worlds/"+args[0]+"/rollback", map[string]any{"checkpoint": args[1]}, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	printRollback(c, raw)
	return nil
}

// printRollback renders the result of a rollback for people.
func printRollback(c *cli, raw json.RawMessage) {
	var out struct {
		World        string   `json:"world"`
		Checkpoint   string   `json:"checkpoint"`
		TreeHash     string   `json:"tree_hash"`
		Match        bool     `json:"tree_hash_matches"`
		Stopped      bool     `json:"processes_stopped"`
		Restarted    bool     `json:"restarted"`
		LabelsBefore []string `json:"labels_before"`
		LabelsAfter  []string `json:"labels_after"`
	}
	json.Unmarshal(raw, &out)
	fmt.Fprintf(c.stdout, "rolled back %s to checkpoint %s\n", out.World, out.Checkpoint)
	fmt.Fprintf(c.stdout, "  files: restored; tree hash %s", out.TreeHash)
	if out.Match {
		fmt.Fprintln(c.stdout, " equals the hash at the checkpoint")
	} else {
		fmt.Fprintln(c.stdout, " DOES NOT equal the hash at the checkpoint")
	}
	if out.Stopped {
		fmt.Fprintf(c.stdout, "  processes: stopped (process memory is not checkpointed); world restarted: %v\n", out.Restarted)
	}
	fmt.Fprintf(c.stdout, "  labels: %s -> %s\n", labelText(out.LabelsBefore), labelText(out.LabelsAfter))
	printEffectGroups(c, raw)
}

func worldFork(c *cli, args []string) error {
	fs := flag.NewFlagSet("world fork", flag.ContinueOnError)
	name := fs.String("name", "", "name of the fork (default: PARENT-fN)")
	at := fs.String("at", "", "checkpoint of the parent to fork from (default: now)")
	quarantine := fs.Bool("quarantine", false, "a fork with no surrogates and a read-only policy")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	parent, err := oneName(pos)
	if err != nil {
		return err
	}
	var out map[string]any
	if err := c.client.Call("POST", "/v1/worlds/"+parent+"/fork", map[string]any{"name": *name, "checkpoint": *at, "quarantine": *quarantine}, &out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "forked %s from %s at checkpoint %v (%v)\n", out["name"], parent, out["checkpoint"], out["kind"])
	return nil
}

func worldDiff(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	var out struct {
		Changes []struct {
			Path string `json:"path"`
			Kind string `json:"kind"`
		} `json:"changes"`
	}
	if err := c.client.Call("GET", "/v1/worlds/"+name+"/diff", nil, &out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	for _, ch := range out.Changes {
		fmt.Fprintf(c.stdout, "%-9s %s\n", ch.Kind, printable(ch.Path))
	}
	if len(out.Changes) == 0 {
		fmt.Fprintln(c.stdout, "no changes")
	}
	return nil
}

func worldMerge(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	var out struct {
		Fork    string   `json:"fork"`
		Parent  string   `json:"parent"`
		Applied int      `json:"applied"`
		Labels  []string `json:"labels"`
	}
	err = c.client.Call("POST", "/v1/worlds/"+name+"/merge", nil, &out)
	var apiErr *ownerapi.Error
	if errors.As(err, &apiErr) && len(apiErr.Detail) > 0 && !c.json {
		var detail struct {
			Conflicts []string `json:"conflicts"`
		}
		if json.Unmarshal(apiErr.Detail, &detail) == nil && len(detail.Conflicts) > 0 {
			fmt.Fprintf(c.stdout, "merge refused: the parent changed %d of the same paths since the fork point:\n", len(detail.Conflicts))
			for _, p := range detail.Conflicts {
				fmt.Fprintf(c.stdout, "  conflict %s\n", printable(p))
			}
			fmt.Fprintln(c.stdout, "nothing was applied")
			return errFailed
		}
	}
	if err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "merged %s into %s: %d changes applied; labels of %s: %s\n", out.Fork, out.Parent, out.Applied, out.Parent, labelText(out.Labels))
	return nil
}

func worldDiscard(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	if err := c.client.Call("DELETE", "/v1/worlds/"+name, nil, nil); err != nil {
		return err
	}
	if c.json {
		c.printJSON(map[string]any{"discarded": name})
		return nil
	}
	fmt.Fprintf(c.stdout, "discarded world %s\n", name)
	return nil
}

func worldHash(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	var out struct {
		TreeHash string `json:"tree_hash"`
		Entries  int    `json:"entries"`
	}
	if err := c.client.Call("GET", "/v1/worlds/"+name+"/hash", nil, &out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "%s  %s (%d entries)\n", out.TreeHash, name, out.Entries)
	return nil
}

func worldPut(c *cli, args []string) error {
	fs := flag.NewFlagSet("world put", flag.ContinueOnError)
	mode := fs.String("mode", "0644", "permission bits of the file inside the world")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return usagef("a world name, a host file and a destination path are required")
	}
	f, err := os.Open(pos[1])
	if err != nil {
		return err
	}
	defer f.Close()
	q := url.Values{"path": {pos[2]}, "mode": {*mode}}
	resp, err := c.client.Raw(context.Background(), "PUT", "/v1/worlds/"+pos[0]+"/files?"+q.Encode(), f)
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
	fmt.Fprintf(c.stdout, "put %s into %s as %s (%v bytes, sha256 %v)\n", pos[1], pos[0], pos[2], out["size"], out["sha256"])
	return nil
}

func init() {
	register(
		command{path: "world resume", args: "NAME", short: "lift a pause of a world's egress (circuit breaker)", run: worldResume},
		command{path: "policy set", args: "FILE", short: "replace the policy with the rules in FILE", run: policySet},
		command{path: "policy show", short: "print the current policy", run: policyShow},
		command{path: "alerts list", short: "list what polod raised for the owner", run: alertsList},
		command{path: "gate ca", short: "print the certificate of the install's authority", run: gateCA},
	)
}

func worldResume(c *cli, args []string) error {
	name, err := oneName(args)
	if err != nil {
		return err
	}
	var out struct {
		WasPaused bool   `json:"was_paused"`
		Reason    string `json:"reason"`
	}
	var raw json.RawMessage
	if err := c.client.Call("POST", "/v1/worlds/"+name+"/resume", nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	json.Unmarshal(raw, &out)
	if out.WasPaused {
		fmt.Fprintf(c.stdout, "resumed egress of %s (it was paused: %s)\n", name, out.Reason)
	} else {
		fmt.Fprintf(c.stdout, "egress of %s was not paused; its denial counts are reset\n", name)
	}
	return nil
}

func policySet(c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("a policy file is required")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	resp, err := c.client.Raw(context.Background(), "PUT", "/v1/policy", f)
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
	fmt.Fprintf(c.stdout, "policy set: %v rules, %v trusted destinations\n", out["rules"], out["trusted"])
	return nil
}

func policyShow(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("policy show takes no arguments")
	}
	var out any
	if err := c.client.Call("GET", "/v1/policy", nil, &out); err != nil {
		return err
	}
	c.printJSON(out)
	return nil
}

func alertsList(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("alerts list takes no arguments")
	}
	var out struct {
		Alerts []struct {
			ID     string `json:"id"`
			Time   string `json:"time"`
			World  string `json:"world"`
			Kind   string `json:"kind"`
			Reason string `json:"reason"`
		} `json:"alerts"`
	}
	var raw json.RawMessage
	if err := c.client.Call("GET", "/v1/alerts", nil, &raw); err != nil {
		return err
	}
	if c.json {
		var v any
		json.Unmarshal(raw, &v)
		c.printJSON(v)
		return nil
	}
	json.Unmarshal(raw, &out)
	for _, a := range out.Alerts {
		fmt.Fprintf(c.stdout, "%-6s %s  %-10s %-14s %s\n", a.ID, a.Time, a.World, a.Kind, printable(a.Reason))
	}
	if len(out.Alerts) == 0 {
		fmt.Fprintln(c.stdout, "no alerts")
	}
	return nil
}

func gateCA(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("gate ca takes no arguments")
	}
	resp, err := c.client.Raw(context.Background(), "GET", "/v1/gate/ca", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(c.stdout, resp.Body)
	return err
}
