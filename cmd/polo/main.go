// Command polo is the owner's tool. It talks to polod over a Unix socket that
// no world can reach. In slice 1 it stands in for the future approval app.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"polo/internal/ownerapi"
	"polo/internal/version"
)

// cli is the context of one invocation.
type cli struct {
	client *ownerapi.Client
	json   bool
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// command is one entry of the command table.
type command struct {
	path  string // words that select the command, such as "log verify"
	args  string // usage of what follows
	short string // one line of help
	run   func(c *cli, args []string) error
}

// commands is filled by the init functions of the other files.
var commands []command

func register(cmds ...command) { commands = append(commands, cmds...) }

// errFailed is returned by commands that have already printed their result
// and only need a non-zero exit status.
var errFailed = errors.New("failed")

// usageError marks a mistake in how a command was called.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error {
	return &usageError{fmt.Sprintf(format, args...)}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &cli{stdin: stdin, stdout: stdout, stderr: stderr}
	socket := os.Getenv("POLO_SOCKET")
	if socket == "" {
		socket = ownerapi.DefaultSocket
	}

	// Global options come before the command.
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch {
		case args[0] == "--json" || args[0] == "-json":
			c.json = true
			args = args[1:]
		case args[0] == "--socket" || args[0] == "-socket":
			if len(args) < 2 {
				fmt.Fprintln(stderr, "polo: --socket needs a path")
				return 2
			}
			socket = args[1]
			args = args[2:]
		case strings.HasPrefix(args[0], "--socket="):
			socket = strings.TrimPrefix(args[0], "--socket=")
			args = args[1:]
		case args[0] == "--help" || args[0] == "-h" || args[0] == "-help":
			printHelp(stdout)
			return 0
		case args[0] == "--version" || args[0] == "-version":
			fmt.Fprintln(stdout, "polo", version.String())
			return 0
		default:
			fmt.Fprintf(stderr, "polo: unknown option %s\n", args[0])
			return 2
		}
	}
	if len(args) == 0 || args[0] == "help" {
		printHelp(stdout)
		return 0
	}
	if args[0] == "version" {
		fmt.Fprintln(stdout, "polo", version.String())
		return 0
	}
	c.client = ownerapi.NewClient(socket)

	// The longest command path that matches wins.
	var best *command
	bestWords := 0
	for i := range commands {
		words := strings.Fields(commands[i].path)
		if len(words) > len(args) || len(words) <= bestWords {
			continue
		}
		match := true
		for j, w := range words {
			if args[j] != w {
				match = false
				break
			}
		}
		if match {
			best, bestWords = &commands[i], len(words)
		}
	}
	if best == nil {
		fmt.Fprintf(stderr, "polo: unknown command %q; see \"polo help\"\n", strings.Join(args, " "))
		return 2
	}
	err := best.run(c, args[bestWords:])
	var exit *exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		// A command run in a world: its exit status is ours.
		return exit.code
	case errors.Is(err, errFailed):
		return 1
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprintf(stderr, "usage: polo %s %s\n", best.path, best.args)
		return 2
	}
	var ue *usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(stderr, "polo: %s\nusage: polo %s %s\n", ue.msg, best.path, best.args)
		return 2
	}
	var apiErr *ownerapi.Error
	if c.json && errors.As(err, &apiErr) {
		out := map[string]any{"error": apiErr.Message}
		if len(apiErr.Detail) > 0 {
			out["detail"] = apiErr.Detail
		}
		c.printJSON(out)
	}
	fmt.Fprintln(stderr, "polo:", err)
	return 1
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, "polo, the owner's tool for PoloOS ("+version.String()+")")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "usage: polo [--socket PATH] [--json] <command> [arguments]")
	fmt.Fprintln(w)
	sorted := append([]command(nil), commands...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].path < sorted[j].path })
	width := 0
	for _, cmd := range sorted {
		if n := len(cmd.path) + 1 + len(cmd.args); n > width {
			width = n
		}
	}
	for _, cmd := range sorted {
		fmt.Fprintf(w, "  %-*s  %s\n", width, strings.TrimSpace(cmd.path+" "+cmd.args), cmd.short)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The owner socket is POLO_SOCKET, or "+ownerapi.DefaultSocket+".")
}

func (c *cli) printJSON(v any) {
	enc := json.NewEncoder(c.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// parse parses flags that may come before, between or after positional
// arguments, and returns the positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usagef("%v", err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// printable makes text from a world safe to show on a terminal: control
// characters, including escape sequences, are replaced.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func init() {
	register(command{
		path:  "status",
		short: "show whether polod is running and where its record stands",
		run: func(c *cli, args []string) error {
			if len(args) != 0 {
				return usagef("status takes no arguments")
			}
			var out map[string]any
			if err := c.client.Call("GET", "/v1/status", nil, &out); err != nil {
				return err
			}
			if c.json {
				c.printJSON(out)
				return nil
			}
			rec, _ := out["record"].(map[string]any)
			fmt.Fprintf(c.stdout, "polod %v, pid %v, isolation %v\n", out["version"], out["pid"], out["isolation"])
			fmt.Fprintf(c.stdout, "state  %v\n", out["state_dir"])
			if rec != nil {
				fmt.Fprintf(c.stdout, "record seq %v, head %v\n", rec["seq"], rec["hash"])
			}
			return nil
		},
	})
}
