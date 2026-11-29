package main

import (
	"errors"
	"syscall"

	"polo/internal/sysx"
)

// scriptedagent keys NAME: look in the session keyring this process was
// started with for a key called NAME, and say what was found.
//
// The kernel hands a process's session keyring on to everything it starts,
// across user namespaces too. polod may have been started with one that
// holds the owner's keys, so what a world's processes are started with must
// be another. The tests use this to find out.
func keysCommand(args []string) int {
	if len(args) != 1 {
		usage()
	}
	out := map[string]any{"name": args[0], "found": false}
	ring, err := sysx.SessionKeyring()
	switch {
	case errors.Is(err, syscall.ENOSYS):
		out["keyrings"] = "none in this kernel"
		printJSON(out)
		return 0
	case err != nil:
		out["session_error"] = err.Error()
	default:
		out["session"] = ring
		if desc, err := sysx.DescribeKey(ring); err == nil {
			out["session_described"] = desc
		}
	}
	id, err := sysx.FindSessionKey(args[0])
	if err != nil {
		out["error"] = err.Error()
		printJSON(out)
		return 0
	}
	out["found"] = true
	if data, err := sysx.ReadKey(id); err != nil {
		out["read_error"] = err.Error()
	} else {
		out["content"] = string(data)
	}
	printJSON(out)
	return 0
}
