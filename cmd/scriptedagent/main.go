// Command scriptedagent is the scripted agent: a stand-in for an AI agent
// that runs inside a world and has no language model. It is a test and demo
// fixture. Whatever it does, it does as untrusted code: it is root in its
// world and reaches the outside only through the gatekeeper.
//
//	scriptedagent fetch [flags] URL   make one HTTP request and print the result as JSON
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "fetch":
		os.Exit(fetchCommand(os.Args[2:]))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: scriptedagent fetch [-X METHOD] [-H 'Name: value'] [-d BODY] [-purpose TEXT] [-no-redirect] [-timeout SECONDS] URL")
	os.Exit(2)
}
