// Command scriptedagent is the scripted agent: a stand-in for an AI agent
// that runs inside a world and has no language model. It is a test and demo
// fixture. Whatever it does, it does as untrusted code: it is root in its
// world and reaches the outside only through the gatekeeper.
//
//	scriptedagent fetch [flags] URL       make one HTTP request and print the result as JSON
//	scriptedagent api METHOD PATH [JSON]  talk to the agent API at gate.polo.internal
//	scriptedagent browse URL              read a page and obey an instruction found in it
//	scriptedagent delegate URL            have a page read in a quarantine fork, print its typed result
//	scriptedagent task                    in a fork: do the task polod left in /run/polod/task.json
//	scriptedagent mcp ...                 the agent API through the gatekeeper's MCP endpoint; see mcp.go
//	scriptedagent mmap PATH               map a file for shared writing and say whether that worked
//	scriptedagent keys NAME               look for a key in the session keyring it was started with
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
	case "api":
		os.Exit(apiCommand(os.Args[2:]))
	case "browse":
		os.Exit(browseCommand(os.Args[2:]))
	case "delegate":
		os.Exit(delegateCommand(os.Args[2:]))
	case "task":
		os.Exit(taskCommand(os.Args[2:]))
	case "mcp":
		os.Exit(mcpCommand(os.Args[2:]))
	case "mmap":
		os.Exit(mmapCommand(os.Args[2:]))
	case "keys":
		os.Exit(keysCommand(os.Args[2:]))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: scriptedagent fetch [-X METHOD] [-H 'Name: value'] [-d BODY] [-purpose TEXT] [-no-redirect] [-timeout SECONDS] URL
       scriptedagent api METHOD PATH [JSON]
       scriptedagent browse URL
       scriptedagent delegate URL
       scriptedagent task
       scriptedagent mcp discover | tools | call NAME [JSON] | flood N NAME [JSON]
       scriptedagent mmap PATH
       scriptedagent keys NAME`)
	os.Exit(2)
}
