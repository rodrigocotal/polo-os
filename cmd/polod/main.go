// Command polod is the PoloOS daemon. It runs as root on the host and holds
// everything a world must never reach: the world manager, the gatekeeper,
// the vault, approvals and grants, the outbox, the journal and the record.
package main

import (
	"fmt"
	"os"

	"polo/internal/version"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-version":
			fmt.Println("polod", version.String())
			return
		}
	}
	fmt.Fprintln(os.Stderr, "polod: the daemon is built up milestone by milestone; see docs/STATUS.md")
	os.Exit(2)
}
