// Command polo is the owner's tool. It talks to polod over a Unix socket that
// no world can reach. In slice 1 it stands in for the future approval app.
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
			fmt.Println("polo", version.String())
			return
		}
	}
	fmt.Fprintln(os.Stderr, "polo: commands are added milestone by milestone; see docs/STATUS.md")
	os.Exit(2)
}
