// Command polod is the PoloOS daemon. It runs as root on the host and holds
// everything a world must never reach: the world manager, the gatekeeper,
// the vault, approvals and grants, the outbox, the journal and the record.
//
// Configuration comes from the environment:
//
//	POLO_STATE_DIR   where polod keeps its state (default /var/lib/polod)
//	POLO_SOCKET      the owner socket (default /run/polod/owner.sock)
//	POLO_ROOTFS_DIR  where the pinned base image tarballs are
//	POLO_BASE_CACHE  where unpacked base images are kept (default: in the state directory)
//	POLO_ISOLATION   "namespace" (default) or "microvm"
//
// and, for POLO_ISOLATION=microvm:
//
//	POLO_MICROVM_DIR        where the pinned hypervisor and guest kernel are ("make microvm")
//	POLO_VIRTIOFSD          the file server to use (default: the host's virtiofsd)
//	POLO_MICROVM_MEMORY_MB  the size of every world's VM (default 512)
//	POLO_MICROVM_CPUS       its number of CPUs (default 1)
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"polo/internal/daemon"
	"polo/internal/version"
	"polo/internal/worldinit"
)

func main() {
	if os.Getpid() == 1 && len(os.Args) > 0 && os.Args[0] == worldinit.VMInitName {
		// This binary is also the init of a world's VM in microVM mode: the
		// guest kernel runs it as /init from the initramfs polod builds.
		worldinit.VMMain()
		return
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-version":
			fmt.Println("polod", version.String())
			return
		case worldinit.Arg:
			// polod re-executes itself with this argument as the first
			// process of a world, inside the world's namespaces.
			worldinit.Main()
			return
		case worldinit.FSArg:
			// In microVM mode: the launcher of a world's file server.
			worldinit.FSMain()
			return
		case worldinit.VMMArg:
			// In microVM mode: the launcher of a world's VM monitor.
			worldinit.VMMMain()
			return
		case "help", "--help", "-h":
			fmt.Println("usage: polod            run the daemon (configured by POLO_ environment variables)")
			fmt.Println("       polod version")
			return
		default:
			fmt.Fprintf(os.Stderr, "polod: unknown argument %q\n", os.Args[1])
			os.Exit(2)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := daemon.Run(ctx, daemon.ConfigFromEnv(), os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "polod:", err)
		os.Exit(1)
	}
}
