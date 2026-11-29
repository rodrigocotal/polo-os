# PoloOS

PoloOS is an open, self-hosted computer for one always-on AI agent. The agent
lives on the box for months and works for one person or one role, using that
person's accounts.

The operating system is the surface the agent uses. People talk to the agent
and never to the OS. The only human touchpoints are the chat with the agent
and an approval prompt on a separate channel.

PoloOS assumes the agent can be turned against its owner by anything it reads.
It does not try to make the agent trustworthy. It limits what a turned agent
can do, lets the owner undo what can be undone, and keeps a record the agent
cannot alter.

"PoloOS" is a working name and will change before anything is published.

## What is in this repository

This is **slice 1 of v0.3**. It proves the security model end to end on an
ordinary Linux host, with a scripted agent and fake outside services. It is
not yet a bootable OS image. `docs/STATUS.md` says exactly what is built.

Two binaries, written in Go with the standard library only:

- `polod`, the daemon. It runs as root on the host and contains the world
  manager, gatekeeper, vault, approvals, outbox, journal and record.
- `polo`, the owner's command-line tool. It talks to `polod` over a Unix
  socket that worlds cannot reach.

| Part | What it does |
|---|---|
| Home world | A long-lived isolated environment where the agent runs as root on an Ubuntu userland. It holds no real secrets. |
| Forks | Disposable copies of a world, for helpers, trials and reading untrusted content. |
| Gatekeeper | The only way out of a world: a forward proxy for HTTP and HTTPS plus a small agent API. Every request is allowed, asked about or denied. The default is deny. |
| Vault | Holds real credentials on the host. Worlds only see surrogate tokens, swapped for the real value on an allowed request to the right destination. |
| Approvals and grants | "Ask" decisions go to the owner, never through the agent. A yes becomes a grant bound to one world, destination, method, path pattern and purpose. |
| Taint labels | A world that has read untrusted content loses automatic approval. |
| Outbox and journal | Actions that cannot be undone wait in an outbox. Every outside effect is journalled as reversible, refundable or final. |
| Checkpoints | A world's files can be checkpointed and rolled back. A rollback reports which outside effects were undone and which cannot be. |
| Record | An append-only, hash-chained, signed log written only by `polod`. |

**By default, isolation in this slice uses Linux namespaces, which share the
host kernel. That is a development boundary. The production boundary is a
microVM per world**, which is the second mode: on an amd64 host with KVM,
`POLO_ISOLATION=microvm` runs every world as a virtual machine (see "MicroVM
mode" below). See `docs/THREAT_MODEL.md` before relying on anything here.

## Quickstart

You need Linux (amd64 or arm64, kernel 6.1 or later), root, Go 1.27, `make`
and `git`. On any other system, open the dev container in `.devcontainer/`,
which is a privileged Linux container with those tools.

```sh
make build     # static polod and polo for linux/amd64 and linux/arm64, in bin/
make rootfs    # download the pinned Ubuntu 24.04 base image and verify its SHA-256
make check     # as root: every test, then one line per acceptance criterion
make demo      # as root: the scripted story, with a readable transcript
```

`make rootfs` is the only step that uses the network, except on a machine
with KVM, where `make check` also runs `make microvm` (below). After they
have run once, everything else works offline.

`make demo` is the quickest way to see what this is: it prints a transcript
of a scripted agent being let through, refused, asked about, held, tricked by
a web page and rolled back, with every claim checked.

## Using it by hand

`polod` runs as root; `polo` is the owner's tool and talks to it over a Unix
socket (`POLO_SOCKET`, by default `/run/polod/owner.sock`). With
`bin/linux-amd64` (or `bin/linux-arm64`) on your `PATH`:

```sh
sudo POLO_ROOTFS_DIR=$PWD/.cache/rootfs POLO_STATE_DIR=/var/lib/polod $(which polod) &

polo world create home && polo world start home
polo world exec home -- /bin/bash            # root in the world, nobody outside it
polo policy set policy.json                  # rules: allow, ask or deny; no match is deny
polo vault put mail-token --host mail.example.com   # the value is read from standard input
polo vault bind home mail-token              # the world gets a surrogate, never the value
polo connector add mail.json                 # a service described as actions
polo approvals list && polo approvals approve ap-1 --scope once
polo outbox list                             # actions that cannot be undone, waiting
polo world checkpoint home && polo world rollback home c1
polo world fork home --name trial && polo world diff trial && polo world merge trial
polo log verify                              # the record: hash chain and signature
polo help                                    # everything else
```

Inside a world, the agent finds the rules that apply to it at
`http://gate.polo.internal/v1/rules`, and reaches the outside only through the
gatekeeper's proxy, which the world's environment already points at.

An agent that speaks the Model Context Protocol finds the same API as an MCP
server at `http://gate.polo.internal/mcp` (revision 2026-07-28, Streamable
HTTP, tools only). It offers one tool for each call of the agent API and
nothing more: what a tool call may do is decided by the same gatekeeper.

## MicroVM mode

On an amd64 Linux host with `/dev/kvm`, every world can be a virtual machine
instead of a set of namespaces. A world's files, checkpoints, forks and
everything the gatekeeper does stay exactly as they are; what changes is
that the world's processes run on a kernel of their own.

```sh
sudo apt-get install virtiofsd     # the file server that gives a VM its world's files
make microvm                       # download the pinned hypervisor and guest kernel, verify their SHA-256
sudo POLO_ISOLATION=microvm POLO_MICROVM_DIR=$PWD/.cache/microvm/amd64 \
     POLO_ROOTFS_DIR=$PWD/.cache/rootfs POLO_STATE_DIR=/var/lib/polod $(which polod) &
sudo -E env PATH=$PATH make demo ISOLATION=microvm    # the same story, every world a VM
```

`polo` is used the same way in both modes. On a machine with KVM, `make
check` runs the acceptance tests for A4 to A14 a second time in this mode and
reports the result as A16; without KVM, A16 is SKIPPED. The hypervisor is
Cloud Hypervisor and the guest kernel is Ubuntu's, both pinned in
`internal/microvm/pins.json`. `docs/DESIGN.md` section 4.7 describes the
mode and its limits: amd64 only, and built and tested on one kind of host.

## Documents

- `docs/DESIGN.md`: the v0.3 design and how slice 1 implements it.
- `docs/THREAT_MODEL.md`: what each control claims, and what it does not.
- `docs/ROADMAP.md`: what is deliberately not in this slice.
- `docs/STATUS.md`: what was built, what was cut and why.
- `POLOOS_BRIEF.md`: the specification this slice was built from.

## Licence

Apache-2.0. See `LICENSE`.
