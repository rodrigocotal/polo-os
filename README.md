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

**Isolation in this slice uses Linux namespaces, which share the host kernel.
That is a development boundary. The production boundary is a microVM per
world.** See `docs/THREAT_MODEL.md` before relying on anything here.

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

`make rootfs` is the only step that uses the network. After it has run once,
everything else works offline.

## Documents

- `docs/DESIGN.md`: the v0.3 design and how slice 1 implements it.
- `docs/THREAT_MODEL.md`: what each control claims, and what it does not.
- `docs/ROADMAP.md`: what is deliberately not in this slice.
- `docs/STATUS.md`: what was built, what was cut and why.
- `POLOOS_BRIEF.md`: the specification this slice was built from.

## Licence

Apache-2.0. See `LICENSE`.
