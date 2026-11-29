# Working on PoloOS

Read `POLOOS_BRIEF.md` first. It is the specification. This file is the short
version of how to build, test and behave in this repository.

## Build and test

```sh
make build     # static polod, polo and helpers for linux/amd64 and linux/arm64 -> bin/
make test      # unit tests, no root needed
make rootfs    # fetch + verify the pinned Ubuntu 24.04 base image -> .cache/rootfs/
make microvm   # fetch + verify the pinned hypervisor and guest kernel of microVM mode -> .cache/microvm/
make check     # as root: gofmt, build, every test, one summary line per acceptance criterion
make demo      # as root: the scripted end-to-end story
go vet ./...   # must print nothing
gofmt -l .     # must print nothing
```

Run one acceptance criterion while working (as root):

```sh
go test -count=1 -v -run 'TestA04_' ./test/...
```

Layout:

- `cmd/polod`, `cmd/polo`: the two binaries. Other `cmd/` directories are test
  and demo helpers (fake services, the scripted agent, the demo runner, the
  stand-in for a taken-over host process of a VM world).
- `internal/`: the parts of `polod`. Anything on a trust boundary lives here.
- `test/repo`: acceptance tests A1 and A2. `test/acceptance`: A3 onwards.
  They run inside a throwaway mount, network and PID namespace.
- `tools/`: `fetchrootfs` (the only code that downloads) and `checksummary`.
- Acceptance tests are named `TestA<nn>_...`; `tools/checksummary` maps them
  to criteria. A skipped test is never a pass.

## Rules

- **Platform.** Linux on amd64 and arm64, kernel 6.1 or later. The integration
  tests need root, namespaces, overlayfs and control of network interfaces. If
  you are not on Linux, build and test inside a privileged Linux container or
  VM, using a runtime that is already installed. If none is installed, stop
  and ask before installing anything. If you are already root on a Linux
  machine, such as a cloud session VM, build and test directly on it.
  MicroVM mode needs an amd64 host with `/dev/kvm` and `virtiofsd`. Where
  there is no `/dev/kvm` it cannot run and A16 is SKIPPED; the `check`
  workflow's machine has it, and that is where the mode is tested.
- **Overlay inside containers.** Overlayfs cannot use an upper directory that
  is itself on overlayfs. Keep the state directory on a volume or tmpfs. The
  tests mount their own tmpfs for this.
- **Language and dependencies.** Go, current stable release, `CGO_ENABLED=0`.
  Code that runs inside `polod` uses the standard library only. If you believe
  an exception is needed, justify it in `docs/DEPENDENCIES.md` first. Policy
  files and connector manifests are JSON.
- **Order.** Work through the milestones in order. Commit at the end of each
  one with a message that starts `M<n>:` and update `docs/STATUS.md` in the
  same commit. If there is an `origin` remote, push the working branch after
  each milestone commit.
- **Security tests come first.** Write the acceptance test, watch it fail,
  then build the feature.
- **Never weaken a control to get a pass.** Do not skip, delete or loosen a
  test or an isolation check. If something cannot be met, write the evidence
  in `docs/BLOCKERS.md` and tell the user.
- **No real accounts or data.** Tests use local fake services and secrets
  generated at test time. Fake "outside" services live on the documentation
  address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) so the
  private-address checks are exercised without special cases.
- **Stay in this folder.** Do not touch files outside it, apart from temporary
  test state under the system's temporary directories. Do not install
  software on the user's own computer without asking. Inside a disposable
  cloud VM or dev container you may install build and test tools with the
  system package manager; list them in `.devcontainer/`. Push only to
  `origin` and only the working branch. Do not add a remote, open a pull
  request, change repository settings or publish anything without asking.
- **Downloads.** The only downloads are the Go toolchain if it is missing,
  the Ubuntu 24.04 base root filesystem for each architecture, pinned by
  SHA-256 in `internal/rootfs/pins.json` and checked against Ubuntu's
  published checksums, and, for microVM mode, the Cloud Hypervisor binary and
  two Ubuntu kernel packages, pinned by SHA-256 in
  `internal/microvm/pins.json` (the packages are also checked against
  Ubuntu's published package index). `make check` fetches the microVM files
  only on a machine that has `/dev/kvm`.
- **Current specifications.** Where you rely on an outside specification or a
  tool's behaviour, check its current documentation. Do not rely on memory.
- **The name.** Use the working name only as `PoloOS`, `polod`, `polo`,
  `gate.polo.internal` and the `POLO_` prefix. A test enforces this.
- **Trust boundaries.** Nothing inside a world is trusted. Real secrets,
  grants, the approval channel, the journal and the record live in `polod`.
  A world has exactly one network path: to the gatekeeper. Namespace mode is
  a development boundary; do not claim more in code comments or docs. In
  microVM mode the VM monitor and the file server work for the guest and are
  trusted no more than the world; `docs/DESIGN.md` section 4.7 says what
  that mode rests on, and nothing may claim more than it does.

## Models for subagents and workflows

Whenever you start a subagent, a workflow or a teammate, choose its model for
the task. Do not let it inherit yours by default.

- `haiku` for finding and reading: searching the repository, reading logs and
  test output, summarising, mechanical edits with one right answer.
- `sonnet` for building to a clear specification: routine implementation,
  test scaffolding, the fake services, fixtures, documentation.
- The strongest model you have for judgement: your own model (leave `model`
  unset) or `opus`. Use it for design decisions, for all code on a trust
  boundary (worlds, gatekeeper, vault, approvals and grants, taint, outbox,
  journal, record), for debugging a failing isolation test and for every
  review.
- A smaller model never has the last word on a trust boundary. That code is
  written or reviewed on the strongest model before it is committed.
- Keep the "Delegation" section in `docs/STATUS.md` current: one line for each
  subagent or workflow stage, with the task, the model asked for and why.
  Write "none" if you started none. If the model was fixed by configuration,
  or replaced because it was unavailable, say so there.

## Report

End every turn with one line: the current milestone and how many acceptance
criteria pass. If you started subagents or workflow stages in that turn, add
the task and model of each.
