# PoloOS status

Slice 1 of v0.3. This file is updated in the same commit as each milestone.

## Environment this slice was built and tested on

- Linux x86_64, kernel 6.18, as root on a disposable cloud VM. No container
  runtime was needed.
- Go 1.27.4 (the current stable release), `CGO_ENABLED=0`, standard library
  only. The VM came with Go 1.24.7; `go.mod` names the 1.27.4 toolchain and
  the `go` command fetched it from the Go module mirror.
- `/dev/kvm` is absent, so the microVM stretch goal (S1, A16) cannot run here.
- The kernel has no IPv6. IPv6 address rules are covered by unit tests on the
  address classifier, not by live connections.

## Milestones

| Milestone | State |
|---|---|
| M0 Repository | done |
| M1 Record | not started |
| M2 Worlds | not started |
| M3 Gatekeeper | not started |
| M4 Vault and surrogates | not started |
| M5 Approvals and grants | not started |
| M6 Taint and quarantine | not started |
| M7 Connectors, outbox, journal | not started |
| M8 Agent API and demo | not started |
| M9 Close out | not started |
| S1 MicroVM mode | not built: `/dev/kvm` is absent on the build machine |
| S2 MCP | not started |

### M0 Repository

**Built.** The brief, committed unchanged. `README.md`, `LICENSE`
(Apache-2.0), `CLAUDE.md`, `Makefile` with `build`, `test`, `check`, `demo`
and `rootfs` targets, a dev container definition, the `check` workflow,
`.gitignore`, and the four documents under `docs/`. Skeleton `polod` and
`polo` commands that build statically for linux/amd64 and linux/arm64. The
pinned Ubuntu Base 24.04.5 images for both architectures
(`internal/rootfs/pins.json`) and `tools/fetchrootfs`, which downloads an
image and checks it against the pin and against Ubuntu's published
`SHA256SUMS`. `tools/checksummary`, which turns the test run into one line per
acceptance criterion. Acceptance tests for A1 (repository) and A2 (build), and
a test that the working name appears only in its five permitted forms.

**Cut.** Nothing. `make demo` exists as a target but has nothing to run until
M8.

## Acceptance criteria

`make check` prints the authoritative list. As of this commit:

| Criterion | State |
|---|---|
| A1 Repository | PASS |
| A2 Build | PASS |
| A3 to A15 | no tests yet |
| A16 MicroVM (stretch) | will be SKIPPED: `/dev/kvm` is absent |

## Delegation

One line for each subagent or workflow stage that was started, with the task,
the model asked for, and why.

none
