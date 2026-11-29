# PoloOS roadmap

Slice 1 proves the security model end to end on an ordinary Linux host with a
scripted agent and fake outside services. This file records what slice 1
leaves out on purpose, and what comes after.

## Not in slice 1

These are part of the v0.3 design (see `docs/DESIGN.md`) and are **not built**
in this slice:

- Bootable immutable host image and its updates.
- TPM-sealed keys and measured boot.
- Enrolment and account linking by scanned code.
- The approval app. (`polo`, the command-line tool, stands in for it.)
- Agent identity certificates and fleet policy distribution.
- Suspend and wake of idle worlds, and checkpoints of process memory.
- Real mail, calendar or payment connectors.
- Running a real agent harness or language model.
- Confidential VMs.

## Stretch goals of slice 1

- **S1. MicroVM mode.** One microVM per world with Firecracker or Cloud
  Hypervisor, selected by `POLO_ISOLATION=microvm`, passing the same
  acceptance criteria as namespace mode. This is the production boundary.
  It needs `/dev/kvm`; `docs/STATUS.md` says whether it was built.
- **S2. MCP.** Serve the agent API as an MCP server as well, following the
  current MCP specification.

## After slice 1

Hardening that the design calls for and slice 1 does not have:

- A system-call filter and resource limits (CPU, memory, disk, process count)
  for namespace mode, which stays a development boundary regardless.
- A distinct host id range per world.
- Record keys in a TPM, and signed heads witnessed outside the host.
- Response scanning for reflected credentials.
- Incremental checkpoints (block-level or reflink snapshots) instead of a
  copy of the writable layer, so that checkpoints can be continuous.
- Policy conditions on labels, and tuning of approval prompts for agents that
  are tainted most of the time.
- Idempotency support negotiated with connectors, so that a delivery that was
  interrupted can be retried safely.
- Protocols beyond HTTP and HTTPS, each with its own gatekeeper support.
