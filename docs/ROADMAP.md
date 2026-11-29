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
  It needs `/dev/kvm`. Built, with Cloud Hypervisor, for amd64:
  `docs/DESIGN.md`, section 4.7. What it leaves for later is listed below.
- **S2. MCP.** Serve the agent API as an MCP server as well, following the
  current MCP specification. Built: `docs/DESIGN.md`, section 10.1. What it
  leaves for later is listed below.

## After slice 1

Left out of microVM mode (S1), on purpose or for want of a machine to test
on:

- arm64. The hypervisor has an arm64 build and Ubuntu an arm64 kernel, but
  there are no pins for them and nothing here was run on such a host.
- A system-call filter of the launchers' own for the file server and the
  VM monitor. Today each has the filter its program installs for itself and
  no other. And a `/proc` for the file server that shows only its own
  entries: the `virtiofsd` used here reads one kernel limit from the whole
  one when it starts.
- A pinned `virtiofsd`, built from source or taken from a pinned package,
  instead of whatever the host has.
- Resource limits on a world's cgroup, and a VM size per world instead of
  one size for all.
- Snapshots of a VM's memory, so that a checkpoint could include running
  processes and a rollback would not restart the world.
- Shared writable memory mappings of files on a world's root. They need the
  guest to cache file data, and `polod` writes to the same files from the
  host; either `polod` learns to tell the guest what it changed, or a world's
  writable layer moves into the VM as a disk.
- A leaner guest: a kernel built for the purpose instead of a distribution
  kernel with four modules, and a start time well under a second.
- A second hypervisor. The design does not depend on Cloud Hypervisor beyond
  `internal/world/microvm.go`: Firecracker has no virtio-fs, so a world's
  files would have to reach its VM some other way.
- Running the demo and the whole acceptance suite in microVM mode on more
  than one kind of host.

Left out of the MCP endpoint (S2), on purpose:

- Anything but tools. No resources, prompts, completions or subscriptions;
  the list of tools never changes while `polod` runs.
- Connectors as tools of their own. `connector_call` takes the connector and
  the action as arguments; a tool per action, with a schema from the
  connector's manifest, would read better to a model.
- Streaming answers. Every answer is one JSON object. A held action is
  followed with `outbox_status`, not with a stream.
- The protocol's authorization framework. The endpoint has no credentials to
  check: a world is identified by the listener its request arrives on.
- Earlier protocol revisions. A client that needs the `initialize` handshake
  is told which revision to speak and is not served.

Hardening that the design calls for and slice 1 does not have:

- A system-call filter and resource limits (CPU, memory, disk, process count)
  for namespace mode, which stays a development boundary regardless.
- A distinct host id range per world, which would also give each world its
  own share of what the kernel counts per user id, the quota of keys among
  them.
- No core dumps from a world, or from the host processes of a VM world, to
  a core dump handler of the host.
- Record keys in a TPM, and signed heads witnessed outside the host.
- Response scanning for reflected credentials.
- Incremental checkpoints (block-level or reflink snapshots) instead of a
  copy of the writable layer, so that checkpoints can be continuous.
- Policy conditions on labels, and tuning of approval prompts for agents that
  are tainted most of the time.
- Idempotency support negotiated with connectors, so that a delivery that was
  interrupted can be retried safely.
- Protocols beyond HTTP and HTTPS, each with its own gatekeeper support.
