# PoloOS status

Slice 1 of v0.3. This file is updated in the same commit as each milestone.

## Environment this slice was built and tested on

- Linux x86_64, kernel 6.18, as root on a disposable cloud VM. No container
  runtime was needed.
- Go 1.27.4 (the current stable release), `CGO_ENABLED=0`, standard library
  only. The VM came with Go 1.24.7; `go.mod` names the 1.27.4 toolchain and
  the `go` command fetched it from the Go module mirror.
- `/dev/kvm` is absent, so microVM mode (S1) cannot run here and A16 is
  SKIPPED here.
- The `check` workflow also runs `make check` from a clean checkout on
  GitHub's Ubuntu 24.04 runner for every push (x86_64, kernel 7.0, 4 CPUs,
  KVM nested in a cloud VM). That machine has `/dev/kvm`: it is where
  microVM mode was built against and where A16 runs. See `docs/BLOCKERS.md`
  for what follows from not having it on the build machine.
- `virtiofsd` 1.10.0 from Ubuntu's packages was installed on the build
  machine to try the file server's sandbox without a VM. It is listed in
  `.devcontainer/Dockerfile`.
- The kernel has no IPv6. IPv6 address rules are covered by unit tests on the
  address classifier, not by live connections.

## Milestones

| Milestone | State |
|---|---|
| M0 Repository | done |
| M1 Record | done |
| M2 Worlds | done |
| M3 Gatekeeper | done |
| M4 Vault and surrogates | done |
| M5 Approvals and grants | done |
| M6 Taint and quarantine | done |
| M7 Connectors, outbox, journal | done |
| M8 Agent API and demo | done |
| M9 Close out | done |
| S1 MicroVM mode | built: for amd64 hosts with KVM, with Cloud Hypervisor; tested on the `check` workflow's machine, because the build machine has no `/dev/kvm` |
| S2 MCP | built: the agent API is also served as an MCP server, at `http://gate.polo.internal/mcp` |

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

**Cut.** Nothing. `make demo` existed as a target from the start; the demo
itself came with M8.

### M1 Record

**Built.**

- `internal/canon`: the canonical JSON encoding that is hashed and signed
  (sorted keys, minimal escaping, integers only).
- `internal/record`: the append-only JSON Lines log. Each entry carries seq,
  time, type, world, payload, the previous entry's hash and its own SHA-256
  hash over the canonical encoding. Every append is followed by a new signed
  head (Ed25519) that replaces `head.json`, so the head always covers the
  last entry. The key is created on first start and kept in a root-only file.
- The verifier names the first bad entry by position, detects entries removed
  after the signed head, an unsigned tail, a missing head and a wrong key.
  A unit test flips every single bit of a record file and checks that each
  flip is caught and attributed to the right entry.
- `polod` refuses to start on a record that does not verify. The one accepted
  trace of an unclean stop (a single entry whose head was not yet signed, or
  a torn final line) is kept or cut and then recorded as `record.recover`.
- A guard against secrets: the vault registers real secret values with the
  record, and an entry whose payload would contain one is written with a
  redaction notice instead.
- The `polod` daemon skeleton (state directory, single-instance lock, owner
  socket with a peer-credential check) and the `polo` commands `status`,
  `log verify`, `log export`, `log note`, `log tail` and `log pubkey`.
  `polo log verify` runs the verification in the `polo` process, on a
  consistent copy, and works offline on an export.
- `internal/testbed`: the sandbox (fresh mount, network, PID, IPC and UTS
  namespaces, state on tmpfs) that the acceptance tests and the demo run in.
- The fake services `fakemail` and `fakeweb` (see Delegation). They are test
  fixtures for later milestones.

**Cut.** Nothing from the brief. Two limits are stated in
`docs/THREAT_MODEL.md` rather than solved: an attacker with root on the host
can read the signing key, and rolling the record and its head back together
is only visible to someone who kept a later head.

### M2 Worlds

**Built.**

- `internal/rootfs`: unpacks the pinned Ubuntu Base 24.04.5 tarball once,
  after checking its SHA-256 against the compiled-in pin, with every user and
  group id shifted into the range a world's user namespace maps.
- `internal/worldinit`: the first process of a world. `polod` re-executes
  itself in new user, mount, PID, UTS, IPC, network and cgroup namespaces. The
  init builds `/proc`, a small `/dev` and `/run`, calls `pivot_root`, forbids
  new namespaces, drops the capability bounding set to twelve capabilities,
  sets `no_new_privs`, makes itself non-dumpable, and then starts commands on
  request, so that every process of a world is created inside it.
- `internal/world`: the world manager. Create, start, stop, exec, checkpoint
  (the world is frozen through its cgroup while its writable layer is
  copied), rollback (the tree hash after rollback is compared with the hash
  stored at the checkpoint and both are recorded), fork (a new world on the
  parent's layers at a checkpoint), diff, merge (refused on conflict, with the
  paths listed, and nothing applied), discard.
- Root inside a world is host id 2000000. The world's network namespace has a
  loopback interface and nothing else; `polod` adds the gate address from the
  outside. The world's init and all its processes die with `polod`.
- `internal/netcfg`: loopback up, add an address, run a function in another
  network namespace, with system calls only.
- Host-side access to a world's files never follows a symbolic link and
  never builds a path that grows with the tree: directories are opened one
  relative to the other (`walk.go`), and a merge writes through `os.Root`.
  A link planted by a world cannot redirect a read or a write of `polod`, and
  a tree of any shape is read in time linear in its size.
- Rollback and merge survive `polod` stopping in the middle: a note on disk,
  layers exchanged in one step, a merge undone from a copy of the parent's
  layer (`recover.go`). These two points were reworked after the review; see
  "Review findings".
- `polo world create|list|show|start|stop|exec|checkpoint|rollback|fork|diff|merge|discard|hash`.
- Acceptance tests A4 (isolation), A5 (rollback) and A6 (forks), each with
  positive controls, plus tests for a killed `polod` and a restarted one.

**Cut, and why.**

- **Process memory is not checkpointed.** A rollback stops the world's
  processes and starts the world again. (Out of scope for this slice.)
- A checkpoint is a full copy of the writable layer, not an increment, and a
  world keeps at most 64. Good enough to prove rollback; continuous
  checkpoints need block-level snapshots (see `docs/ROADMAP.md`).
- Merge carries file content, type, owner, mode and (for regular files) time.
  It does not carry extended attributes or hard-link identity.
- A merge copies the parent's whole writable layer first, so that it can be
  undone. That costs as much as a checkpoint.
- A tree nested more than 100,000 directories deep, or a directory with more
  than a million entries, is refused by checkpoint, hash, diff and merge, to
  bound what reading it costs `polod`. Such a world can still be rolled back
  to an earlier checkpoint, and discarded.
- No system-call filter and no CPU, memory or disk limits. Namespace mode is
  a development boundary; the brief asks for namespaces, `pivot_root` and a
  reduced capability set, and that is what there is.
- All worlds share one host id range. Worlds are separated from each other by
  their namespaces.
- Worlds stay stopped after a restart of `polod` until the owner starts them.

### M3 Gatekeeper

**Built.**

- `internal/policy`: the rule book. Ordered JSON rules that match on world,
  scheme, host, port, method and path and return allow, ask or deny; the first
  match decides and no match means deny. Unknown fields are errors.
- `internal/gate`: the gatekeeper. Each world's proxy and agent API listeners
  are created inside the world's network namespace and served on the host, so
  a connection's world is known from its listener.
  - Forward proxy for HTTP, and for HTTPS through `CONNECT` with TLS
    interception: the gatekeeper answers the handshake with a certificate from
    the install's own authority (created on first start; its key is a 0600
    file in `polod`'s state and never leaves `polod`), reads the request,
    decides, and makes its own verified TLS connection to the destination.
    There are no blind tunnels.
  - A refusal is HTTP 403 with a JSON body: decision, cause, detail, the
    request as understood, and what the agent can do next.
  - Paths that the gatekeeper and a service could read differently (encoded
    separators or dots, dot segments, empty segments, backslashes, control
    characters) are refused, so a path rule cannot be sidestepped.
  - Private-address protection: the gatekeeper resolves a name itself, once,
    and only after the request is allowed (a denied request causes no DNS
    query); refuses loopback, private, link-local, multicast, metadata and
    other special addresses, also when only one of several answers is special
    or when an IPv4 address is embedded in an IPv6 one; and connects by
    literal address to what it checked, with a second check on the socket
    before `connect`. It never follows redirects.
  - Circuit breaker: three denials in a row or twenty in a session pause the
    world's egress, record it and raise an alert on the owner socket. The row
    is broken only by a request that actually went out. The pause survives a
    restart of `polod`; only `polo world resume` lifts it.
- `polo policy set|show`, `polo alerts list`, `polo world resume`,
  `polo gate ca`, `polo world put` (copy a host file into a world).
- The world's trust store is exactly the install's authority certificate.
- `cmd/scriptedagent fetch`: the in-world HTTP client the tests use.
- Test fixtures: a fake resolver, a certificate authority for the fake
  services, and launchers for `fakeweb` and `fakemail`. The sandbox binds its
  own `/etc/resolv.conf` and `/etc/hosts`, so `polod` runs with its ordinary
  resolver and trust-store code paths.
- Acceptance tests A7, A8, A9 and A12. For A9 there are live servers behind
  loopback, private, link-local and metadata addresses that `polod` could
  reach; they accepted no connection.

**Cut, and why.**

- HTTP/1.1 only, towards the world and towards the outside; no protocol
  upgrades (WebSocket). Enough for the slice, and it keeps one request equal
  to one decision.
- A request body is read in full before the decision and is limited to 8 MiB.
- An "ask" is answered with a refusal that names the cause
  `approval_required`. Approving comes with M5.
- The agent API has `GET /v1/rules` only; the rest comes with M5 to M8.
- Alerts are a list the owner reads (`polo alerts list`), not a pushed stream.
- IPv6 destinations are covered by unit tests on the address rules only: the
  build machine's kernel has no IPv6.

### M4 Vault and surrogates

**Built.**

- `internal/vault`: secrets encrypted at rest with AES-256-GCM under a key in
  a root-only file. The ciphertext is bound to the secret's name, host, port
  and header, so an entry of the vault file cannot be re-pointed. Each secret
  has one destination (a host and port, HTTPS only) and one header.
- A world gets a random surrogate per secret (`sgt_` and 40 hex digits),
  offered as an environment variable (`POLO_SECRET_<NAME>`) and in
  `/run/polod/secrets.json`. A surrogate is bound to its world.
- The gatekeeper looks for surrogates in every part of a request (header
  names and values, the URL raw and decoded, the body). In the bound header
  of an allowed HTTPS request from its own world to the bound destination,
  the surrogate is replaced by the real value in the copy that leaves.
  Anywhere else it is refused with cause `surrogate_misuse`, whatever policy
  says, recorded by the secret's name, and counted by the circuit breaker.
- Responses from a destination that has secrets are searched for those
  secrets, and a reflected secret is replaced by the world's surrogate before
  the response reaches the world.
- The record never holds a secret (every value is registered with the
  record's guard before it can be used) and never a surrogate token.
- `polo vault put|list|rm|bind|unbind`. A secret's value is read from
  standard input and never appears in a command line.
- Acceptance tests A10.

**Cut, and why.**

- A secret travels in one request header. Credentials that belong in a URL,
  a body or a composed value (HTTP Basic) are not supported; they would need
  per-destination templates.
- The response guard catches a secret reflected as it is. An encoded or
  transformed reflection is not caught (`docs/THREAT_MODEL.md`).
- A fork does not inherit its parent's bindings. The owner binds a secret to
  the worlds that need it; a quarantine fork can never be bound.

### M5 Approvals and grants

**Built.**

- `internal/grants`: pending approvals and grants, persisted in `polod`'s
  state and keyed to a world. An "ask" files an approval that carries the
  full request (method, URL, headers with surrogates masked, the purpose the
  agent states, the size, hash and start of the body, the world's labels).
  The agent gets a refusal that names the approval and says to retry after
  the owner has decided; it can read the status of its own approvals and
  nothing else.
- A yes becomes a grant bound to world, scheme, host, port, method, path and
  purpose, matched exactly. Scopes: `once` (one request, and exactly the one
  shown: same query and body; finding and using it is one atomic step),
  `task` (until the world's current task ends), `until` a time, `standing`.
  For scopes wider than `once` the owner may give a path pattern, which must
  cover the request that was shown.
- Delegation through the agent API: a world may pass one of its grants to one
  of its own forks (never a quarantine fork) with the same or a narrower scope
  and the same or an earlier expiry. A delegated grant is valid only while
  every grant above it is; a delegated `once` shares its single use with the
  grant it came from; revoking a grant revokes everything delegated from it.
- `polo approvals list|show|approve|deny`, `polo grants list|revoke`,
  `polo world task`. Everything shown that came from a world is made safe
  for a terminal.
- Agent API: `GET /v1/approvals`, `GET /v1/approvals/{id}`, `GET /v1/grants`,
  `POST /v1/grants/{id}/delegate`; `GET /v1/rules` now lists pending
  approvals and grants.
- Acceptance tests A11, including six racing copies of a once-approved
  request (exactly one goes out) and 13 attempts from inside two worlds to
  approve, mint a grant or change policy.

**Cut, and why.**

- A request that needs approval is refused at once and retried by the agent
  after the decision; the gatekeeper does not hold connections open while the
  owner thinks.
- A world's "task" is a name the owner sets (`polo world task`); a fork's
  task is its whole life. There is no task model beyond that in this slice.
- A world may have 32 approvals waiting; more are refused as denials.

### M6 Taint and quarantine

**Built.**

- Labels are kept per world by `polod`. The gatekeeper labels a world
  `untrusted` when a response from a destination the policy does not mark
  trusted is about to be handed to it (before the first byte), and `private`
  for a response from a private connector. Each new label is written to the
  record with its cause.
- While a world is `untrusted`, an "allow" from policy becomes "ask", except
  `GET` and `HEAD` to trusted destinations. Grants still apply. Denials stay
  denials. The owner sees the world's labels on the approval.
- Labels are stored with every checkpoint, inherited by a fork from the
  checkpoint it is made from, restored by rollback (so a rollback to a
  checkpoint taken before the label clears it, and going back to a later one
  brings it back), and carried to the parent by a merge. Nothing a world can
  reach removes a label.
- Quarantine forks: `POST /v1/forks` on the agent API creates and starts a
  fork with no surrogates (a secret cannot be bound to it either) and a
  read-only policy (only `GET` and `HEAD`, where policy allows them; anything
  that would need the owner is denied, since a quarantine fork cannot put
  prompts in front of the owner). The fork hands in one JSON result with
  `POST /v1/result`; `polod` checks it against the schema the parent
  supplied; the parent fetches it with `GET /v1/forks/NAME`.
- `internal/schema`: the result schema, a strict subset of JSON Schema in
  which every field needs a type and a bound. A result of typed, bounded
  fields (and at most 4096 bits in total) does not label the parent; a schema
  with a free-text field, or room for more, labels the parent `untrusted`
  when it fetches the result.
- Acceptance tests A13.

**Cut, and why.**

- `private` has no effect on decisions by itself in this slice. It is
  tracked, shown to the owner on approvals, stored with checkpoints,
  inherited by forks and carried by merges and fork results.
- A quarantine fork that has read untrusted content cannot fetch from other
  untrusted destinations afterwards (that would need the owner). A task that
  needs several untrusted pages needs several forks.
- The agent asks for quarantine forks only. Ordinary forks are made by the
  owner (`polo world fork`).

### M7 Connectors, outbox, journal

**Built.**

- `internal/connector`: connector manifests in JSON. Base address, the secret
  it uses, whether it is private, and actions with a method, a path pattern
  and a class: `reversible` (with the inverse request, which may refer to the
  service's answer as `{result.field}`), `refundable`, or `final` (with a hold
  period). Actions that only read have no class. A parameter is one plain
  path segment, and so is anything an inverse takes from a service's answer.
- Calling a connector: `POST /v1/connectors/NAME/ACTION` on the agent API.
  `polod` builds the request with the world's surrogate and puts it through
  the gatekeeper's decision pipeline, the same as a proxied request, so
  policy, taint, approvals, grants, the surrogate check and the address check
  all apply. The gatekeeper makes the outside call.
- `internal/outbox`: allowed `final` actions wait for their hold period. The
  owner can cancel or release them (`polo outbox list|cancel|release`); the
  agent API can only read the state of the world's own items. The state
  `delivering` is on disk before a request leaves, and only a `held` item is
  ever picked up, so an action is sent at most once: not twice by racing
  releases, not again after a restart, not again after `polod` was killed
  during the hold or during the delivery. A delivery that failed before a
  connection existed is retried; one that may have arrived without an answer
  becomes `uncertain`, raises an alert and is never resent.
- `internal/journal`: every outside effect with its class and status, also in
  the record. Writes through the proxy outside any connector are journalled
  as `final`. `polo journal list`.
- `polo world rollback` now restores the files, cancels what the world still
  has in the outbox, sends the inverse of each reversible effect made after
  the checkpoint (newest first), revokes grants given after the checkpoint,
  and prints the rest in groups: needs the owner, cannot be undone, cancelled
  while held. The groups are in the rollback's record entry too.
- The `private` label: a response from a private connector labels the world,
  and so does a request to the same service through the proxy.
- `polo connector add|list|show|rm`.
- Acceptance tests A14: held then delivered once; cancel; four racing
  releases; clean restart and kill during the hold; kill during the delivery;
  a service that hangs up without answering; a service that is down and comes
  back; rollback with one effect of every kind; a connector call that asks,
  is approved once, held and delivered. A13 gained the `private` label test.
  Each property was also checked by breaking the code on purpose (no hold,
  cancel ignored, inverse skipped, double send, resend after restart) and
  seeing the tests fail.

**Cut, and why.**

- "Exactly once" has one window that cannot be closed from `polod`'s side: a
  crash or a lost connection between sending a delivery and storing the
  answer. `polod` then does not know, says so (`uncertain`, with an alert),
  and does not send again. Deliveries carry an `Idempotency-Key` so that the
  owner could repeat one by hand against a service that honours it.
- An action is decided when it is requested, not again when it is delivered.
- The journal is per world: rolling back a world does not undo what its forks
  did, also after a merge.
- Deliveries run one at a time. The outbox and journal files are not pruned.
- A connector's credential travels in one header (see M4).

### M8 Agent API and demo

**Built.**

- The agent API at `http://gate.polo.internal/`, complete: read the rules
  that apply (policy summary, labels, pending approvals, grants, connectors),
  call a connector, ask for a fork with a task and a result schema, fetch a
  fork's result, ask for a checkpoint (`POST /v1/checkpoints`), send a report
  to the owner (`POST /v1/reports`). The earlier milestones built the first
  four; this one added the last two.
- Reports: `polo reports list|show`. A report is shown with the labels its
  world had when it wrote it, marked as unverified, with terminal control
  sequences made harmless. A quarantine fork cannot report.
- The agent's own command: `polo world agent NAME -- COMMAND`. `polod` starts
  it in the forks the world's agent asks for, records its start and exit, and
  reports a fork whose agent ended without a result as failed.
- `cmd/scriptedagent`, the scripted agent (no language model): `fetch`,
  `api`, `delegate` (have a page read in a quarantine fork), `task` (the
  fork's side of that), and `browse`, which reads a page and obeys an
  instruction it finds there, the way a model can be turned.
- The fake services `fakemail` and `fakeweb` (from M1), now with a planted
  instruction in one of `fakeweb`'s pages.
- `cmd/demo` and `make demo`: the six-step story with a transcript in which
  every claim is checked by the program (28 checks). It runs in its own
  sandbox with no network but the fake services.
- Acceptance tests A15 for the demo and for the agent API's new pieces.

**Cut, and why.**

- The scripted agent's task language is one verb: read a page and return
  three typed facts about it. Enough to show a quarantine fork doing work.
- Reports are a list the owner reads, like alerts; nothing is pushed.
- An agent's output in a fork is dropped; a quarantine fork's only word is
  its result.
- The agent API was plain HTTP and JSON only at this point. Stretch S2, the
  same API as an MCP server, came after M9; see its own section below.

### M9 Close out

**Built.**

- `make check` builds both binaries for both architectures, fetches and
  verifies the pinned base image if it is not there, runs every test, and
  prints one summary line per acceptance criterion (`tools/checksummary`). A
  skipped test never counts as a pass; A16 alone may be SKIPPED, and only
  with the reason the brief allows. Run from a clean checkout of this commit
  on the build machine it prints A1 to A15 as PASS and A16 as SKIPPED, and
  exits 0.
- The test that the documents listed in M0 are complete (the second half of
  A15): what the brief asks of each file, a claim and a non-claim for every
  control in the threat model, built and cut for every milestone here, a
  result for every criterion, and task, model and reason for every subagent.
- The documents, finished: `README.md` (with a section on using the tools by
  hand), `docs/DESIGN.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, this
  file, and `docs/BLOCKERS.md`.

**Cut, and why.**

- **S1, microVM mode, was not part of this milestone.** The build machine
  has no `/dev/kvm`, so at this point it had not been built, A16 was SKIPPED
  here and FAIL on machines with `/dev/kvm`. It was built afterwards on a
  machine that has KVM; see the section S1 below.
- **S2, the agent API as an MCP server, was not part of this milestone.** It
  is additive and was left for after the required criteria. It was built
  next; see the section S2 below.
- The `check` workflow uses `actions/checkout@v4` and `actions/setup-go@v5`.
  They work; GitHub runs them with a deprecation warning about their Node
  version. They were left as they are.
- **No second independent review.** The isolation code of M2 was reviewed by
  a subagent (see Delegation) and reworked. The trust-boundary code of M3 to
  M8 (gatekeeper, vault, grants, taint, outbox, journal) and the rework of
  M2 were written in the main session on its strongest model, with tests
  first and with each property checked by breaking the code on purpose, but
  they have not had a review by a second reader.

### S1 MicroVM mode

Stretch goal S1: microVM mode with Firecracker or Cloud Hypervisor, selected
by `POLO_ISOLATION=microvm`, passing the same criteria. The owner of this
repository chose Cloud Hypervisor (it has virtio-fs, so a world's files can
stay what they are on the host) and approved its binary as a third pinned
download. The machine this slice was written on has no `/dev/kvm`, so every
run of this mode happened on the `check` workflow's machine: first on a
scratch branch of this repository, which the owner allowed for that purpose,
and then on the working branch.

**Built.**

- `internal/microvm`: the pins (Cloud Hypervisor v55.0; the Ubuntu 24.04
  kernel 6.8.0-31 and four of its modules, from two Ubuntu packages) and the
  builder of the guest's initramfs. `tools/fetchrootfs -microvm` and `make
  microvm` download and verify them; the packages are also checked against
  Ubuntu's package index.
- `internal/worldinit/vm.go`: the init of a world's VM. It is `polod`'s own
  binary run as `/init`: it loads the modules, mounts the world's files as
  the root, builds `/proc`, `/dev` and `/run`, and gives up the same things
  as the init of a namespace world. `internal/worldinit/frame.go` and
  `internal/vsock`: the channel between `polod` and that init.
- `internal/worldinit/host.go`: the launchers of the two host processes a VM
  world has. The VM monitor gets one unprivileged id, no capability in any
  set, an empty network namespace and a file system of six entries. The file
  server gets the world's own unprivileged ids, the capabilities a file
  server needs and no others, an empty network namespace, and a file system
  the launcher makes for it in memory: the world's files, a `/proc` of its
  own, and the files of its own program, each a read-only mount of that one
  file (`internal/microvm/program.go` asks the program's loader which files
  those are). Before it becomes the file server the launcher reads its own
  mount table and stops unless it holds exactly that. Neither process has
  the host's file tree in its mount namespace. The file server did, until
  the review of this code; see "Review findings".
- `internal/world/microvm.go`: starting, stopping and running commands in a
  world that is a VM; the link (a tap device in a network namespace no
  process is in, with `polod`'s two listening sockets); `internal/netcfg`
  gained what that needs. Checkpoint, rollback, fork, diff, merge and
  recovery are unchanged code: a world's files are the same layers on the
  host in both modes.
- `internal/daemon/microvm.go`: what `polod` checks before the first world
  starts in this mode (KVM, the pinned files against their checksums, the
  file server), its own copies of the checked files, and the `microvm.ready`
  entry in the record. `polod` asked for this mode never falls back to
  namespaces.
- A16, as the brief defines it: `TestA16_MicroVM` runs every acceptance test
  of A4 to A14, unchanged, a second time in a sandbox where every `polod`
  runs in microVM mode, and passes only if all of them pass and none is
  skipped. Where a test looks at a world from the host, it asserts what must
  hold in this mode: that the world's two host processes are the only ones,
  that the monitor holds no capability and the file server only its own,
  that both run under `no_new_privs`, a system-call filter and namespaces of
  their own, that neither can name a host file or `polod`'s state, that the
  whole mount namespace of each, seen from the namespace's own root, holds
  what was made for it and nothing else, that neither has a network, and
  that the guest's only route is its link to the gate. When it passes it
  prints what each of those tests recorded in this mode.
- Two tests that need no VM, and so run wherever `make check` does
  (`internal/world/hostjail_test.go`, as root). Each starts a stand-in
  program (`cmd/breakout`) through the real launcher, with the real
  namespaces and ids, in the place of the file server or of the VM monitor.
  The stand-in behaves as if the guest had taken it over: it leaves the
  directory a file server confines itself to, through the descriptor the
  real one keeps and by changing its root again, and then tries to read a
  file of the host, write to a directory of the host that anyone may write
  to, change a file it was given, create namespaces, raise the limit on
  them, mount and unmount. It has no system-call filter, so it can try more
  than the real programs could. The tests pass only if all of that fails
  and what it found is exactly the file system made for it. The launchers
  were then broken on purpose in eleven ways, one at a time (the host's
  tree not dropped, the file system left writable, a file left writable, a
  capability too many, namespaces not forbidden, and so on): each made one
  of the two tests fail.
- A test that a world sees at once what the host writes into it, and the
  host what the world writes: a file rewritten, a name that was missing a
  moment ago, a directory that grew. A16 runs it with every world a VM. It
  was seen to fail there: on a scratch commit that let the guest cache
  files, on purpose, the world still read the old content of a file the
  host had just rewritten, and seven tests of A5, A6 and A14 failed with it.
- Every process `polod` starts for a world, in either mode, is started
  with a new, empty session keyring (`ownSessionKeyring` in
  `internal/world`), and the file server's listening socket is made in a
  network namespace of its own that holds nothing. Both came out of a
  second review; see "Review findings". The test bed now starts every
  `polod` with a session keyring that holds a key, as a login session
  might, and a new A4 test looks for that key from inside a world, as root,
  as another user and in a fork, in both modes.
- `internal/sysx/thread.go`: code that changes the namespace of the thread
  it runs on now runs on a thread that ends with it and is never the main
  thread of the process. `polod` uses it where it enters a world's network
  namespace (namespace mode) and where it makes the link's namespace
  (microVM mode), and A4 now checks, in both modes, that no thread of
  `polod` is left in a world's network namespace. See "A failed run" below
  for how this was found.
- A world is the same world in both modes, and a test says so: one made in
  namespace mode is started by a `polod` in microVM mode with every file,
  owner, mode and link as before and the same tree hash, is changed there as
  root and as another user, is rolled back there to a checkpoint made in
  namespace mode, and is started in namespace mode again.
- What a world's host processes print, the guest's console included, is kept
  as a bounded tail for when a start fails, and is read at `polod`'s own
  pace: a guest that floods its console waits, and costs `polod` nothing.
- Unit tests for the parts that need no VM: the frame format and its bounds,
  the host side of a vsock connection against a stand-in hypervisor socket,
  the capability sets, the initramfs builder, the pin checks, the tail
  buffer, the list of files a program needs in order to start. The real
  `virtiofsd` was also started by hand in the launcher's file system on the
  build machine, where it runs but no VM does: it gets as far as waiting
  for a VM to connect.
- `make check` fetches the pinned files on an amd64 machine with `/dev/kvm`
  and nowhere else. `make demo ISOLATION=microvm` runs the demo in this
  mode, and the `check` workflow does that after `make check`. The workflow
  installs `virtiofsd`.

**A failed run, and what it was.** One run of the `check` workflow on
correct code ended with A16 FAIL: three tests in microVM mode reported that
no cgroup hierarchy was mounted. The same code passed in the runs before and
after. The cause was in a test helper added for the review's second finding.
It enters another process's mount namespace on a thread that is then thrown
away; when the Go scheduler happened to give it the main thread of the test
process, that thread could not be thrown away and stayed in the other
namespace, and everything the test process later read through `/proc/self`
described that namespace. The helper now uses `sysx.OnOwnThread`, which
never uses the main thread, and checks afterwards that the test process is
where it was. A unit test calls it 6400 times from 16 goroutines; with the
old pattern that test failed each of the three times it was run. `polod`'s
own code for network namespaces used the same pattern since M2. There the
effect would have been one parked thread of `polod` left in a world's
network namespace, running nothing; no test had noticed. It is fixed the
same way.

**A second failed run.** Another run on correct code ended with all sixteen
criteria PASS and two unit tests of the outbox (M7) failed. Those tests ran
the delivery loop for a fixed fraction of a second and then expected an
item to have been delivered, or not yet: on a machine that stood still for
a moment longer than their margin, they were wrong. They were reproduced on
the build machine under heavy load (4 failures in 6 runs of the package).
They now run the loop until what they expect has happened, and where
something must not happen before its time they compare clock readings
instead of counting on having looked early enough. What they assert is
unchanged, and one assertion is new: the first attempt is not before the
item's release time. Under the same load the package then passed 16 runs
out of 16. Three bounds in other unit tests (`internal/vsock`,
`internal/fakesvc`) were widened for the same reason.

**Cut, and why.**

- **amd64 only.** There are no pins for arm64 and nothing was run there. On
  an arm64 host `polod` refuses the mode, and on an arm64 host with KVM A16
  fails, as it should for a mode that is not built there.
- **It cannot be run where it was written.** No `/dev/kvm` on the build
  machine: A16 is SKIPPED there, as the brief provides, and every result for
  this mode comes from the `check` workflow's machine (Ubuntu 24.04, kernel
  7.0, KVM nested in a cloud VM). It was not run on bare metal or on any
  other host.
- **`virtiofsd` is the host's package, not pinned.** It was built and tested
  with 1.10.0 from Ubuntu 24.04. The record says which binary ran.
- **No system-call filter of the launchers' own.** The monitor and the file
  server each install the filter their program brings, and that is all
  there is between a taken-over one and the host's kernel. The file
  server's `/proc` is a whole one, of its own PID namespace, because
  `virtiofsd` reads a kernel limit there when it starts: it shows no other
  process, and it shows what any unprivileged process can read there about
  the host's kernel and machine.
- **One VM size for all worlds, and no resource limits**, as in namespace
  mode.
- **No memory snapshots.** A checkpoint is of files; a rollback restarts
  the VM.
- **Nothing of a world's files is cached in the guest.** That keeps what the
  guest sees and what `polod` checkpoints and writes the same thing, and it
  costs speed, and with the file server used here it means that a file on
  the world's root cannot be mapped into memory for shared writing: on the
  `check` workflow's machine the call failed with "no such device", while
  files in `/dev/shm` and `/run` could be mapped. `docs/DESIGN.md` section
  4.7 and the roadmap say more.
- **A distribution kernel as guest.** It boots in about a second. A kernel
  built for the purpose would be smaller and faster and is not something
  this slice may download or build.
- **The S2 tests run in namespace mode only.** A16 is A4 to A14; the MCP
  endpoint is the same code in both modes.

### S2 MCP

Stretch goal S2: serve the agent API as an MCP server as well, following the
current MCP specification. The current revision is `2026-07-28`; its text was
read from the specification's repository before any code was written, because
it differs from earlier revisions in the ways that matter here (no
`initialize` handshake, no sessions, request metadata in every request and
mirrored in HTTP headers).

**Built.**

- `internal/mcp`: a server for that revision over Streamable HTTP, for a
  fixed set of tools. `server/discover`, `tools/list`, `tools/call`; the
  required `_meta` fields; the `MCP-Protocol-Version`, `Mcp-Method` and
  `Mcp-Name` headers checked against the body, with the Base64 form of a
  header value decoded first; the error codes and HTTP statuses the
  specification names; `Origin` checked; POST only; no sessions; one JSON
  object per answer. Standard library only.
- `internal/daemon/agent_mcp.go`: 14 tools, one for each call of the agent
  API, at `http://gate.polo.internal/mcp` on each world's own listener. A
  tool call is handed to the handler of the HTTP call it stands for, so
  nothing about what a world may do is implemented twice. A refusal comes
  back as a tool error that carries the agent API's own answer. Input
  schemas are closed and are generated from the same list the arguments are
  checked against. Tool calls are limited per world.
- `scriptedagent mcp`: the scripted agent as an MCP client (`discover`,
  `tools`, `call`, `flood`).
- Tests, written first and seen to fail. Seven acceptance tests (`TestS2_...`
  in `test/acceptance`) run the client inside worlds: discovery and the tool
  list; each tool against the HTTP call it stands for; a connector call that
  asks, is approved, is held and is delivered once; quarantine forks and
  their results; 29 malformed or outdated requests, each with the status and
  code the specification gives it; 22 names of owner-only actions that are
  not tools, other worlds' approvals, grants, outbox items and forks, and
  hostile arguments; the rate limit, per world. Unit tests for the protocol
  package. Each check was then broken on purpose, one at a time (27
  variants): every one made a test fail. One gap was found that way, a limit
  shared between worlds would have gone unnoticed, and the test was
  tightened.
- `make check` runs these tests with the rest. They are not one of the
  sixteen acceptance criteria and have no line of their own in the summary;
  a failure fails the run.

**Cut, and why.**

- Tools only. No resources, prompts or subscriptions: the agent API has
  nothing that would be one.
- One generic `connector_call` tool, not a tool per connector action. A tool
  per action would need input schemas that connector manifests do not carry.
- No streaming and no earlier protocol revisions. A client that sends the
  old `initialize` handshake gets an error that names the revision to speak.
- No authorization framework: a world is known from the listener its request
  arrives on, and holds nothing that could be presented as a credential.
- The `next` hints inside answers still name HTTP calls of the agent API.
  Each tool's description names the call it is, and the server's instructions
  say so; the hints were not rewritten per transport, so that an answer is
  the same bytes whichever way it is asked for.
- Tested with the scripted agent's own client only, written from the same
  reading of the specification as the server. No third-party MCP client or
  SDK was run against it: none is on the build machine and installing one
  was outside what this slice may download.

## Acceptance criteria

`make check` prints the authoritative list, with the evidence for each
criterion in the test output above it. As of this commit, on the build
machine (Linux x86_64, no `/dev/kvm`), and on the `check` workflow's machine
(Linux x86_64 with `/dev/kvm`) where the two differ:

| Criterion | State |
|---|---|
| A1 Repository | PASS |
| A2 Build | PASS |
| A3 Record | PASS |
| A4 Isolation | PASS |
| A5 Rollback | PASS |
| A6 Forks | PASS |
| A7 Default deny | PASS |
| A8 Policy and TLS | PASS |
| A9 Private addresses | PASS |
| A10 Surrogates | PASS |
| A11 Grants | PASS |
| A12 Circuit breaker | PASS |
| A13 Taint | PASS |
| A14 Outbox and journal | PASS |
| A15 Demo and docs | PASS |
| A16 MicroVM (stretch) | SKIPPED on the build machine: `/dev/kvm` is absent, so microVM mode (S1) cannot run there. PASS on the `check` workflow's machine, which has `/dev/kvm`: all tests of A4 to A14 pass there with every world a virtual machine; see `docs/BLOCKERS.md` |

## Delegation

One entry for each subagent or workflow stage that was started, with the
task, the model asked for, and why. Eight subagents were started in the
whole run and no workflow. No model was fixed by configuration or replaced.
The main session, on its own (the strongest) model, wrote everything else
itself, including all code on a trust boundary. No subagent wrote any part
of S1 or S2; two reviewed them, and four read logs.

- **M1, fake services.** Task: build `fakemail`, `fakeweb` and their shared
  request-log package (`cmd/fakemail`, `cmd/fakeweb`, `internal/fakesvc`) with
  unit tests, to a written specification. Model asked for: `sonnet`. Why:
  routine implementation of test fixtures to a clear specification; the code
  is on no trust boundary. The main session read the result before committing
  it and changed the request log so that an entry is on disk before the
  response is sent.
- **M2, security review of world isolation.** Task: an independent,
  adversarial review of the namespace-mode code (`internal/worldinit`,
  `internal/world`, `internal/netcfg`, `internal/rootfs`, the owner socket)
  and of whether the A4 to A6 tests would catch a regression. Model asked
  for: the session's own model (`model` left unset), the strongest available.
  Why: reviews, and everything on a trust boundary, go to the strongest
  model. The reviewer worked on a copy and changed nothing in the repository.
  Outcome: it found no way out of a world (no host file read, no host
  process seen, no network path, no reach to the owner socket), and reported
  two medium and four low findings on how `polod` handles world-controlled
  file trees, plus gaps in the tests. They are listed under "Review findings"
  below with what was done about each.
- **S1 and S2, security review.** Task: an independent, adversarial review
  of the code of microVM mode (the two launchers, `internal/world/microvm.go`,
  the channel to the guest, the guest's init, the pinned files) and of the
  MCP endpoint, and of whether the tests would catch a regression. Model
  asked for: the session's own model (`model` left unset), the strongest
  available. Why: reviews, and everything on a trust boundary, go to the
  strongest model. The reviewer worked on a copy, ran its own experiments
  there, and changed nothing in the repository. Outcome: one high finding,
  shown by experiment (a file server taken over by its guest could read and
  write host files as an unprivileged user), one medium finding (the A4
  check could not have seen it), and two gaps in the tests. It found the
  MCP endpoint and the rest of microVM mode sound. All four are listed
  under "Review findings" below with what was done about each.
- **S1, review of the fix.** Task: a second independent, adversarial review,
  of the file server's new sandbox and what stands next to it: try to get out
  as a file server that the guest has taken over, with no system-call filter;
  judge whether the tests would catch a regression; check the two documents
  for claims the code does not support. Model asked for: the session's own
  model (`model` left unset), the strongest available. Why: a review of
  trust-boundary code, by a reader who was told what the first review had
  found and what the fix does, and nothing of how the fix was arrived at. It
  worked on a copy and changed nothing in the repository. Outcome: it could
  not leave the file server's file system by any way it tried. It found two
  things beside it, both shown by experiment: one medium (a world had
  `polod`'s session keyring, in both modes) and one low (the file server's
  socket belonged to the host's network), and gaps in the tests and documents
  to match. Listed under "Review findings" below.
- **S1, reading logs of the `check` workflow** (four subagents, one for
  each of four sets of runs). Task: fetch the log of a job and quote named
  lines from it: the summary, the demo's output in microVM mode, the
  evidence the tests printed, the output of failed tests. Model asked for:
  `haiku`. Why: finding and reading, with one right answer and nothing to
  judge; they wrote nothing in the repository, and the main session did
  the diagnosing.
  Outcome: the quoted lines. The first also reported that a passing A16
  printed none of the evidence its tests had recorded in microVM mode,
  which is why A16 now prints it.

## Review findings

From the M2 isolation review (see Delegation). The reviewer found no way out
of a world. What it did find, and what was done:

| # | Finding | What was done |
|---|---|---|
| 1 | Medium. A world that nests directories about 2000 deep made `checkpoint` fail (path too long) and made the tree hash take time quadratic in the depth. | Fixed. Every walk of a world's tree is now descriptor-relative, iterative and linear (`internal/world/walk.go`). Hashing a 6000-deep chain went from 53 s to 0.25 s. Test: a world with a 25,000-deep chain and a chain of 255-byte names is hashed, checkpointed, rolled back, forked, diffed, merged and discarded. Found on the way: Go's `os.RemoveAll` keeps one open file per level, so discard would have failed on a tree deeper than the open-file limit; removal now keeps one. Bounded on purpose: 100,000 levels and a million entries per directory, beyond which a tree is refused (not removal). |
| 2 | Medium. `merge` was not atomic: a failure part-way left the parent with some of the fork's files, without its labels and without a record entry. | Fixed. The fork's labels are set and `world.merge.begin` is recorded before the first file is applied; a full copy of the parent's layer is made first, and a merge that fails, or is interrupted by `polod` stopping, is undone from it. Tests: a merge that fails after applying part of the changes; a `polod` started on the state of an interrupted merge. |
| 3 | Low. A world could end itself by sending `TERM`, `INT`, `HUP` or `QUIT` to its init. | Fixed. The init takes and drops every signal. Test: all 64 signals sent to pid 1 from inside; the world carries on, and its own processes still get ordinary signal behaviour. |
| 4 | Low. A crash between the two renames of a rollback left the world without its writable layer; nothing cleaned up at the next start. | Fixed. Layers are exchanged in one step; a note on disk marks an unfinished rollback; the next `polod` cleans up, keeps the labels of both states, records it and alerts the owner to run the rollback again. Test: a `polod` started on the state of an interrupted rollback, and on stray copies. |
| 5 | Low. `polo world exec` has no default time limit, so an init that never reports an exit holds the call. | Kept as it is, on purpose: an owner may run a long command. The call ends when the owner's command goes away (now tested), at `--timeout`, or when the world stops, and 10 seconds after any of those if the init does not answer. |
| 6 | Info. The tree hash did not cover extended attributes or hard-link identity. | Partly fixed. The hash now covers the extended attributes a world can see. Which names are hard links to one file is still not covered; the copy that a rollback restores does preserve hard links (unit test), but the hash would not notice if it stopped doing so. Stated in `docs/THREAT_MODEL.md`. |

Gaps in the tests that the review named, and their state: hostile trees fed
to the host side (added: A5 deep trees; unit tests for the walker, its bounds,
a directory moved during a walk, links out of the tree); merge failing
part-way (added); a merge writing outside the parent through a planted link
(added as a unit test of the apply step and of removal); signals to the init
(added); recovery after an interrupted rollback (added); the probe of the
init's descriptors could pass without testing anything if they could not be
listed (now asserted that they can).

From the review of S1 and S2 (see Delegation):

| # | Finding | What was done |
|---|---|---|
| 1 | High. The launcher of the file server left the host's file tree in the file server's mount namespace. Only `virtiofsd`'s own change of root kept it to the world's files, and `virtiofsd` keeps a descriptor open from before that change. The reviewer ran a program in the launcher's sandbox that used only system calls `virtiofsd`'s own filter allows: through that descriptor it read a file of the host, listed the host's root directory and its processes, and created a file in a directory anyone may write to, all as the unprivileged id 2 000 000. `polod`'s state and other worlds' files stayed out of reach, behind directories only root may enter. | Fixed. The launcher now makes the file server's whole file system: the world's files, a `/proc` of its own and the files of its own program, read-only, and nothing else; the host's tree is dropped from its mount namespace (`internal/worldinit/host.go`). The tests were written first and seen to fail on the unchanged launcher, on the build machine and on the `check` workflow's machine (A16 FAIL there), then to pass. |
| 2 | Medium. In microVM mode A4 looked at the file server through `/proc/<pid>/root`. That is the root the process gave itself, so the test saw the world's files and could not have seen finding 1. | Fixed. A4 in microVM mode now enters the mount namespace of each of the two host processes and looks from the namespace's own root, at every mount and every name. The file server's must be the world's files, `/proc`, and the files `polod` recorded for its program, each a read-only mount of one file; the monitor's must be its ten names with three read-only files. |
| 3 | Gap in the tests. Nothing made a file server or a VM monitor that had been taken over try to get out. | Added: `cmd/breakout` and the two tests described under S1, which run on any machine as root, and eleven ways of breaking the launchers that each make one of them fail. |
| 4 | Gap in the tests. That a world in microVM mode sees at once what the host writes into its files, which is what `--cache=never` is for, was not asserted. | Added: `TestWorlds_AWorldSeesAtOnceWhatTheHostWrites`, in both modes. |

What the review found sound, after trying: that the MCP endpoint gives a
world nothing the agent API does not (owner-only actions, other worlds'
approvals, grants, outbox items and forks), its handling of the protocol,
and its rate limit; in microVM mode, how `polod` handles what the guest and
its two host processes send it (frames, the socket it connects to, the
output it keeps), the life cycle of a start that fails half-way, the pinned
files, the monitor's file system, and the capability code now shared with
namespace mode, which behaves there as before.

From the second review, of the fix for finding 1 above (see Delegation). The
reviewer could not leave the file server's new file system. Beside it:

| # | Finding | What was done |
|---|---|---|
| 5 | Medium. The kernel hands a process's session keyring to every process it starts, across user namespaces too, and nothing gave a world another one. The two host processes of a VM world had the keyring `polod` was started with, could read, change and add keys there, and could reach each other's world through it. The same was true of every process in a world in namespace mode, since M2: an agent could read the keys of the session `polod` was started in. `polod` itself keeps nothing in a keyring, so what was exposed depended on how `polod` was started. | Fixed, in both modes. The thread that starts a world's init, a file server or a VM monitor first takes a new, empty session keyring, and the process has that one. Tests written first and seen to fail: a new A4 test starts `polod` with a keyring that holds a key and looks for it from inside a world, as root, as another user and in a fork (before the fix it read the key in namespace mode); the stand-in for a taken-over host process looks for the key of whoever started it, and adds one of its own that must not turn up there. |
| 6 | Low. The file server's listening socket was made by `polod` in the host's network namespace. A socket belongs to the network it was made in, so a taken-over file server could ask through that descriptor for the names and addresses of the host's interfaces, although its own network namespace is empty. | Fixed. The socket is made in a network namespace of its own that holds nothing. Test written first and seen to fail: the stand-in asks every socket it was started with which interfaces it can name, and only a loopback may come back. |
| 7 | Information. The file server's `/proc` shows more of the host than the design listed: the names and sizes of disks and the list of devices, besides the kernel's version, command line, memory and load. All of it is what any unprivileged process on the host can read. | The documents now list it. A `/proc` cut down to the file server's own entries stays on the roadmap; the `virtiofsd` used here needs one kernel limit from the whole one. |
| 8 | Gaps in the tests: nothing about keyrings, nothing about the network a handed-over socket belongs to, and the stand-in's list of allowed descriptors was loose enough to let a process descriptor pass. | Added with findings 5 and 6; the list of descriptors now names the two kinds the Go runtime opens and no others. |

What the second review tried that held: every way out of the file server's
file system it could think of (the kept descriptor, changing root again,
`pivot_root`, joining or creating namespaces, remounting, file handles,
planted links, pipes and deep trees in the world's files, a directory of the
host mounted inside the world's files beforehand); the launcher's own check
of its mount table; surviving the end of the world's cgroup; descriptors
left over from the launcher; and making `polod` misbehave through the list
of the file server's program files.
