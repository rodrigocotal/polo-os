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
| M1 Record | done |
| M2 Worlds | done |
| M3 Gatekeeper | done |
| M4 Vault and surrogates | done |
| M5 Approvals and grants | done |
| M6 Taint and quarantine | done |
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
- Host-side access to a world's files (tree hash, merge) goes through
  `os.Root`, so a symbolic link planted by a world cannot redirect a write or
  a read of `polod` to a host path.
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

## Acceptance criteria

`make check` prints the authoritative list. As of this commit:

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
| A13 Taint | PASS (the `private` label is exercised from M7 on) |
| A14, A15 | no tests yet |
| A16 MicroVM (stretch) | will be SKIPPED: `/dev/kvm` is absent |

## Delegation

One line for each subagent or workflow stage that was started, with the task,
the model asked for, and why. The main session wrote everything else itself,
including all code on a trust boundary.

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
  model. The reviewer works on a copy and changes nothing in the repository.
