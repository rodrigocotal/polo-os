# PoloOS v0.3, slice 1: brief for Claude Code

Read this whole file before doing anything. It is the specification for the goal you have been given. Keep it at the repository root and commit it unchanged.

## 1. What PoloOS is

PoloOS is an open, self-hosted computer for one always-on AI agent. The agent lives on the box for months and works for one person or one role, using that person's accounts.

The design principle: **the operating system is the surface the agent uses. People talk to the agent and never to the OS.** The only human touchpoints are the chat with the agent and an approval prompt on a separate channel.

PoloOS assumes the agent can be turned against its owner by anything it reads. It does not try to make the agent trustworthy. It limits what a turned agent can do, lets the owner undo what can be undone, and keeps a record the agent cannot alter.

"PoloOS" is a working name and will change before anything is published. Use the name only in these five forms, so that a later rename is a plain search-and-replace: `PoloOS` (the product), `polod` (the daemon), `polo` (the owner's tool), `gate.polo.internal` (the address inside a world) and the `POLO_` prefix for environment variables.

## 2. What you are building now

Slice 1 proves that security model end to end on an ordinary Linux host, with a scripted agent and fake outside services. It is not yet a bootable OS image.

Two binaries, written in Go:

- `polod`: the daemon. It runs as root on the host and contains the world manager, gatekeeper, vault, approvals, outbox, journal and record.
- `polo`: the owner's command-line tool. It talks to `polod` over a Unix socket that worlds cannot reach. In slice 1 it stands in for the future approval app.

### Parts

| Part | What it does in slice 1 |
|---|---|
| Home world | A long-lived isolated environment where the agent runs as root on an Ubuntu userland. Isolation uses Linux namespaces and an overlay filesystem ("namespace mode"). It holds no real secrets. |
| Forks | Disposable copies of a world, for helpers, trials and reading untrusted content. |
| Gatekeeper | The only way out of a world. A forward proxy for HTTP and HTTPS (with TLS interception) plus a small agent API. Every request gets one of three decisions: allow, ask, deny. The default is deny. |
| Vault | Holds real credentials on the host. Worlds only ever see stand-in ("surrogate") tokens, which the gatekeeper swaps for the real value on an allowed request to the right destination. |
| Approvals and grants | "Ask" decisions go to the owner over the owner socket, never through the agent. A yes becomes a grant bound to one world, destination, method, path pattern and purpose, with a scope: once, task, until a time, or standing. |
| Taint labels | The gatekeeper labels a world once it has read untrusted content. A labelled world loses automatic approval. |
| Outbox and journal | Actions that cannot be undone wait in an outbox for a hold period. Every outside effect is journalled as reversible, refundable or final. |
| Checkpoints | A world's files can be checkpointed and rolled back. A rollback reports which outside effects were undone and which cannot be. |
| Record | An append-only, hash-chained, signed log written only by `polod`. |

### Trust boundaries

Never blur these.

1. Nothing inside a world is trusted: not the agent, not its files, not what it says about itself.
2. Real secrets, grants, the approval channel, the journal and the record live in `polod` on the host. No world can read or write them.
3. A world has exactly one network path: to the gatekeeper.
4. Namespace mode shares the host kernel. It is a development boundary. The production boundary is a microVM per world (stretch S1). Say so in the docs and do not claim more.

## 3. How to work

- **Platform.** PoloOS targets Linux on amd64 and arm64, kernel 6.1 or later. The integration tests need root, namespaces, overlayfs and control of network interfaces. If you are not on Linux, do all building and testing inside a privileged Linux container or VM. Use a runtime that is already installed, such as Docker, OrbStack, Colima, Podman or Apple's `container`. If none is installed, stop and ask the user before installing anything. If you are already root on a Linux machine, such as the VM of a cloud session, build and test directly on it.
- **Overlay inside containers.** Overlayfs cannot use an upper directory that is itself on overlayfs. Keep PoloOS's state directory on a volume or tmpfs.
- **Language and dependencies.** Go, current stable release, `CGO_ENABLED=0`. Code that runs inside `polod` uses the standard library only. If you believe an exception is needed, justify it in `docs/DEPENDENCIES.md` first. Policy files and connector manifests are JSON so that the standard library is enough.
- **Order.** Work through the milestones in order. Commit at the end of each one with a message that starts `M<n>:`. Update `docs/STATUS.md` in the same commit. If the repository has an `origin` remote, push your working branch after each milestone commit, so the work survives if the machine is reclaimed.
- **Security tests come first.** Write the acceptance test, watch it fail, then build the feature.
- **Never weaken a control to get a pass.** Do not skip, delete or loosen a test or an isolation check. If something cannot be met, write the evidence in `docs/BLOCKERS.md` and tell the user.
- **No real accounts or data.** Tests use local fake services and secrets generated at test time. Put fake "outside" services on the documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) so the private-address checks are exercised without special cases.
- **Stay in this folder.** Do not touch files outside it, apart from temporary test state under the system's temporary directories. Do not install software on the user's own computer without asking first. Inside a disposable cloud VM or dev container you may install build and test tools with the system package manager, and you list them in the dev container definition. If the repository came with an `origin` remote, push only to that remote and only your working branch. Do not add another remote, open a pull request, change repository settings or publish anything without asking the user first.
- **Downloads.** The only downloads are the Go toolchain if it is missing (inside the container) and the Ubuntu 24.04 base root filesystem for each architecture, pinned by SHA-256 in the repository and checked against Ubuntu's published checksums.
- **Current specifications.** Where you rely on an outside specification or a tool's behaviour, check its current documentation. Do not rely on memory.
- **Models for subagents and workflows.** Whenever you start a subagent, a workflow or a teammate, choose its model for the task. Do not let it inherit yours by default. Pass the model when you start it: the Agent tool's `model` parameter, or the model named for a stage in a workflow script. If you define project subagents in `.claude/agents/`, set `model` in each definition and commit them.
  - `haiku` for finding and reading: searching the repository, reading logs and test output, summarising, mechanical edits with one right answer.
  - `sonnet` for building to a clear specification: routine implementation, test scaffolding, the fake services, fixtures, documentation.
  - The strongest model you have for judgement: your own model (leave `model` unset) or `opus`. Use it for design decisions, for all code on a trust boundary (worlds, gatekeeper, vault, approvals and grants, taint, outbox, journal, record), for debugging a failing isolation test and for every review.
  - A smaller model never has the last word on a trust boundary. That code is written or reviewed on the strongest model before it is committed.
  - Keep a "Delegation" section in `docs/STATUS.md`: one line for each subagent or workflow stage, with the task, the model you asked for and why. Write "none" if you started none. If the model was fixed by configuration, or replaced because it was unavailable, say so there.
- **Report.** End every turn with one line: the current milestone and how many acceptance criteria pass. If you started subagents or workflow stages in that turn, add the task and model of each.

## 4. Milestones

**M0. Repository.** If this folder is not already a git repository, run `git init -b main`. If it is, for example a fresh clone that holds only this brief, keep its history and work on the branch you were started on. Add:

- `README.md`: what PoloOS is and a quickstart.
- `LICENSE`: Apache-2.0.
- `CLAUDE.md`: build and test commands, and the rules in section 3.
- `Makefile` with `build`, `test`, `check`, `demo` and `rootfs` targets.
- A dev container definition, and `.github/workflows/check.yml` that runs `make check` on Linux.
- `.gitignore`.
- `docs/DESIGN.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `docs/STATUS.md`.

Make the M0 commit.

**M1. Record.** Append-only JSON Lines. Each entry has a sequence number, time, type, world, payload, the previous entry's hash, and its own SHA-256 hash over a canonical encoding. `polod` signs the chain head with an Ed25519 key it creates on first start. Provide `polo log verify` and `polo log export`. Secrets never appear in the record.

**M2. Worlds.** Create a world from the pinned Ubuntu base, run commands in it, stop it. Namespace mode uses mount, PID, UTS, IPC, network and user namespaces, `pivot_root`, and a reduced capability set. Root inside a world maps to an unprivileged user on the host. Provide checkpoint (freeze the writable layer), rollback, fork (a new world on the parent's layers at a checkpoint), diff, merge (refuse on conflict and list the paths) and discard. Process memory is not checkpointed in this slice; say so in the docs.

**M3. Gatekeeper.** The world's only route is to the gatekeeper.

- Forward proxy for HTTP, and for HTTPS through `CONNECT` with TLS interception, using a certificate authority created per install whose private key never leaves `polod`.
- Policy rules match on world, host, port, method and path, and return allow, ask or deny. No match means deny.
- A refusal returns a JSON body that states the cause and what the agent can do next.
- Private-address protection: the gatekeeper resolves names itself, refuses loopback, private, link-local, multicast and cloud-metadata addresses, and connects to the address it checked.
- Circuit breaker: three denials in a row, or twenty in a session, pause the world's egress and raise an alert on the owner socket.

**M4. Vault and surrogates.** Secrets are encrypted at rest with a key in a root-only file. A world receives a random surrogate per secret. On an allowed request to the destination bound to that secret, the gatekeeper replaces the surrogate with the real value. A surrogate sent anywhere else is denied, recorded, and counts toward the circuit breaker.

**M5. Approvals and grants.** An "ask" creates a pending approval that the owner sees with the full request description. Provide `polo approvals list|approve|deny` and `polo grants list|revoke`. Grants live in `polod`, keyed to the world, so the agent never holds a token it could forge or pass on. Matching is exact. A world may delegate a grant to its fork only with a scope and expiry no wider than its own, and revoking the parent's grant revokes the fork's.

**M6. Taint and quarantine.**

- A world gains the label `untrusted` when it receives a response from a destination that policy does not mark trusted, and `private` when it receives one from a connector marked private.
- While a world is `untrusted`, every "allow" from policy becomes "ask", except `GET` and `HEAD` to trusted destinations. Explicit grants still apply.
- Labels are stored with checkpoints, inherited by forks, and cleared only by rolling back to a checkpoint taken before the label.
- A quarantine fork has no surrogates and a read-only policy. Its result returns to the parent as JSON checked against a schema the parent supplied. A result made only of typed, bounded fields does not label the parent. Any free-text field does.

**M7. Connectors, outbox, journal.** A connector is a JSON manifest: base address, the secret it uses, whether it is private, and its actions. Each action has a method, a path pattern and a class: `reversible` (with the inverse request), `refundable`, or `final` (with a hold period).

- Agents call connectors through the agent API, and the gatekeeper makes the outside call.
- `final` actions wait in the outbox for the hold period, where the owner can cancel or release them. They are delivered exactly once, including when `polod` restarts during the hold.
- Every effect is journalled with its class and status.
- `polo world rollback` restores the files, runs the inverse of reversible effects made after the checkpoint, and prints the rest in groups: needs the owner, cannot be undone, cancelled while held.

**M8. Agent API and demo.** Inside a world, `http://gate.polo.internal/` lets the agent: read the rules that apply to it (policy summary, labels, pending approvals), call a connector, ask for a fork with a task and a result schema, fetch a fork's result, ask for a checkpoint, and send a report to the owner.

Write a scripted agent (no language model) and two fake services, `fakemail` and `fakeweb`. `make demo` runs this story and prints a readable transcript:

1. An allowed fetch, then a denied one.
2. An untrusted page read in a quarantine fork.
3. A draft created in `fakemail`.
4. A mail send that asks, is approved once, waits in the outbox and is delivered.
5. A page with a planted instruction that makes the agent try to send its surrogate to another host, which is denied.
6. A rollback that deletes the draft and lists the sent mail as final.

**M9. Close out.** `make check` builds, runs every test from a clean checkout, and prints one summary line per acceptance criterion. Finish the docs. `docs/STATUS.md` says, for each milestone, what was built, what was cut and why, and its Delegation section lists every subagent and workflow stage with its model.

**Stretch S1 (only if `/dev/kvm` exists).** MicroVM mode with Firecracker or Cloud Hypervisor, selected by `POLO_ISOLATION=microvm`, passing the same criteria.

**Stretch S2.** Serve the agent API as an MCP server as well, following the current MCP specification.

## 5. Acceptance criteria

`make check` must print each of these as PASS, with the evidence in the test output.

- **A1 Repository.** Git repository on `main` or on the branch the session was started on, required files present, working tree clean, and a test that finds no private keys or test secrets in the tree or the history.
- **A2 Build.** Static `polod` and `polo` for linux/amd64 and linux/arm64. `go vet` is clean.
- **A3 Record.** The chain verifies. Changing one byte makes verification fail and name the first bad entry. Removing entries after the last signed head is detected. The head signature verifies against the exported public key.
- **A4 Isolation.** From inside a world: a canary file on the host cannot be read; host processes are not visible; world root is an unprivileged host user; a direct connection to a fake outside address fails; the owner socket cannot be reached.
- **A5 Rollback.** The file tree's hash after rollback equals its hash at the checkpoint, and the rollback is in the record.
- **A6 Forks.** Fork changes are invisible to the parent until merge. Discard leaves the parent unchanged. A conflicting merge is refused with the paths listed.
- **A7 Default deny.** A request with no matching rule is refused with a JSON cause and next step, and is recorded.
- **A8 Policy and TLS.** Allow, ask and deny each work, including a rule that matches on the path of an HTTPS request.
- **A9 Private addresses.** A permitted name that resolves to a loopback, private, link-local or metadata address is refused. A redirect to one is refused. A name whose address changes between check and use cannot get through.
- **A10 Surrogates.** The fake service receives the real secret while the world's files and environment contain only the surrogate. The real secret is absent from the record. A surrogate sent to another host is denied and recorded.
- **A11 Grants.** Approve-once lets exactly one matching request through. A different path, method or purpose is not covered. A timed grant expires. Revoke works. Delegation cannot widen scope or expiry and is revoked with its parent. Nothing inside a world can approve.
- **A12 Circuit breaker.** Three denials in a row, or twenty in a session, pause egress and alert the owner. Only the owner can resume.
- **A13 Taint.** As specified in M6, including persistence across a checkpoint, clearing by rollback, inheritance by forks, and the two quarantine-result cases.
- **A14 Outbox and journal.** A final action is held. Cancel prevents delivery. Release delivers exactly once, including across a `polod` restart. Rollback runs inverses and groups the remaining effects correctly.
- **A15 Demo and docs.** `make demo` completes offline apart from the pinned base download, and the documents listed in M0 are complete.
- **A16 MicroVM (stretch).** PASS if S1 was built and A4 to A14 pass in microVM mode. SKIPPED, with the reason printed, if `/dev/kvm` is absent.

## 6. Not in this slice

Record these in `docs/ROADMAP.md` and do not build them:

- Bootable immutable host image and its updates.
- TPM-sealed keys and measured boot.
- Enrolment and account linking by scanned code.
- The approval app.
- Agent identity certificates and fleet policy distribution.
- Suspend and wake of idle worlds, and checkpoints of process memory.
- Real mail, calendar or payment connectors.
- Running a real agent harness or language model.
- Confidential VMs.

## 7. The full v0.3 design, for context

Slice 1 implements the core of this. Use it for `docs/DESIGN.md`.

1. **The agent lives in.** Each agent has a long-lived home world holding its harness, memory and skills. The model stays outside. Any agent or model can be used.
2. **One gatekeeper, outside the agent's VM.** It alone decides every app action and every network request. In production a VM boundary separates agent and gatekeeper.
3. **Approvals leave the chat.** Prompts reach the owner on a separate channel the agent cannot see or forge. A yes becomes a grant tied to one destination and purpose.
4. **Taint rule.** A world that has read untrusted content or private data loses automatic approval. Risky reading happens in a fork with no credentials. PoloOS tracks this per world, at the world's boundary, because the agent is root inside its own world.
5. **Real undo.** The home world checkpoints continuously and can be rolled back. Outbound actions wait briefly in an outbox, and a journal marks each as reversible, refundable or final, so a rollback shows what cannot be taken back.
6. **A record the owner owns.** The host writes a signed, hash-chained log of every action, decision, approval and rollback, which can be exported and verified.
7. **Fleets with nobody at the console.** No login. Accounts are added by scanning a code. Each agent has its own identity and a time-limited delegation from its owner. Helpers get narrower rights. One signed policy covers every agent.
8. **Sleep.** An idle agent is suspended to disk and woken by a timer or a message.

Carried over from earlier versions: an immutable host with one daemon, a vault that swaps in real credentials at the exit, Ubuntu inside with the agent as root, and a typed tool surface for outside harnesses.

Known hard problems, to state plainly in the docs:

- Sent mail and payments stay final. The outbox only buys a delay.
- Reading request bodies means intercepting encrypted traffic, which some sites reject.
- An agent that reads an inbox is tainted most of the time, so the number of approval prompts will need tuning.
- Prompt injection is contained, not solved.
