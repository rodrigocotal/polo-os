# PoloOS threat model

This document says who PoloOS defends against, what each control is meant to
stop, and what it does not stop. It describes slice 1; where a control is not
built yet, `docs/STATUS.md` says so.

## 1. What is protected

| Asset | Where it lives |
|---|---|
| The owner's real credentials | the vault, inside `polod`, encrypted at rest |
| The owner's decisions (approvals, grants) | `polod` state on the host |
| The approval channel | the owner socket, a Unix socket on the host |
| The outside world as seen through the owner's accounts | reachable only through the gatekeeper |
| The record of what happened | `polod`'s record directory, hash-chained and signed |
| The host itself | outside every world |

## 2. Who the adversary is

PoloOS assumes **the agent can be turned against its owner by anything it
reads**. The adversary is therefore:

1. **A turned agent.** It is root in its world, runs arbitrary code there, and
   wants to move the owner's data or money, or to hide what it did.
2. **Content the agent reads**: web pages, mail, documents, API responses. It
   carries instructions aimed at the agent (prompt injection).
3. **An outside service** that an allowed request reaches. It may answer with
   hostile content, redirects, or names that resolve to internal addresses.
4. **A fork or helper** that was turned while doing a task for its parent.

Out of scope for slice 1: a hostile owner, an attacker with root on the host,
physical access, supply-chain attacks on the base image beyond the checksum
pin, and denial of service against the host by resource exhaustion (worlds
have no CPU, memory or disk quota in this slice).

## 3. Trust boundaries

1. Nothing inside a world is trusted: not the agent, not its files, not what
   it says about itself.
2. Real secrets, grants, the approval channel, the journal and the record live
   in `polod` on the host. No world can read or write them.
3. A world has exactly one network path: to the gatekeeper.
4. Namespace mode shares the host kernel. It is a development boundary. The
   production boundary is a microVM per world: microVM mode, section 4.1.

## 4. Controls, and the claim each one makes

### 4.1 World isolation

There are two modes. Namespace mode first; microVM mode after it.


**Namespace mode** (the default).

**Claim.** A world cannot read host files, see host processes, act as a
privileged host user, open a network connection to anything but the
gatekeeper, reach the owner socket, or find the keys of the session `polod`
was started in.

**How.** User, mount, PID, UTS, IPC and network namespaces; `pivot_root`; a
network namespace with only a loopback interface, into which `polod` places
its own listeners; world root mapped to an unprivileged host id; a reduced
capability bounding set, `no_new_privs`, and no nested user namespaces; a
session keyring of the world's own, because the kernel would otherwise hand
on `polod`'s.

**Not claimed.**

- The kernel is shared. Any kernel vulnerability reachable from an
  unprivileged user namespace is a host compromise. There is no seccomp filter
  in this slice. This is why namespace mode is called a development boundary.
- All worlds share one id range on the host. Worlds are separated from each
  other by their namespaces, not by distinct ids. What the kernel counts
  per user id is therefore counted for all worlds together: the quota of
  keys a user may hold is one such thing, and a world that uses it up
  keeps the others from adding keys to their own keyrings.
- A world can read global, non-secret host facts through `/proc` (kernel
  version, load, memory totals), and the host paths of its own layer
  directories in its mount table.
- The world's init is `polod`'s code but lives inside the world and runs as
  the same user as the agent. It is protected from the agent (not dumpable,
  so it cannot be attached to or read through `/proc`, and it is pid 1), and
  `polod` does not rely on that: the init holds no secret and `polod`
  believes nothing it says except the exit statuses of the world's commands.
- There are no resource limits. A world can fill the disk or use all memory.
  In the same way a world can make itself impossible to checkpoint: `polod`
  reads a world's file tree in time and memory that grow with the tree's
  size and not faster, whatever its shape, but it refuses a tree nested more
  than 100,000 directories deep or a directory with more than a million
  entries, so that reading it cannot exhaust `polod`. Such a world keeps its
  earlier checkpoints and can still be rolled back to them, or discarded.
- A world's own processes can send its init any signal. The init takes and
  drops them all; only `polod` ends a world, from outside.
- What the kernel does with a process that crashes is decided by the host:
  where the host hands core dumps to a program, a process of a world that
  crashes is handed to that program, which runs on the host with the
  crashed process's memory as its input. Nothing here turns that off. The
  same goes for the two host processes of a world in microVM mode.
- The tree hash that a rollback is checked against covers names, types,
  modes, owners, sizes, times, link targets, visible extended attributes and
  file content. It does not cover which names are hard links to one file.
- A rollback, and a merge that fails, stop and restart the world's processes.
  Process memory is not checkpointed.

**MicroVM mode** (`POLO_ISOLATION=microvm`, `docs/DESIGN.md` section 4.7).
The same claim on a different footing, and what follows replaces the first
item above: the kernel is not shared.

**Claim.** As above. In addition: no process of the world runs on the host's
kernel. What a world can reach of the host is the hypervisor's devices (a
network device, a file system device, a vsock device, a random number
source, a serial port) and KVM underneath them. The two host processes that
work for the guest are confined on their own account: the VM monitor is one
unprivileged id with no capability in any set, a file system of a kernel, a
device node and two sockets, and no network; the file server is the world's
own unprivileged ids, in a file system that holds the world's files, a
`/proc` of its own and the files of its own program and nothing else of the
host, with no network. Neither has `polod`'s session keyring, or a socket
that was made in the host's network. A guest that takes over either does
not thereby reach host files, another world, or `polod`.

**How.** KVM and Cloud Hypervisor, pinned by SHA-256, with its system-call
filters on. The guest kernel and its modules, pinned and checked the same
way. Launchers that build each host process's sandbox before it starts: new
user, mount, PID, network, IPC, UTS and cgroup namespaces, a file system
made for that one process as its root (`pivot_root`), with the host's tree
dropped from its mount namespace, no nested namespaces, bounding sets cut
down, `no_new_privs`. A link that is a tap device in a network namespace
with no process in it. The A4 tests check these things on the host as well
as from inside: in microVM mode they look at each host process's whole
mount namespace from the namespace's own root. Two more tests, which need
no VM and run wherever `make check` does, start a program in the place of
each of the two through the real launcher and let it try to get out
(through the descriptor the file server keeps, by changing its root again,
by creating namespaces, by mounting); it has no system-call filter, so it
can try more than the real programs could.

**Not claimed.**

- KVM, the hypervisor and the host kernel's part in virtualisation are
  trusted. A flaw there is a way out of the VM. The monitor's confinement is
  there to make such a way out worth less; nobody but this project's own
  tests has attacked it.
- `virtiofsd` is trusted to keep the guest inside the world's files. It
  handles the guest's requests all day. If it were taken over, what is left
  is an unprivileged host id with a few capabilities over the world's own
  ids, no network, and a file system that holds the world's files, a `/proc`
  of its own and its program's files, read-only. That is what the tests
  show. What stands between such a process and the host's kernel is then
  the system-call filter `virtiofsd` installed for itself, which is its own
  and not this project's, and the kernel's handling of an unprivileged id
  in a user namespace, as for a world in namespace mode. Its `/proc` shows
  what any unprivileged process can read about the host's kernel and
  machine (version, command line, memory and load figures, disks, devices),
  and no other process. It is the host's package
  and is not pinned; the record says which binary ran and which files of the
  host it was given.
- Nothing is claimed about side channels between a VM and the host or
  between VMs: timing, caches, speculative execution.
- There are no resource limits beyond the VM's fixed memory size. The file
  server and the monitor are not limited, and a world can still fill the
  disk.
- The hardening the init applies inside the VM (capabilities, no nested
  namespaces) makes a world behave the same in both modes. It is not part of
  the boundary: the guest kernel is the world's.
- The guest's clock, CPU model and memory size are visible to it. The paths
  of its layers on the host are not, unlike in namespace mode.
- amd64 only, and tested on one kind of host (the `check` workflow's
  machine, where KVM is itself nested). On the machine this slice was
  written on it cannot run.
- The other items above hold here too: one id range for all worlds' files,
  the limits on trees `polod` will read, what the tree hash covers, and that
  a rollback restarts the world.

### 4.2 The gatekeeper

**Claim.** Every request that leaves a world was decided by policy as allow,
ask or deny, with deny as the default, and was recorded. A request cannot
reach loopback, private, link-local, multicast or metadata addresses, whether
by name, by literal address, by redirect, or by a name that changes its
address between check and use.

**How.** The gatekeeper is the only thing a world's network namespace can
reach. It terminates TLS so that it sees method and path. It resolves names
itself and connects to the address it checked. It does not follow redirects.

**Not claimed.**

- Covert channels inside allowed requests. If policy allows `GET` to a host,
  the agent can put data in the URL. Policy and taint limit where that can go;
  they do not make an allowed destination safe. A rule with a wildcard host
  (`*.example.com`) also lets the agent make the gatekeeper look up any name
  below it, which is a channel to whoever runs that zone's name servers.
- Protocols other than HTTP and HTTPS. There are none: anything else is
  refused.
- Sites that reject interception (pinned certificates, client certificates)
  do not work.
- The gatekeeper trusts the host's resolver and trust store.

### 4.3 Vault and surrogates

**Claim.** A real credential never enters a world and never appears in the
record. A world's surrogate works only from that world, only towards the
secret's bound destination, and only in the bound header.

**Not claimed.**

- A turned agent can still *use* a credential through allowed requests to the
  bound destination. Surrogates stop theft of the credential, not misuse
  through the front door; misuse is what policy, approvals and taint are for.
- The gatekeeper replaces a secret that a service reflects in a response as
  it is. A service that returns it encoded or transformed (base64, a hash, a
  different case) leaks it to the world.
- Surrogates are looked for as they are, and in the percent-decoded URL. An
  agent can still send a surrogate somewhere in another encoding; that gains
  it nothing, because a surrogate is worthless outside `polod`, but it is not
  counted as misuse.
- A secret has one destination and travels in one header.

### 4.4 Approvals and grants

**Claim.** Only the owner, over the owner socket, can approve. A grant covers
exactly the world, destination, method, path pattern and purpose it names,
within its scope. A world cannot mint, widen or transfer a grant, and a fork
never gets more than its parent chose to delegate.

**Not claimed.** The purpose text is written by the agent. The owner reads it,
but it is a label, not a proof. A `standing` grant is as dangerous as the
requests it covers. The owner can be worn down by too many prompts; tuning
that is an open problem.

The agent API is also served as an MCP server (`/mcp`, `docs/DESIGN.md`
section 10.1). That adds a second way to say the same things and no new
thing to say: each tool call is handed to the handler of the agent API call
it stands for, and there is no tool for an action that is the owner's. An
agent that is turned can call tools as it can make requests; what it gets is
decided in the same place.

### 4.5 Taint and quarantine

**Claim.** Once a world has received a response from a destination policy does
not mark trusted, nothing is allowed automatically any more except reads from
trusted destinations. The label cannot be removed from inside; only a rollback
to a checkpoint taken before the label clears it. A quarantine fork can read
hostile content without credentials, and only a schema-checked result returns.

**Not claimed.**

- Prompt injection is contained, not solved. A tainted agent can still ask,
  and the owner can still say yes to the wrong thing.
- A result of typed, bounded fields can still carry a few bits chosen by the
  attacker (a number, a choice among enum values). The bound limits how much;
  it is not zero.
- Trust is declared by the owner in policy. A trusted destination that relays
  attacker text (a mailbox, a shared document) defeats the label unless it is
  marked untrusted, and then the agent is tainted most of the time.
- `private` is tracked, shown to the owner on approval prompts and carried
  along with results and merges, but it does not change decisions by itself
  in this slice.

### 4.6 Connectors, outbox, journal and rollback

**Claim.** A connector call is decided like any request: a connector gives an
agent no reach that the policy does not give it, and what the agent supplies
(parameters, body, purpose) cannot change where the request goes. A `final`
action is held for its hold period before it leaves, and the owner can cancel
it. `polod` sends it at most once, and tells the owner whenever it cannot know
that it arrived exactly once. Every outside effect is journalled with its
class. A rollback restores the world's files, cancels what is still held,
undoes what has an inverse, and tells the owner precisely what is left.

**How.** Path parameters are single plain segments, checked before the
request is built, and so are the values an inverse takes from a service's
answer. The outbox writes `delivering` to disk before a request leaves and
only ever picks up an item that is `held`; a delivery interrupted by a crash,
or sent without an answer coming back, becomes `uncertain` and is not
repeated. Nothing in a world can release or cancel: the agent API can only
read the state of the world's own items.

**Not claimed.**

- Sent mail and payments stay final. The outbox only buys a delay.
- If `polod` dies, or the connection is lost, between sending a delivery and
  storing the answer, the outcome is unknown. The item is marked `uncertain`,
  the owner is alerted, and it is not sent again without the owner.
- An action is decided when it is requested. If the owner changes the policy
  during the hold, an item that is already held is still delivered unless the
  owner cancels it.
- Inverse requests can fail; those effects are listed as needing the owner.
  A service may not undo everything its inverse suggests (a deleted draft may
  have been read by someone).
- The class of an action is the owner's statement in the manifest. `polod`
  cannot check that a `reversible` action really is.
- Effects are journalled per world. Rolling back a world does not undo what
  its forks did.
- Process memory is not checkpointed.

### 4.7 The record

**Claim.** Any change to a recorded entry, and any removal of entries covered
by the signed head, is detected by `polo log verify`, which names the first
bad entry. The head signature verifies against the exported public key.

**Not claimed.** An attacker with root on the host can read the signing key
and rewrite the whole record; tamper evidence against the host needs the key
in a TPM and the head witnessed elsewhere (see `docs/ROADMAP.md`). Rolling the
log and the head back together to an older, consistent pair is only detected
by someone who kept a later head. The owner should export heads regularly.

## 5. Known hard problems

- Sent mail and payments stay final. The outbox only buys a delay.
- Reading request bodies means intercepting encrypted traffic, which some
  sites reject.
- An agent that reads an inbox is tainted most of the time, so the number of
  approval prompts will need tuning.
- Prompt injection is contained, not solved.
