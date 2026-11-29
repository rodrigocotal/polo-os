# PoloOS design

This document describes the v0.3 design and how slice 1 implements its core.
`docs/STATUS.md` says which parts exist today; `docs/THREAT_MODEL.md` says what
each control does and does not claim; `docs/ROADMAP.md` lists what is left out.

"PoloOS" is a working name. It appears only as `PoloOS` (the product), `polod`
(the daemon), `polo` (the owner's tool), `gate.polo.internal` (the address
inside a world) and the `POLO_` prefix for environment variables, so a rename
is a plain search-and-replace. A test enforces this.

## 1. The v0.3 design

PoloOS is an open, self-hosted computer for one always-on AI agent. The agent
lives on the box for months and works for one person or one role, using that
person's accounts. **The operating system is the surface the agent uses. People
talk to the agent and never to the OS.** The only human touchpoints are the
chat with the agent and an approval prompt on a separate channel.

PoloOS assumes the agent can be turned against its owner by anything it reads.
It does not try to make the agent trustworthy. It limits what a turned agent
can do, lets the owner undo what can be undone, and keeps a record the agent
cannot alter.

1. **The agent lives in.** Each agent has a long-lived home world holding its
   harness, memory and skills. The model stays outside. Any agent or model can
   be used.
2. **One gatekeeper, outside the agent's VM.** It alone decides every app
   action and every network request. In production a VM boundary separates
   agent and gatekeeper.
3. **Approvals leave the chat.** Prompts reach the owner on a separate channel
   the agent cannot see or forge. A yes becomes a grant tied to one
   destination and purpose.
4. **Taint rule.** A world that has read untrusted content or private data
   loses automatic approval. Risky reading happens in a fork with no
   credentials. PoloOS tracks this per world, at the world's boundary, because
   the agent is root inside its own world.
5. **Real undo.** The home world checkpoints continuously and can be rolled
   back. Outbound actions wait briefly in an outbox, and a journal marks each
   as reversible, refundable or final, so a rollback shows what cannot be
   taken back.
6. **A record the owner owns.** The host writes a signed, hash-chained log of
   every action, decision, approval and rollback, which can be exported and
   verified.
7. **Fleets with nobody at the console.** No login. Accounts are added by
   scanning a code. Each agent has its own identity and a time-limited
   delegation from its owner. Helpers get narrower rights. One signed policy
   covers every agent.
8. **Sleep.** An idle agent is suspended to disk and woken by a timer or a
   message.

Carried over from earlier versions: an immutable host with one daemon, a vault
that swaps in real credentials at the exit, Ubuntu inside with the agent as
root, and a typed tool surface for outside harnesses.

Slice 1 proves points 2 to 6 end to end on an ordinary Linux host, with a
scripted agent and fake outside services. It is not a bootable OS image.
Points 1, 7 and 8 are only present as far as slice 1 needs them (a home world
exists; there is one owner and no fleet; nothing sleeps).

## 2. Trust boundaries

These four statements are the design. Everything else follows from them.

1. **Nothing inside a world is trusted**: not the agent, not its files, not
   what it says about itself. `polod` treats every byte that comes out of a
   world as hostile input.
2. **Real secrets, grants, the approval channel, the journal and the record
   live in `polod` on the host.** No world can read or write them.
3. **A world has exactly one network path: to the gatekeeper.**
4. **Namespace mode shares the host kernel. It is a development boundary.**
   The production boundary is a microVM per world. That is microVM mode
   (stretch S1, section 4.7), built for amd64 hosts with KVM and selected
   with `POLO_ISOLATION=microvm`. Nothing in this repository claims more for
   namespace mode than a development boundary, and section 4.7 says what
   microVM mode does and does not rest on.

## 3. Processes and channels

```
            owner                                   outside services
              |  polo (CLI)                                ^
              v                                            |
   /run/polod/owner.sock  (Unix socket, host only)         |
              |                                            |
   +----------+--------------------------------------------+---------+
   | polod (root, host)                                              |
   |   world manager   gatekeeper   vault   approvals+grants         |
   |   outbox          journal      record  taint labels             |
   +----+----------------------+-------------------------------------+
        | control socketpair   | listeners that live inside the
        | (exec requests)      | world's network namespace
   +----+----------------------+-------------------------------------+
   | world "home"   (user, mount, PID, UTS, IPC, network namespaces) |
   |   pid 1: world init (polod's own code, reduced privileges)      |
   |   the agent, as root on an Ubuntu userland                      |
   |   http://gate.polo.internal/       agent API                    |
   |   http://gate.polo.internal:3128   forward proxy (HTTP, HTTPS)  |
   +-----------------------------------------------------------------+
```

There are two binaries.

- `polod` is the daemon. It runs as root on the host. It contains the world
  manager, gatekeeper, vault, approvals, outbox, journal and record.
- `polo` is the owner's tool. It talks to `polod` over a Unix socket in a
  root-only directory on the host. In slice 1 it stands in for the future
  approval app.

The owner socket is a path on the host filesystem. A world has its own mount
namespace and its own root, so the path does not exist there, and the owner API
is served on no TCP port at all.

The picture is namespace mode. In microVM mode the lower box is a virtual
machine, the control socketpair is a vsock connection, and two more host
processes appear; section 4.7 has that picture.

## 4. Worlds

A world is an isolated environment with an Ubuntu 24.04 userland in which the
agent is root. The **home world** is long-lived. **Forks** are disposable
copies, used for helpers, trials and for reading untrusted content.

### 4.1 Base image

Every world starts from the Ubuntu Base 24.04 tarball published at
`cdimage.ubuntu.com`, one per architecture. `internal/rootfs/pins.json` pins
each tarball by SHA-256; the pins are the values in Ubuntu's `SHA256SUMS`, and
`make rootfs` checks both. `polod` refuses to unpack a tarball that does not
match its compiled-in pin.

### 4.2 Layers

A world's root filesystem is an overlay mount made by `polod` on the host:

```
upper      the world's writable layer (one per world)
snapshot   for a fork: the parent's writable layer as frozen at a checkpoint
system     generated by polod: gate CA certificate, /etc/hosts, defaults
base       the pinned Ubuntu base, unpacked once and shared read-only
```

All files are stored with user and group ids shifted into the range that the
world's user namespace maps, so that "root" inside is an ordinary unprivileged
id outside.

### 4.3 Isolation in namespace mode

`polod` starts each world's first process (the world init, which is `polod`'s
own code re-executed) in new **user, mount, PID, UTS, IPC and network
namespaces**, plus a cgroup namespace.

- **User namespace.** Id 0 inside maps to a high unprivileged id on the host
  (2 000 000 and up). World root has no capability over anything the host
  owns. The init itself takes two steps: it is started with host root's user
  id but, being in a new user namespace, without any capability outside it,
  and uses that id only to walk the root-only directories that lead to its
  root filesystem; then it switches to id 0 inside (2 000 000 outside) and
  drops host root's groups, before anything else happens.
- **Mount namespace and `pivot_root`.** The init makes its mount tree private,
  mounts `/proc`, a small `/dev` and `/run` inside the world root, calls
  `pivot_root` and detaches the old root. The host filesystem is then
  unreachable by any path. The root overlay is mounted `nodev` and `nosuid`.
- **PID namespace.** The world sees only its own processes. Stopping a world
  kills its init, and the kernel then kills every process in the namespace.
- **Network namespace.** It contains a loopback interface and nothing else:
  no virtual cable, no bridge, no route to anywhere. `polod` enters the
  namespace once to create two listening sockets (the agent API and the
  proxy) and then serves them from the host side. It enters on a thread that
  is used for nothing else and ends with that work, and that is never the
  main thread of `polod`, which could not be ended
  (`internal/sysx/thread.go`): no thread of `polod` stays in a world's
  network namespace. This is the world's only network path. A connection's
  world is known from the listener that accepted it, so a world cannot
  pretend to be another.
- **Reduced capabilities.** Before any agent code runs, the init drops the
  capability bounding set to a short list (no `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`,
  `CAP_NET_RAW`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, `CAP_MKNOD` and so on),
  sets `no_new_privs`, forbids nested user namespaces, and makes itself
  non-dumpable. Every process in the world descends from the init and inherits
  these limits.
- **Session keyring.** The kernel keeps keys for a login session in a
  keyring and hands that keyring to every process the session starts, across
  user namespaces too. `polod` may be started in a session that has keys.
  So the thread that starts a world's init first takes a new, empty session
  keyring, and the init and every process of the world have that one. Each
  world has its own.
- **cgroup.** Each world's processes sit in their own cgroup (v2), which
  `polod` uses to freeze the world for a consistent checkpoint and to kill it.

The init also acts as the world's exec agent: `polod` sends it a command and
the standard streams over a socket pair, and the init starts the command. This
avoids joining a user namespace from a multi-threaded Go program, and it means
every process in a world is created inside the world. The init is treated as
part of the world: `polod` believes nothing it says beyond exit statuses of the
world's own commands.

Whenever `polod` itself reads or writes inside a world's file tree (to hash
it, or to apply a merge), it does so through a directory handle that refuses
to leave the tree (`os.Root`), and with the world frozen or stopped. A
symbolic link planted by a world resolves against the host's root when a host
process follows it; `polod` never follows one.

**What namespace mode is not.** The kernel is shared. A kernel bug that a world
can reach is a host compromise. There is no system-call filter in this slice
and there are no resource limits. Global information such as kernel version,
load and memory totals is visible through `/proc`, and the host paths of a
world's layers are visible in its mount table. Namespace mode is a development
boundary; see `docs/THREAT_MODEL.md`.

### 4.4 Checkpoint, rollback, fork, diff, merge, discard

- **Checkpoint** freezes the world's processes (cgroup freezer), copies the
  writable layer into an immutable snapshot (with its whiteouts and opaque
  markers), and thaws them. The checkpoint stores the hash of the world's
  whole file tree, the world's taint labels and the position in the record at
  that moment. **Process memory is not checkpointed in this slice.**
- **Rollback** stops the world (its processes hold state from the future),
  replaces the writable layer with the snapshot, restores the labels stored
  with the checkpoint, undoes outside effects as far as they can be undone
  (section 9), and writes the result to the record. The file tree after
  rollback hashes to the same value as at the checkpoint; `polod` checks this
  itself and records both hashes.
- **Fork** creates a new world whose lower layers are the parent's layers at a
  checkpoint. The parent and the fork share those layers read-only; each has
  its own writable layer. Fork changes are invisible to the parent.
- **Diff** lists what a fork changed since it was forked.
- **Merge** applies a fork's changes to the parent. If the parent changed any
  of the same paths since the fork point, the merge is refused and the
  conflicting paths are listed. A merge also carries the fork's taint labels
  to the parent, because the files it brings may contain what the fork read.
  A merge happens completely or not at all (section 4.6).
- **Discard** deletes a world. Discarding a fork leaves the parent unchanged.

### 4.5 Reading trees a world built

To checkpoint, hash, compare, merge or remove a world's files, `polod` reads a
tree whose shape the world chose. That tree is hostile input. A world can
nest directories far deeper than a path can be long (4096 bytes), deeper than
`polod` may have files open, and deeper than a call stack should go; it can
plant symbolic links anywhere. So every such walk in `internal/world`
(`walk.go`) works the same way:

- A directory is opened relative to the one above it, never by a path from
  the top. No path grows with the depth, and every step costs the same, so
  the work is linear in the size of the tree.
- One directory is open at a time. Going back up opens `..` and checks the
  result against what was noted on the way down.
- The walk is a loop with its own stack, not a recursion.
- No symbolic link is followed. Writes into a parent's tree during a merge go
  through `os.Root`.
- What a walk holds in memory is bounded: a tree nested more than 100,000
  directories deep, or a directory with more than a million entries, is
  refused with an error that says so. Removing a tree has no such bound: a
  world can always be discarded.

The tree hash covers, for every entry: its name and place in the tree, type,
permission bits, owner and group, size, modification time, link target, the
extended attributes a world can see, and the content of regular files. It
does not cover which names are hard links to the same file.

### 4.6 If `polod` stops in the middle

A rollback replaces a world's writable layer; a merge writes into it. Both
take several steps (`recover.go`):

- Before the first step that changes the world, `polod` leaves a note in the
  world's directory, and removes it after the last. A `polod` that starts and
  finds a note knows the operation did not finish.
- A layer is put in place by exchanging two names in one step
  (`renameat2` with `RENAME_EXCHANGE`), so a world never lacks its layer.
- While the files are in between, the world carries the labels of both
  states. Labels only ever err towards more.
- A merge first makes a full copy of the parent's layer. If applying the
  fork's changes fails, or `polod` stops meanwhile, the parent is put back
  from that copy, files and labels, and the record says `world.merge.undone`.
  A running parent is restarted for that, as for a rollback. The fork's
  labels are set on the parent before the first of its files arrives, and
  the record has `world.merge.begin` before and `world.merge` after.
- An interrupted rollback leaves whole files, from before or after. The next
  `polod` cleans up, keeps the labels of both, records
  `world.rollback.interrupted` and alerts the owner to run it again, which
  also finishes undoing outside effects.

### 4.7 Isolation in microVM mode

With `POLO_ISOLATION=microvm` a world is a virtual machine. This is stretch
goal S1 and the boundary the design means for production: the world's
processes run on a kernel of their own, and what stands between them and the
host is a hypervisor's device model instead of the host kernel's whole
system-call surface.

**What does not change.** A world is still a stack of layers on the host
(section 4.2), mounted by `polod`. Checkpoint, rollback, fork, diff, merge,
discard, the tree hash and recovery (sections 4.4 to 4.6) are the same code
working on the same files. The gatekeeper, the vault, grants, taint, the
outbox and the record do not know which mode a world runs in. A world's only
network path is still the pair of sockets handed to the gatekeeper. Only
what runs the world's processes differs.

**What a running world is, on the host** (`internal/world/microvm.go`):

```
   polod (root)
     |  vsock: one connection per request to the init in the VM
     |
     +-- network namespace with no process in it:
     |     tap device, 10.77.0.1/30  <->  the VM's one network device
     |     polod's two listening sockets (agent API, proxy)
     |
     +-- cgroup of the world
           |
           +-- VM monitor (Cloud Hypervisor, pinned)
           |     one unprivileged id of its own, no capability, ever
           |     its whole filesystem: kernel, initramfs, /dev/kvm,
           |     /dev/urandom, two sockets
           |     empty network namespace; holds the tap's descriptor
           |
           +-- file server (virtiofsd)
                 the world's unprivileged ids (0 inside = 2 000 000 outside)
                 its whole filesystem: the world's files, a /proc of its
                 own, the files of its own program (read-only)
                 empty network namespace
```

- **The VM monitor** is the pinned Cloud Hypervisor binary. `polod` starts
  itself again as a launcher (`polod world-vmm`, `internal/worldinit/host.go`)
  in new user, mount, PID, network, IPC, UTS and cgroup namespaces. The
  launcher makes a directory `polod` prepared its root with `pivot_root`,
  forbids further namespaces, drops every capability from every set
  including the bounding set, sets `no_new_privs`, and becomes the monitor.
  The directory is a small file system of its own that holds the monitor's
  program, the guest kernel and initramfs (read-only), a device node for KVM
  that only the monitor's id can open, `/dev/urandom`, and two directories
  for two sockets. The monitor then applies its own system-call filters. Its
  host id (2 065 536) is used for nothing else. A guest that breaks out of
  the VM lands in this process.
- **The file server** is `virtiofsd`, from the host's packages. A VM cannot
  mount host directories, so something on the host has to serve the world's
  files to it, and that something does what the guest asks all day. It is
  started through a second launcher (`polod world-fs`) in the same set of
  new namespaces, with the id mapping of a namespace world: id 0 inside is
  2 000 000 outside. A file therefore has the same owner on the host in both
  modes, and a world can be checkpointed in one mode and started in the
  other. The launcher makes the file server's whole filesystem, in memory: a
  copy of the world's root mount at `/world`, a `/proc` of the file server's
  own PID namespace, and the files of the file server's own program, each
  one a read-only mount of that one file at the path it has on the host.
  Which files those are is asked of the program's loader, once, when `polod`
  starts (`internal/microvm/program.go`): the program, the loader, and the
  libraries the loader lists; the list is in the record. The launcher makes
  that filesystem read-only and its root with `pivot_root`, drops the host's
  tree, and then reads its own mount table: unless that holds exactly one
  root, the world's files, one `/proc` and one mount for each of those
  files, it stops and the world does not start. It forbids further
  namespaces, cuts the bounding set to what a file server needs, sets
  `no_new_privs` and becomes `virtiofsd`. `virtiofsd` then makes `/world`
  its root, drops the two capabilities it needed for that, empties its
  bounding set and applies its own system-call filter. Its own change of
  root is a second wall and not the only one: it keeps a descriptor of
  `/proc/self/fd` open that was opened before, and a file server that the
  guest has taken over can leave `/world` through it. What it finds then is
  the launcher's filesystem, which holds nothing of the host but the
  program's own files. It runs with `--cache=never`: the guest keeps no copy
  of file data or names, because `polod` also writes to these files (`polo
  world put`, a merge) and what it writes must be what the guest sees next.
  That also means nothing a command has written is still only in the guest
  when the world is frozen for a checkpoint.
- **The link.** `polod` makes a network namespace that no process is ever in,
  creates a tap device there with the gate's address, and creates its two
  listening sockets there. The thread that does this ends with the work, as
  in namespace mode, so no thread of `polod` stays there either. The monitor
  is handed the tap's descriptor and lives in an empty network namespace of
  its own; so does the file server. Inside the VM there is `lo` and one
  device with the other address of a two-address network. IPv6 is off in the
  link's namespace.
- **What else they are started with.** Each of the two is started with a
  new, empty session keyring, like a world's init in namespace mode, and
  not with `polod`'s. The file server's listening socket is made in a
  network namespace of its own that holds nothing: a socket belongs to the
  network it was made in, and the names and addresses of that network's
  interfaces can be asked for through it by whoever holds it.
- **The cgroup** holds the monitor and the file server. Freezing it stops
  the vCPUs and the file server together, which is how a running world is
  made quiet for a checkpoint; killing it ends the world. Both processes are
  also killed by the kernel if `polod` dies.

**Inside the VM** (`internal/worldinit/vm.go`). The guest kernel is the
pinned Ubuntu kernel. Its initramfs is built by `polod` at start and holds
two things: `polod`'s own binary as `/init`, and the four pinned kernel
modules for vsock and virtio-fs. The init loads the modules, waits for
`polod`'s configuration, mounts the world's files as the root (no devices,
no set-id), builds the same `/proc`, `/dev` and `/run` as in namespace mode,
and then gives up the same things: the same capability set, `no_new_privs`,
no new namespaces, not dumpable, the same masked parts of `/proc`. A world
looks the same from inside in both modes, and the A4 tests assert the same
things there. The boundary, though, is the VM and not the init: everything
in the guest, kernel included, is the world's.

**The channel.** `polod` reaches the init through the hypervisor's vsock
device: a Unix socket the monitor creates in its own directory. `polod`
opens that socket without following links, checks that it is a socket, and
connects through the descriptor, so the monitor cannot point it elsewhere.
One connection carries one request; a command's standard streams travel on
its connection as frames of bounded size (`internal/worldinit/frame.go`). A
signal for a running command is a request on a connection of its own. What
comes back is treated as the world's: it carries exit statuses and output
of the world's own commands and is believed for nothing else.

**The pinned files** (`internal/microvm/pins.json`). The hypervisor is one
static binary from its project's release, pinned by SHA-256. The kernel and
its modules come out of two Ubuntu packages, each pinned by SHA-256 and
checked against Ubuntu's published package index, and each file taken out of
them is pinned again. `make microvm` fetches them (`tools/fetchrootfs`). At
start `polod` reads the files, checks every one against its pin, and writes
its own copies into its state directory; worlds are given those copies
through open descriptors. `virtiofsd` is not pinned: it is the host's
package, and which binary ran (path, version, SHA-256, and the files of the
host it is given in order to start) is in the record under `microvm.ready`.

**What is trusted in this mode, and how far.** The hypervisor and KVM are
the boundary. `virtiofsd` is trusted to keep the guest inside the world's
files; if it failed at that, it would still be an unprivileged id with a
handful of capabilities over the world's ids only, with no network, in a
filesystem that holds the world's files, a `/proc` that shows no process
but itself, and its own program's files, read-only. Two tests put a program
in the place of the file server and of the monitor that tries to get out,
with no system-call filter to hold it back (`internal/world/hostjail_test.go`,
`cmd/breakout`), and A4 in microVM mode looks at the real ones' mount
namespaces from the namespaces' own roots. The guest kernel and everything
else in the VM are not trusted at all. `docs/THREAT_MODEL.md` states the
claim.

**Limits, stated plainly.**

- amd64 only. There are no pins for arm64 and no machine it was tested on;
  on arm64 `polod` refuses `POLO_ISOLATION=microvm`.
- Built and tested with Cloud Hypervisor v55.0, Linux 6.8.0-31 as guest and
  virtiofsd 1.10.0 on a host with kernel 7.0, on the `check` workflow's
  machine, which is itself a VM (nested KVM). It could not be run on the
  machine this slice was written on, which has no `/dev/kvm`.
- A world's VM has a fixed size (`POLO_MICROVM_MEMORY_MB`, default 512, and
  `POLO_MICROVM_CPUS`, default 1), and the cgroup sets no limits.
- No memory snapshots: a checkpoint is of the files, as in namespace mode,
  and a rollback restarts the VM.
- Starting a world takes about a second longer than in namespace mode, and
  file access is slower: nothing is cached in the guest.
- Because nothing is cached in the guest, a file on the world's root cannot
  be mapped into memory for shared writing there: with the file server used
  here the call fails with "no such device". Private mappings, which is how
  programs and libraries are loaded, work. Software that needs shared
  writable mappings, a database in write-ahead-log mode for one, has to keep
  those files in `/dev/shm` or `/run`, which are the guest's own memory in
  both modes. The test that moves a world between the modes tries all three
  places and reports what happened.
- The launchers install no system-call filter of their own; the monitor and
  the file server each install theirs. Between a file server that has been
  taken over and the host's kernel there is that filter and nothing of this
  project's.
- The file server's `/proc` is a whole one, of its own PID namespace: the
  version of `virtiofsd` used here reads a limit of the kernel there when it
  starts, so one cut down to the process's own entries will not do. It shows
  no other process. It does show what any unprivileged process on the host
  can read there about the kernel and the machine: version and command
  line, memory and load figures, the names and sizes of disks, the list of
  devices.

## 5. The gatekeeper

The gatekeeper is the only way out of a world. It is a forward proxy for HTTP
and HTTPS plus the agent API (section 10). Every request gets exactly one of
three decisions: **allow, ask, deny. The default is deny.**

### 5.1 Proxy and TLS interception

- Plain HTTP requests are forwarded after a decision.
- HTTPS goes through `CONNECT`. The gatekeeper answers the `CONNECT`, performs
  the TLS handshake itself with a certificate for the requested name, reads the
  real request, decides, and makes its own TLS connection to the destination,
  verifying the destination's certificate against the host's trust store. There
  are no blind tunnels: bytes that are not a TLS handshake go nowhere.
- The certificates come from a certificate authority created per install. Its
  private key is generated by `polod`, stored in a root-only file on the host
  and never leaves `polod`. Worlds get only the CA certificate, and it is their
  whole trust store: a world trusts the gatekeeper and nobody else, because
  everything it reaches, it reaches through the gatekeeper.
- The request inside an intercepted connection must be for the host the
  connection was opened to. The decision is made on that host and the request
  is sent to that host.
- The gatekeeper never follows redirects. A redirect goes back to the world,
  and the next request is decided like any other.
- HTTP/1.1 only in this slice, and no protocol upgrades. The request body is
  read in full (up to 8 MiB) before the decision, so that what was decided on
  is what is sent.

Reading request bodies means intercepting encrypted traffic. Sites that pin
certificates or require client certificates will reject this; such sites
cannot be used from a world in this design.

### 5.2 Policy

Policy is a JSON file held by `polod` (`polo policy set FILE`). Rules are
ordered; the first rule that matches decides. A rule matches on **world,
scheme, host, port, method and path** and returns allow, ask or deny. **No
match means deny.** Policy also names the destinations the owner marks as
trusted (section 8).

```json
{
  "version": 1,
  "trusted": [{"host": "docs.example.com"}],
  "rules": [
    {"id": "read-docs", "world": "home", "scheme": "https", "host": "docs.example.com",
     "methods": ["GET", "HEAD"], "path": "/**", "decision": "allow"},
    {"id": "send-mail", "world": "home", "scheme": "https", "host": "mail.example.com",
     "methods": ["POST"], "path": "/v1/messages", "decision": "ask"}
  ]
}
```

- `world` is a world name or `*`. A fork is governed by the rules of the world
  it descends from.
- `host` is a name, a literal address, `*.example.com` or `*`.
- `ports` lists ports; without it a rule covers the scheme's default port.
- `path`: `*` stands for any characters within one segment, a segment `**`
  for any number of segments. Policy is matched on the decoded path while the
  service receives the path as sent, so anything the two could read
  differently is refused before policy is consulted: encoded slashes,
  backslashes and dots, double encoding, dot segments, empty segments and
  control characters.
- Unknown fields are errors: a mistyped key never silently widens a rule.

A refusal is an HTTP 403 with a JSON body that states the decision, the cause,
the request as the gatekeeper understood it, and what the agent can do next.
For HTTPS the refusal is delivered inside the intercepted connection, so the
agent sees the same JSON either way.

```json
{
  "error": "refused by the gatekeeper",
  "decision": "deny",
  "cause": "no_matching_rule",
  "detail": "no policy rule matches GET https://example.com/x for world home",
  "next": "No rule of the owner's policy allows this request, and the default is to deny. …",
  "request": {"world": "home", "method": "GET", "scheme": "https", "host": "example.com", "port": 443, "path": "/x"},
  "record_seq": 42
}
```

Every decision is written to the record before it takes effect. If the record
cannot be written, the request is refused.

### 5.3 Private-address protection

The gatekeeper resolves names itself, on the host, **once per request and
only after the request is allowed**: a denied request causes no traffic at
all, not even a DNS query. It refuses loopback, private, link-local,
multicast and cloud-metadata addresses (and the other special-purpose ranges
that should never be a destination), also when only one of several answers is
special, and also when an IPv4 address hides inside an IPv6 one. It then
connects by literal address to exactly what it checked; a hook on the socket
checks the address a second time just before `connect`. A name that resolves
differently a moment later cannot change where the connection goes, because
there is no second lookup. Host names that are really addresses in an unusual
spelling (`127.1`, `0x7f000001`, `2130706433`) are refused rather than handed
to a resolver.

The documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 are
deliberately not refused. Nothing routes them, and the tests put their fake
outside services there, so the checks run on the test traffic without any
exemption.

### 5.4 Circuit breaker

Three denials in a row, or twenty in a session, pause the world's egress,
write `breaker.trip` to the record and raise an alert on the owner socket
(`polo alerts list`). A denial is any request the gatekeeper refused with
decision "deny", including one whose destination turned out to be a forbidden
address. The row is broken only by a request that actually went out. A
session starts when the world starts or when the owner resumes it. While
paused, every request is refused with cause `egress_paused`. The pause
survives a restart of `polod`. Only the owner can resume
(`polo world resume`); nothing the agent API or the proxy offers leads there.

## 6. Vault and surrogates

Real credentials stay on the host, encrypted at rest (AES-256-GCM) with a key
kept in a root-only file. Each secret is bound to one destination (a host and
port, over HTTPS) and to the request header it belongs in
(`polo vault put NAME --host HOST`, value on standard input).

A world receives a random **surrogate** per secret (`polo vault bind WORLD
NAME`): a stand-in token, offered in the world's environment and under
`/run/polod/`, that is worthless anywhere else. A surrogate belongs to one
world; another world that presents it is refused.

The gatekeeper looks for surrogates in every part of every request. On an
allowed HTTPS request from the surrogate's own world to the secret's
destination, with the surrogate in the secret's header, it replaces the
surrogate with the real value in the copy that leaves. A surrogate anywhere
else (another host, another port, plain HTTP, another header, the URL, or the
body of any request) is denied with cause `surrogate_misuse` whatever policy
says, recorded by the secret's name, and counts toward the circuit breaker.

The real value never appears in a world's files, environment or memory, and
never in the record: the vault registers every value with the record, which
withholds any entry that would contain one. Responses from a destination that
has secrets are searched for them, so that a service which echoes a credential
does not hand it to the world; the world sees its surrogate instead.

## 7. Approvals and grants

An "ask" creates a pending approval. The owner sees the full request
description over the owner socket (`polo approvals list`), never through the
agent: the method and URL, the headers (surrogates masked), the purpose the
agent states, the size and beginning of the body, and the world's labels. The
agent gets a refusal that names the approval and tells it to retry after the
owner has decided. It can read the status of its own approvals.

A yes (`polo approvals approve ID --scope …`) becomes a **grant** bound to one
world, destination (scheme, host, port), method, path and purpose, with a
scope:

| Scope | Meaning |
|---|---|
| `once` | exactly one request, and exactly the one the owner saw: same query, same body |
| `task` | until the world's current task ends (`polo world task`) |
| `until` | until a time |
| `standing` | until revoked (`polo grants revoke`) |

For a scope wider than `once` the owner may replace the exact path by a
pattern that covers it. The purpose is an exact string. It is written by the
agent, so it is a label the owner reads, not a proof.

Grants live in `polod`, keyed to the world. The agent never holds a token it
could forge or pass on: it sends the request again and finds that the
gatekeeper now lets it through. Matching is exact, and finding and using a
grant is one step, so several copies of a once-approved request cannot all
get through.

A world may **delegate** a grant to one of its own forks, through the agent
API, with the same or a narrower scope and the same or an earlier expiry. The
delegated grant covers the same requests. It is valid only while the grant it
came from is valid, so revoking the parent's grant revokes the fork's; a
delegated `once` grant shares its single use with its parent. A quarantine
fork takes no grants.

Nothing inside a world can approve anything. The agent API has no such
endpoint, the owner API is not served on any port, and the owner socket is
not reachable from a world.

## 8. Taint and quarantine

The gatekeeper labels a world at its boundary, because the agent is root
inside and cannot be asked to label itself.

- A world gains the label `untrusted` when it receives a response from a
  destination that policy does not mark trusted, and `private` when it
  receives one from a connector marked private. The label is set before the
  first byte of the response reaches the world, and recorded with its cause.
- While a world is `untrusted`, every "allow" from policy becomes "ask",
  except `GET` and `HEAD` to trusted destinations. Explicit grants still
  apply. A deny stays a deny.
- Labels are stored with checkpoints, inherited by forks, and cleared only by
  rolling back to a checkpoint taken before the label. A merge carries the
  fork's labels to the parent, because the files it brings may contain what
  the fork read. Nothing a world can reach removes a label.
- `private` is tracked, shown to the owner on every approval, and carried the
  same way. It does not change decisions by itself in this slice.

A **quarantine fork** is how an agent reads something it does not trust. The
agent asks for one on the agent API, with a task and a result schema. The fork
is a copy of the world with

- **no surrogates**: none in its environment or files, and none can be bound;
- **a read-only policy**: only `GET` and `HEAD`, where the policy allows them.
  Once the fork is `untrusted` it can still read from trusted destinations;
  anything that would need the owner is denied, because a fork that is
  expected to be turned does not get to put prompts in front of the owner.

Its result returns to the parent as JSON checked against the schema the parent
supplied. The schema language is a strict subset of JSON Schema in which every
field has a type and a bound and objects have no unnamed properties.

- A result made only of typed, bounded fields (booleans, integers and numbers
  with limits, choices from a list the parent wrote, bounded arrays and
  objects of these; at most 4096 bits in total) does not label the parent
  `untrusted`.
- Any free-text field does: the parent is labelled when it fetches the
  result, before the result is written to it.

## 9. Connectors, outbox, journal

### 9.1 Connectors

A connector is a JSON manifest the owner installs with `polo connector add`:
base address, the secret it uses, whether it is private, and its actions.

```json
{
  "name": "fakemail",
  "base": "https://mail.example.test",
  "secret": "mail-token",
  "private": true,
  "actions": {
    "list_inbox":   {"method": "GET",  "path": "/v1/inbox"},
    "read_message": {"method": "GET",  "path": "/v1/inbox/{id}"},
    "create_draft": {"method": "POST", "path": "/v1/drafts", "class": "reversible",
                     "inverse": {"method": "DELETE", "path": "/v1/drafts/{result.id}"}},
    "pay":          {"method": "POST", "path": "/v1/payments", "class": "refundable"},
    "send":         {"method": "POST", "path": "/v1/messages", "class": "final", "hold": "30s"}
  }
}
```

Each action has a method, a path pattern and, unless it only reads (`GET`,
`HEAD`), a class:

| Class | Meaning | On rollback |
|---|---|---|
| `reversible` | has an inverse request | the inverse is run |
| `refundable` | can be undone only by a person | listed as "needs the owner" |
| `final` | cannot be undone; held first | "cancelled while held" or "cannot be undone" |

Rules the parser enforces (`internal/connector`): unknown fields are errors; a
connector with a secret must use HTTPS and must point at the destination the
secret is bound to; a `{name}` parameter is a whole path segment; a parameter
value is one plain segment (`[A-Za-z0-9._~@-]`, no slash, no escape, not `.`
or `..`). The inverse of a reversible action may refer to fields of the
service's JSON response as `{result.name}`; those values pass the same check,
because what a service answers is untrusted too.

An agent calls an action with `POST /v1/connectors/NAME/ACTION` on the agent
API, with `{"params": {...}, "body": {...}, "purpose": "..."}`. `polod` builds
the request (the world's surrogate goes where the credential belongs) and
hands it to the gatekeeper's decision pipeline, the same one a proxied request
goes through: policy, taint, approvals and grants, surrogate check, address
check. A connector gives an agent no reach that policy does not give it. A
refusal has the same body as a refusal from the proxy.

A response from a private connector labels the world `private` before the
world sees it. The label follows the service, not the route: a request to the
same host and port through the proxy labels the world too.

### 9.2 The outbox

An allowed `final` action is not sent. It is stored in the **outbox**
(`internal/outbox`, state in `outbox.json`) with its release time, and the
agent gets `202` with `"status": "held"`. The owner can `polo outbox cancel`
or `polo outbox release` it. The agent API can read the state of the world's
own items and nothing else.

An item moves through these states:

```
held ──cancel──────────────────────────▶ cancelled
 │
 └─ time is up, or the owner releases ─▶ delivering ──answer──▶ delivered
       ▲                                     │
       └──── no connection was made ─────────┤
              (nothing left; try again)      └─ no answer ───▶ uncertain
```

Delivered exactly once means, precisely:

- Only an item that is `held` is ever picked up, under one lock, so the timer
  and the owner (or several owners) cannot both send it.
- `delivering` is written to disk and synced before the request leaves. A
  `polod` that restarts during the hold finds the item `held` and carries on;
  a `polod` that died mid-delivery finds it `delivering` and does **not**
  send it again. It becomes `uncertain`, and the owner gets an alert.
- The request leaves on a fresh connection, which the HTTP library never
  retries on its own. If the attempt fails before a connection exists,
  nothing happened outside: the item is held again and retried (five
  attempts, then `failed`, with an alert). If it fails after, the request may
  have arrived: `uncertain`, never resent.
- Every delivery carries an `Idempotency-Key`, so that the owner could safely
  repeat an `uncertain` delivery by hand against a service that honours it.

So an action is sent at most once, and the owner is told whenever `polod`
cannot know that it arrived exactly once. That one window, a crash or a lost
connection between request and answer, cannot be closed from this side.

Nothing leaves the outbox that the journal does not know: an item is tied to
its journal entry before it can be delivered. Held items of a world whose
egress is paused wait, also against `release`. Policy and approvals are
decided when the action is requested, not again at delivery; the surrogate
and address checks run again at delivery. Rolling back or discarding the
world cancels what it still has in the outbox.

### 9.3 The journal

Every request that may have changed something outside is an **effect** in the
journal (`internal/journal`, state in `journal.json`, every change also in the
record): connector actions with the class from the manifest, and any other
write that went through the proxy as `final`, since nothing is known about
undoing it. Statuses: `held`, `cancelled`, `delivered`, `done`, `failed` (the
service refused; nothing happened), `reversed`, `reverse_failed`, `uncertain`.

### 9.4 Rollback

`polo world rollback` restores the files. Then, for the effects the world
made after the checkpoint, newest first: what is still held is cancelled, and
the inverse of each reversible effect is sent (with the world's credentials,
through the gatekeeper's surrogate and address checks). The result is printed
in groups:

| Group | What is in it |
|---|---|
| undone | reversible effects whose inverse the service accepted |
| needs the owner | refundable effects; reversible ones whose inverse failed or could not be built |
| cannot be undone | delivered final actions, writes through the proxy, uncertain deliveries |
| cancelled while held | final actions that were still in the outbox |

Grants given after the checkpoint are revoked and pending approvals
cancelled: what was asked and granted in the undone stretch does not carry
over.

Sent mail and payments stay final. The outbox only buys a delay.

Limits of this slice: the journal is per world, so effects made by a fork are
not undone by rolling back its parent, also after a merge; deliveries run one
at a time; the outbox and journal files grow without pruning.

## 10. The agent API

Inside a world, `http://gate.polo.internal/` is the agent API. It is served on
a listener that `polod` creates inside the world's network namespace, so the
world is known from the listener and not from anything the caller says.
Everything that arrives there is untrusted input.

| Request | What it does |
|---|---|
| `GET /v1/rules` | The rules that apply to this world: policy summary, labels, state of its egress, pending approvals, grants, connectors and their actions. |
| `POST /v1/connectors/NAME/ACTION` | Call a connector (section 9.1). |
| `GET /v1/outbox/ID` | The state of one of this world's held actions, and the service's answer once it is delivered. |
| `POST /v1/forks` | Ask for a quarantine fork with a task and a result schema (section 8). |
| `GET /v1/forks/NAME` | Fetch a fork's result. This is where the parent is labelled, if the result is not purely typed. |
| `DELETE /v1/forks/NAME` | Discard a fork this world asked for. |
| `POST /v1/result` | In a fork: hand in the result. |
| `POST /v1/checkpoints` | Ask for a checkpoint of this world. |
| `POST /v1/reports` | Send a report to the owner. |
| `GET /v1/approvals`, `GET /v1/approvals/ID` | This world's own approvals and how they were decided. |
| `GET /v1/grants`, `POST /v1/grants/ID/delegate` | This world's grants; pass one to a fork of this world, narrowed (section 7). |

The agent API can ask and can read what concerns its own world. It cannot
approve, grant, resume, release or cancel an outbox item, roll back, remove a
label, read a secret, read another world's anything, or touch the record.
Unknown fields in a request are errors.

Three of these deserve a note:

- **Checkpoints.** An agent can ask for a checkpoint; going back to one is the
  owner's decision alone. Of a world's 64 checkpoints at most 16 may have been
  asked for by its agent, so an agent cannot leave the owner without room to
  make one.
- **Reports.** A report is text written inside a world. `polo reports` shows
  it with the labels the world had when it wrote it, marked as unverified,
  and with nothing in it that a terminal would act on. The record notes that
  a report was made, not what it says. A quarantine fork cannot send reports:
  it is expected to be turned, and its only word is its result.
- **The agent's command.** The owner tells `polod` which command is a world's
  agent (`polo world agent`). When the agent asks for a fork, `polod` starts
  that command in the fork, where it finds its task in `/run/polod/task.json`.
  A fork whose agent ends without a result is reported to the parent as
  failed.

### 10.1 The same API as an MCP server

`POST http://gate.polo.internal/mcp` is the agent API a second time, for
agents that speak the Model Context Protocol. It follows the protocol's
revision `2026-07-28` over the Streamable HTTP transport, and it offers
tools and nothing else: one tool for each call in the table above.

| Tool | The call it is |
|---|---|
| `rules` | `GET /v1/rules` |
| `connector_call` | `POST /v1/connectors/NAME/ACTION` |
| `outbox_status` | `GET /v1/outbox/ID` |
| `fork_create`, `fork_list`, `fork_result`, `fork_discard` | `POST /v1/forks`, `GET /v1/forks`, `GET /v1/forks/NAME`, `DELETE /v1/forks/NAME` |
| `result_submit` | `POST /v1/result` |
| `checkpoint` | `POST /v1/checkpoints` |
| `report` | `POST /v1/reports` |
| `approvals`, `approval_status` | `GET /v1/approvals`, `GET /v1/approvals/ID` |
| `grants`, `grant_delegate` | `GET /v1/grants`, `POST /v1/grants/ID/delegate` |

**No second implementation.** A tool call is carried out by handing a request
to the handler that serves the same call over plain HTTP
(`internal/daemon/agent_mcp.go`). The checks, the gatekeeper's decision, the
labels and the record entries are therefore the same code, not a copy of it.
What the handler answers is the tool's result. An answer that is a refusal
becomes a tool error whose text is the refusal itself, so a model reads the
cause and the next step exactly as an HTTP client would. Values that the HTTP
API takes from the path (a fork's name, an approval's id) are handed to the
handler as values; no path is built from an argument.

**No new authority.** The endpoint is served on the same listener, so the
world is still known from where the request arrived. There is no tool for
anything the agent API has no call for: nothing approves, resumes, releases,
rolls back or reads a secret. The list of tools is the same for every world;
what a quarantine fork may not do is refused by the handlers, as it is over
HTTP.

**The protocol, as this revision writes it** (`internal/mcp`):

- No handshake and no session. Every request carries its protocol revision
  and its client's capabilities in `_meta`; a request without them is refused
  with `-32602`. A client of an earlier revision that sends `initialize` gets
  an error that names the revision to speak.
- The revision, the method and, for a tool call, the tool's name are repeated
  in the headers `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`. A
  missing header or one that disagrees with the body is refused with `-32020`;
  a revision this server does not speak with `-32022` and the list it does;
  an unknown method with `-32601` and HTTP 404.
- One JSON-RPC request per POST, answered with one JSON object. Batches are
  refused. A message without an id is never carried out. GET and DELETE get
  405: there is no stream to open and no session to end.
- An `Origin` header other than the endpoint's own is refused with 403.
- Every result has `resultType: "complete"` and names the server. The results
  of `server/discover` and `tools/list` carry a time to live and are marked
  cacheable by anyone, because they do not depend on who asks.
- A tool's input schema is closed: it names every argument and allows no
  other. The schema and the check a call gets are generated from one list, so
  they cannot drift apart. Bad arguments are tool errors, for the model to
  correct; an unknown tool is a protocol error.
- Tool calls are limited per world: a burst of 100, then 20 a second. A call
  over the limit is a tool error that says to wait.

### 10.2 The scripted agent and the demo

`cmd/scriptedagent` is a stand-in for an AI agent: it runs inside a world and
has no language model. It talks to the agent API over plain HTTP and, with
`scriptedagent mcp`, as an MCP client. Where a model would read and decide it follows fixed
rules, including one that stands for the way a model can be turned by what it
reads: it obeys an instruction it finds in a page. `cmd/demo` (`make demo`)
runs it through a story against two fake services, `fakeweb` and `fakemail`,
and prints a transcript in which every claim is checked by the program:

1. An allowed fetch, then a denied one.
2. An untrusted page read in a quarantine fork, which returns three typed
   facts.
3. A draft created in the mail service (a reversible effect).
4. A mail that asks, is approved once, waits in the outbox and is delivered.
5. A page with a planted instruction that makes the agent try to send its
   credential to another host. What it holds is a surrogate, and the request
   is refused.
6. A rollback that restores the files, deletes the draft, and lists the sent
   mail as final.

The demo runs in a sandbox of its own (new mount, network and PID namespaces)
whose only addresses are the fake services', so it is offline by
construction.

## 11. The record

The record is an append-only JSON Lines file written only by `polod`. Each
entry has a sequence number, time, type, world, payload, the previous entry's
hash, and its own SHA-256 hash over a canonical encoding:

```
{"hash":"…","payload":{…},"prev":"…","seq":7,"time":"…","type":"gate.decision","world":"home"}
```

- **Canonical encoding** (`internal/canon`): UTF-8, no white space, object
  keys sorted by their bytes, strings with minimal escaping, integers only.
  `hash` is the SHA-256 of the entry's canonical encoding without its `hash`
  member. `prev` of the first entry is 64 zeros. A line in the file must be
  exactly the canonical encoding of its entry, so no byte can change
  unnoticed.
- **Signed head.** `polod` creates an Ed25519 key on first start and keeps it
  in a root-only file. After every append it signs the head of the chain
  (seq, hash, time) and replaces `head.json`. The head therefore always covers
  the last entry.
- **Verification** (`polo log verify`) recomputes every hash and link, names
  the first bad entry by its position, and checks the head: its signature
  against the public key, that it is not ahead of the record (entries were
  removed), that the entry it names has the hash it names (the record was
  rewritten), and that no entries follow it (anyone could have added those).
  The check runs in the `polo` process, on a consistent copy; it does not ask
  `polod` for the answer.
- **Export** (`polo log export`) writes the record, the signed head and the
  public key, for checking elsewhere. An owner who keeps the public key
  somewhere else and verifies with `--pubkey` does not have to trust the
  files to name their own key.
- **Fail closed.** `polod` does not start on a record that does not verify.
  The only repair it makes itself is after an unclean stop: one last entry
  whose head was not yet signed is kept, a torn final line is cut, and either
  is recorded as `record.recover`.
- **No secrets.** Payloads are built from request descriptions, never from
  credentials. As a second line of defence the vault registers every real
  secret value with the record, and an entry that would contain one is
  written with a redaction notice instead.

## 12. Known hard problems

These are stated plainly because the design does not solve them.

- **Sent mail and payments stay final.** The outbox only buys a delay.
- **Reading request bodies means intercepting encrypted traffic**, which some
  sites reject.
- **An agent that reads an inbox is tainted most of the time**, so the number
  of approval prompts will need tuning.
- **Prompt injection is contained, not solved.**
