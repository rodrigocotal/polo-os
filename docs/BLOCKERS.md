# Blockers

What could not be met in the environment this slice was built in, with the
evidence, and what follows from it.

## A16 and stretch S1: microVM mode cannot run on the build machine

**What the brief says.** S1, microVM mode, is a stretch goal "only if
`/dev/kvm` exists". A16 is PASS if S1 was built and A4 to A14 pass in microVM
mode, and SKIPPED, with the reason printed, if `/dev/kvm` is absent.

**What is the case on the build machine.** There is no `/dev/kvm`:

```
$ uname -sm
Linux x86_64
$ ls -l /dev/kvm
ls: cannot access '/dev/kvm': No such file or directory
```

So no virtual machine can be started there, and `make check` prints, as the
brief provides:

```
A16  MicroVM (stretch)    SKIPPED  /dev/kvm is absent on this machine (stat /dev/kvm: no such file or directory), so microVM mode (stretch S1) cannot run
```

and exits 0, with A1 to A15 as PASS.

**How this stood before.** At the end of M9, S1 was not built. On a machine
that does have `/dev/kvm` the A16 test then failed on purpose, because the
production boundary was missing there and a skip would have hidden it. The
`check` workflow's machine is such a machine, so the workflow was red on
every push, for that one reason:

```
A16  MicroVM (stretch)    FAIL     1 of 1 tests failed
15 of 15 required criteria PASS; A16 FAIL; 152 of 153 tests passed
```

The question put to the owner of this repository was how to treat that.
The answer was to build S1, with Cloud Hypervisor, and to use a scratch
branch to run it on the `check` workflow's machine, since nothing else
within reach has KVM.

**How it stands now.** S1 is built (`docs/STATUS.md`, section S1). On the
`check` workflow's machine, which has `/dev/kvm`, `make check` from a clean
checkout runs A4 to A14 a second time with every world a virtual machine
and ends:

```
A16  MicroVM (stretch)    PASS     1 tests
15 of 15 required criteria PASS; A16 PASS
```

Nothing was changed in A4 to A14 to get there except that tests which look
at a world from the host assert, in microVM mode, what must hold in that
mode. No test was skipped, removed or loosened; see the section S1 for what
those assertions are.

**What is still true, and cannot be helped from here.**

- On the build machine the mode cannot be started, so it could not be
  observed, measured or debugged there. Everything known about it comes from
  the workflow's logs. A16 on the build machine is SKIPPED, not PASS.
- The mode is built for amd64. On an arm64 host with `/dev/kvm`, A16 fails:
  there are no pinned files for that architecture and the mode was never run
  on one. That is the honest result for such a host, and it means `make
  check` does not exit 0 there.
- It ran on one kind of host only: the workflow's machine, where KVM is
  itself nested inside a cloud VM. It has not run on bare metal.
