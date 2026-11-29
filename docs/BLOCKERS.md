# Blockers

What could not be met in the environment this slice was built in, with the
evidence, and what is asked of the owner of this repository.

## A16 and stretch S1: microVM mode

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

So microVM mode could not have been run or tested here, and it was not built.
`polod` refuses `POLO_ISOLATION=microvm` with a message that says so. On this
machine `make check` prints:

```
A16  MicroVM (stretch)    SKIPPED  /dev/kvm is absent on this machine (stat /dev/kvm: no such file or directory), so microVM mode (stretch S1) cannot run
```

and exits 0, with A1 to A15 as PASS.

**What is the case elsewhere.** On a machine that has `/dev/kvm`, the A16
test fails instead of skipping, on purpose: the production boundary is
missing there, and a skip would hide that. The `check` workflow runs on
GitHub's Ubuntu 24.04 runner, which has `/dev/kvm`. Its runs show every other
criterion passing from a clean checkout and end like this (run 13 of the
workflow, for the M8 commit):

```
--- FAIL: TestA16_MicroVM (0.00s)
    a16_microvm_test.go:19: this machine has /dev/kvm, but microVM mode (stretch S1) is not built; see docs/STATUS.md
A15  Demo and docs        PASS     3 tests
A16  MicroVM (stretch)    FAIL     1 of 1 tests failed
15 of 15 required criteria PASS; A16 FAIL; 152 of 153 tests passed
make: *** [Makefile:47: check] Error 1
```

So the workflow is red on every push, for this one reason.

**The question.** How should a missing stretch goal be treated on machines
that could run it? The choices seen:

1. Leave it as it is: `make check` fails on such machines until S1 is built.
   This is the strict reading of the brief and what the code does now.
2. Build S1 (Firecracker or Cloud Hypervisor) on a machine with `/dev/kvm`.
3. Report A16 as FAIL but do not let a stretch criterion decide the exit
   status of `make check`.

Nothing was changed to make the workflow green. Hiding `/dev/kvm` from the
test, or turning the failure into a skip, would be weakening a control to get
a pass.
