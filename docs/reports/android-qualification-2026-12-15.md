# Android qualification preflight on 15 December 2026

**Stopped during staging before enrollment.** The disposable Paris guest
verified the [rebuilt disk pair](android-builder-2026-12-15.md) for
`eb0a239a3` and the other four smoke artifacts. The private staging
script refused the elapsed time. No installed Shapebox qualification
was attempted. Keep the candidate unqualified and the Android pins unset.

## Host and guest

The hourly EM-B212X-SSD supplied an Intel Xeon E5-2640 v3, microcode
`0x49`, with 32 logical processors and kernel `6.8.0-146-generic`.
KVM API 12, disposable VM creation and nested VMX passed. The host
had no advertised SHA extensions in the observed CPU flags. The RAID
resynchronization was 16% complete after staging. There was no controlled
comparison of the effects of CPU, cache or storage activity.

The signed Ubuntu 24.04 image matched SHA-256
`8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757`.
The guest used eight vCPUs, 32 GiB memory, a 48 GiB OS disk and
a 320 GiB data disk with space allocated before boot and discard disabled.
After reboot, kernel `6.8.0-155-generic`, nested KVM, active XFS project
quota enforcement and an independent writable clone passed. The guest
reported 32,229,388 KiB available memory. No shared lab storage was used.

## Timing evidence

The serial `sha256sum` command returned success before the elapsed-time
assertion failed. The private driver discarded stdout on that failure.
The failed assertion establishes at least 60 seconds. The exact elapsed
time and pass number are unknown. A separate read-only diagnostic
rechecked all six hashes with two Python workers.

| Source | Elapsed seconds |
| --- | ---: |
| Firecracker | 0.013 |
| Jailer | 0.017 |
| Root disk | 27.171 |
| Kernel | 0.310 |
| Initrd | 0.045 |
| Data disk | 40.886 |
| Total wall time | 40.907 |

The diagnostic included four smaller artifacts alongside the disks.
The 60-second serial limit and 40-second paired target were local
planning choices. The two-worker measurement left about four seconds
against the [helper GET budget](../../internal/localhelper/generation.go),
which also includes queuing and other work. Neither measurement proves
that the Go runtime would miss its deadline. No product timeout occurred.

At the time of this drill the [service planner](../../internal/serviceinstall/plan.go)
loaded the profile twice for automatic qualification. [Profile loading](../../internal/hostruntime/profile.go)
checks the disks serially. [Generation and qualification](../../internal/hostruntime/policy.go)
each verify both disks in parallel before a fresh smoke run. The
[runner](../../internal/hostruntime/runner_linux.go) also verifies clones
and rechecks sources. The helper GET allows 45 seconds. The
[smoke server](../../internal/localhelper/smoke.go) allows 120 seconds
and the [runner budget](../../internal/hostruntime/journal.go) is 90
seconds after intent. Do not equate any single hashing duration with
the complete operation.

## Cleanup and next observation

Guest shutdown and deletion restored 883 GiB free on the parent. The
provider cleanup guard confirmed the server and key were gone. An
independent check found no servers across six zones and no project SSH
keys. Both matching local key files were removed within 1,718 seconds
of the lease start. The hourly price was €0.321 before VAT. The actual
invoice was not reviewed.

No control plane, ticket, service plan or running node was created in
this guest. The [qualification receipt](../runbooks/android-qualification-review.md),
pin review, registration and managed lifecycle runs remain separate.
For the next approved test, prefer a CPU exposing SHA acceleration to
the nested guest. Measure the actual Go validators on the verified
inputs and preserve timings on refusal. Keep the production deadlines
and full disk checks intact.

## Local timing test after cleanup

A new [opt-in timing test](../runbooks/android-source-timing.md) at
`8f1989a0b` ran on a separate Linux ARM64 container with two CPUs,
2 GiB RAM, no network, no host mounts and all capabilities dropped.
The profile, disk verification and Android profile sources matched
`eb0a239a3`. The inputs used the real candidate files and a generated
profile. The guest binaries never executed.

The final run passed the test environment checks, the guard and
report tests and both complete reads. Serial validation took 6.582
seconds and paired validation took 4.447 seconds. A separate disposable
copy with a changed data disk of the same size failed both passes.
Both printed elapsed time and `success=false` before the expected
nonzero exit. That negative run had warnings about PID 1, missing
machine ID and temporary filesystem support. The selected checks
use no process identity, machine ID or journal writes. The original
files stayed unchanged. These observations test the measurement method
only. They cannot predict timing on the intended AMD64 host.

## Planner recheck on 16 December

At `9f6e8c522` service planning now validates the smoke profile and
the disk contents once per plan. Both cgroup and network checks use that
profile. The planner rereads the protected profile and refuses to pin
different bytes, including formatting changes. Apply and upgrade checks
remain independent. No production deadline changed. The service installer
suite passed locally, including three shuffled race runs of the focused
tests. The 15 failing Mac hostruntime test groups also failed with the
prior profile loader. The Linux source guards passed apart from a skipped
real-boot test.

At `02ebf9998` the serial timing pass used the planner's actual profile
loader and compared the raw profile digest against an independent pin.
A disposable ARM64 Linux container with two CPUs, 2 GiB RAM, no network,
no host mounts and no capabilities used the older staged inputs, with
zero blocks stored sparsely. The disk sizes remained 4 and 8 GiB.

| Input | Serial (s) | Paired (s) | Result |
| --- | ---: | ---: | --- |
| Original six artifacts | 5.909 | 4.177 | Both passed |
| Same-size change to disposable data disk | 6.130 | 4.263 | Both refused |

The original run passed the guard and report tests. The negative run
reported both timings and returned a failure. No guest code ran.
These measurements include cache effects and exclude the rest of the
service plan, helper queues, boot and teardown. No comparison across
processors or qualification claim follows. Use the selected release's
fresh disk pair and initrd on the approved AMD64 guest.
