# Paris installation and workload on 15 December 2026 UTC

**The first persistent Linux machine reached Running.**
The [previous attempt](r8-fresh-install-drill-2026-12-14-fourth.md)
lost readiness before registration. This run observed two consecutive
heartbeat advances and confirmed Ready again before registration.

## Candidate and scope

The [R8 drill](../runbooks/r8-fresh-install-drill.md) used the
[PR #1148 merge](https://github.com/Shapehost/shapebox/pull/1148)
`af3ec5a605867680525dde878c3dabdf05cbbc7b`. Its ancestors include
#1034, #1037, #1038, #1040, #1044, #1080, #1092, #1136, #1138 and
#1139. Several changes landed together. This run cannot isolate the
effect of heartbeat cadence, paired reads or different hardware.

Two offline Go 1.27.3 builds of `v0.0.0-drill.1` for Linux AMD64
matched with a disposable signing key. The 17 manifest paths match
the [earlier list](r8-fresh-install-drill-2026-12-14-fourth.md#candidate-and-environment).
All ten public source comparisons passed. Native verification and
extraction matched the independent Linux reference.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `56c33b43a1b0b7872ffddcd74a9c68df0436951ca5757d3cd3f68a662c1b0edf` |
| Manifest | `26c3a515ad0f69268500795b54022cd5ed9c7ce2d762885b5be89357ef1bf0d5` |
| Normalized Linux tree | `66b6277b93b1033d325b1752fcb834a9f78c2716a513d60e1b3c379667811e4a` |

## Installation

- **Step 1 passed.** Five IPv4 connection attempts timed out and IPv6
  had no route before the first successful SSH connection. The Ubuntu
  24.04 parent had a Xeon E5-2640 v3 and two SATA SSDs with RAID1
  synchronization in progress. The fresh guest had eight vCPUs, 32 GiB
  RAM, a 48 GiB OS disk and 320 GiB of XFS storage. KVM API 12, nested
  VM creation, project quotas and writable clones passed after reboot
  on kernel `6.8.0-155-generic`. This single host provides no two-host
  NVMe or performance qualification.
- **Steps 2 and 3 passed.** The clean baseline contained no legacy
  names. The control plane and administrator session checks passed.
- **Step 4 passed.** The backup service ran from 06:43:56 to 06:44:05
  UTC at whole-second precision. Both backup timestamps fell inside
  the interval. Verification, metrics and the local hook agreed.
  Offsite delivery remains unverified.
- **Step 5 passed.** The installed BusyBox and disk readback matched.
  Node installation, enrollment, policy registration, qualification
  and both observers passed.
- **Step 6 passed.** Ten pre-registration samples covered sequences
  1 through 3. The longest heartbeat interval was 78.482 seconds.
  The maximum observed age was 76.084 seconds. All samples showed
  Ready with current smoke and approved policy. The final check before
  capacity registration also passed. The drill set quota, registered
  the template and verified a running persistent machine.

## Renewal under load

The observer took 145 samples over 736 seconds with the persistent
machine running. All samples showed Ready, current smoke and approved
policy. The largest observed age was 89.936 seconds and the longest
interval between successive heartbeats was 93.749 seconds. The
qualification generation and epoch stayed fixed. The second challenge
and receipt were distinct. The observer checked issuance as well as
acceptance during the sampled interval.

| UTC | First qualification | Renewal |
| --- | --- | --- |
| Issued | 06:48:31.798 | 07:03:24.284 |
| Smoke started | 06:48:41.052 | 07:03:37.943 |
| Smoke finished | 06:49:35.528 | 07:04:32.843 |
| Accepted | 06:49:36.456 | 07:04:33.860 |
| Helper call duration | 64.600 s | 69.453 s |

The prior receipt expired at 07:04:36.456 UTC. **Only 2.596 seconds
remained when renewal was accepted.** The helper duration includes
work outside the smoke interval. The pre-stop metrics recorded 28
successful generation observations with no deadline, cancellation or
error. The first journal export used an invalid unit argument and
returned no records. A read with explicit unit selectors succeeded.

This result covers one sampled renewal. The interval between machine
creation and the observer, time between samples, slower hosts and a
72-hour soak remain unverified. Keep the two-minute freshness limit.

## Step 7 failed during stop

The running sweep found one unfiltered journal entry covered by frozen
rule 2. Both observers passed before the stop request. The control plane
accepted the request at 07:05:10 UTC. The VMM reported a requested stop
at 07:05:16 with zero OOM events. The first helper stop call returned
failure after 15.856 seconds. The five-minute watch expired. At the final
check the operation was still pending at revision zero after 23 failed
helper calls. The last machine inventory showed desired Stopped and
observed Running. The helper and node were active with zero restarts.

No Firecracker process, persistent network namespace, matching veth
alias or runtime cgroup remained. The shutdown intent and request were
present, with no fallback. The persistent journal retained intent and
started records without a stop terminal. These observations cannot
substitute for a successful stop. No stop was resubmitted and no
machine delete was requested.

The candidate shared a 15-second deadline across network cleanup,
disk synchronization and serial source checks. Subsequent read-only
Python SHA-256 checks with 128 KiB chunks matched both original hashes.
The 2 GiB root and 1 GiB data images took 18.838 seconds serially and
15.251 seconds concurrently. These later measurements used a different
reader and cache state. A deadline is plausible. The generic helper
error cannot distinguish it from another post-exit failure.

The [follow-up](../../internal/hostruntime/persistent_source_linux.go)
checks both sources concurrently after disk sync and waits for both
workers. The reads get at most 20 seconds and must finish within 23
seconds of entering Stop. Blocking system calls may take longer.
The network deadline stays at 15 seconds. The local timeout error
does not change the generic helper response.

Twenty-five shuffled Linux ARM64 runs covered the source checks and
stop before jail creation. All 64 source guards passed. The privileged
real-boot test skipped. Linux AMD64 vet passed. The fixtures used
regular files and synthetic deadlines. Repeat on a fresh installation
and require a durable stop terminal, succeeded watch, deletion and
resource release before proceeding to reboot.

## Evidence and cleanup

Steps 8–12 were skipped after the stop failure. There is no reboot,
diagnostics, typed teardown, reinstall, revocation or Compose result
for this candidate. The complete sweep reviewer correctly refused the
partial layout. Both retained directories passed individual content
checks with zero filtered matches. Baseline had zero unfiltered journal
matches and running had the one classified match above.

| Sweep | Mounts in recorded order |
| --- | --- |
| Baseline | `/dev`, `/run`, `/`, `/dev/shm`, `/run/lock`, `/sys/fs/cgroup`, `/boot`, `/boot/efi`, `/var/lib/shapebox`, `/run/user/0` |
| Running | Baseline in the same order, then `/run/credentials/shapebox-node.service` and `/run/netns` |

Step 13 checked the structure of 54 private command records. Steps
1–7 recorded 21, 2, 1, 4, 3, 7 and 16 invocations, including eight
nonzero results. The tally counts wrappers, excluding nested commands,
supplementary public source comparison and provider cleanup. Raw outputs
and identifiers remain private.

The disposable VM powered off. QEMU and forwarding exited. Removing
the guest files restored 883 GiB free on the parent. The provider
watchdog confirmed deletion of the server and temporary key. An
independent check before 07:19 UTC found no servers across six zones
and no project SSH keys. The local temporary key pair was removed.
This closes the rental only. Installed lifecycle acceptance remains open.

## Stop evidence review and follow-up

Three direct reads after the expired watch returned the same pending
stop at revision zero. The machine’s lifecycle operation matched that
stop. Its current operation matched the original start. Both shutdown
records named those operations and the same command digest as the node
outbox. The outbox held the binding only. It contained neither a verified
status nor a completion. There was no durable stop terminal waiting for
delivery. The reads were separate observations, so they cannot establish
a single atomic sample.

The [watch timeout procedure](../runbooks/r8-fresh-install-drill.md#stop-watch-timeout)
separates that state from delayed delivery. The subsequent diagnostic
at `abbadbb1b` logs a fixed message for the local source deadline while
keeping the helper response generic. The original guest did not have
this diagnostic. The authorized stop handler tests passed five times
with race instrumentation, including rejection of an unrelated deadline
and an error with identical text.

### Incomplete shutdown during close

A separate Linux fixture reproduced a writer problem. After an authorized
shutdown failed, a later generic close could write a stopped record that
did not cover the shutdown request. A second authorized attempt could
also replace the original evidence with an early exit. Reboot inventory
correctly refused the incompatible history. These are fixture results.
No such later terminal was observed before the Paris guest was removed.

The [manager tests](../../internal/hostruntime/persistent_shutdown_fence_linux_test.go)
at `493da9385` cover failures writing the intent, syncing the file and
syncing its directory. Once publication starts, generic cleanup can
still stop the child but cannot manufacture a terminal or release the
owner lock after ambiguous failure. A failed precheck before publication
permits a valid request. The historical incompatible record still fails
inventory review. Seven Linux ARM64 tests passed 25 shuffled runs each,
and four journal guard tests and Linux AMD64 vet passed.

The in-memory guard does not provide recovery after helper loss.
[LNX-24](../security/findings-register.md#lnx-24) still requires proof
of a safe recovery path and installed evidence. Keep the original
shutdown request, intent, retained disks and ownership records intact.

### Recovery after helper loss

A fresh manager has no in-memory shutdown guard. In a Linux fixture
with successful resource proof callbacks, ordinary owner-loss recovery
accepted a shutdown intent and wrote a valid recovery receipt. That
receipt cannot bind the original stop operation or supply its shutdown
evidence. The reboot reader would refuse the combined history. This
was a local reproduction. The Paris drill never requested owner-loss
recovery.

The [recovery guard](../../internal/hostruntime/persistent_shutdown_journal.go)
now checks the target start under the workspace lock before any repair
or cleanup. Intent, request, fallback and legacy completion entries
block owner-loss recovery, including partial files and dangling links.
An unsafe shutdown directory also blocks recovery. The
[regression tests](../../internal/hostruntime/persistent_recovery_shutdown_linux_test.go)
cover refusal before proof, preservation of a zero-length stopped file
after receipt publication and a separate start in the same workspace.

This guard preserves evidence. It cannot settle an interrupted
authorized stop. Keep the reservation and both disks until a bound
recovery path has been verified.

The [retry proposal](../design/authorized-stop-retry.md) describes the
additional evidence needed for a same-process retry. It grants no
recovery authority.
