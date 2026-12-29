# Linux managed checkpoint disk campaign, 13 December 2026

**The second independent attempt passed 100/100 cycles and cleanup.** Close CKP-30 and CKP-31 for the pinned disk run. The first attempt failed at 20/100 and required typed maintenance. No cycles from that attempt or either diagnostic count toward this pass. The [disk runbook](../runbooks/release-n-linux-100-cycle.md) uses the S0 slot before install A. The owner reserved the Linux window for up to 48 hours including cleanup, ending conservatively by 15 December 2026 at 16:36 UTC. Lab01 remains off. The network witness and independent host tests are separate.

## Inputs

The [execution record](../plans/completion/execution.md#installed-disk-diagnostic) identifies the release, harness, archive and initrd. The disposable lab signing key does not establish production custody. Both attempts use separate directories with the same verified file inventory. The [minimal candidate](desktop-rebuild-2026-12-13.md) contains the same guest agent as this release. Later source changes are outside the installed candidate.

| File | SHA-256 |
|---|---|
| Source inventory | `dbefa827a64aa55a624807745d95946ffb6a4a010f098accf74bceb260a7e616` |
| Launcher | `e0d761fc732043d1706a7f1ad7e3de2e0c385412d6c279b6cbcc05e1097724cc` |
| Progress observer | `13c232628df7aba986d6737caec74193aebe0c6b92ed0679fdb595c8811ce2a4` |
| Control plane | `19a7d2e96a6fef61e85b8790f01380d036e8b9d09672660208c394e0dd17f160` |
| Node agent | `07ecbf3ea5f500686a3b9f39382249d23ff1149b4a2b252257ec586fcd8d6137` |
| Shapebox CLI | `9ddff18768435d0ba9fc77fd652e1adce2083c82b862df28e1e94566a2a6ae8b` |
| Guest agent | `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff` |
| Candidate manifest | `9e1f6d682d842509685208b918da6b5c6f095e729fbf66509c498baedf364de5` |
| Candidate SHA256SUMS | `6413aaaaaaf8e58202b87d491790bc522fb880495c3849e2d504f61521642d7a` |
| Root image | `0a240a18817227aac515e04b95462935bfdbfdb55fecae844c1702967ced1323` |
| Data image | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |

## Diagnostic

Run `service-split-b4af20725e26` began at 16:51 UTC and took 402.68 seconds. The private result file has SHA-256 `9d83eeb2dc151ab77b43a0b9f78046c328ccd585227163886a288c0eb2833e08`. QGA exited successfully. The observer verified both writer prefixes on both disks, continuous process identity, peer isolation, checkpoint removal and reservation release. Eleven progress observations had a sampled maximum of 42 CLI requests. Initial probes before the progress file appeared were inconclusive. The primary helper finished with 1,002 requests available and the peer with 1,009.

| Cycle | Suspend, s | Resume, s | Ready and verified, s | Historical collection, s | Free bytes after collection |
|---|---:|---:|---:|---:|---:|
| 1 | 39.76 | 26.32 | 90.74 | No predecessor | 79,141,724,160 |
| 2 | 32.43 | 22.73 | 78.81 | 7.69 | 75,914,526,720 |

The helper measured snapshot creation at 603 and 837 ms. Its maximum total time was 13,607 ms and minimum grant headroom was 14,858 ms. The end-to-end suspend column also includes work outside the helper grant.

The fixture reported successful cleanup. Independent checks found forwarding restored to zero, no runtime namespaces or VMM, no installation or lab service account, and the same parent firewall, service, container and lab01 identity baseline. The empty-host preflight passed again before the long run.

## Full attempt

Run `service-split-369368dfb1a4` began at 16:58 UTC on the same guest boot. The launcher reported an unsuccessful exit after 1,912.84 seconds. The original result SHA-256 is `fb648601fb93239998897828a66bf49c2099f7fb9478ded80fc003889356a99d`. It records `passed=false`, `cleanup_verified=false` and `retained_for_recovery=true`. No later maintenance changes those facts.

The last live sample saw 19 cycles. A read of the retained progress file verified 20. The first writer probe at the start of cycle 21 completed before the fixture checked the helper budget. The helper had retired one intent while writing a new one. The primary had 148 live and one retired, or 149 cumulative, after a previous count of 148. The old check expected 149 live. The peer had 85 live with no retirements. Both started at three. The CLI peaked at 273 in 17 observations including the retained progress file. One certificate fingerprint was observed and the accepted qualification stayed at epoch one once present. These samples cannot rule out events between readings.

The [diagnostic](evidence/release-n-lw8-disk-2026-12-13/diagnostic.csv) and [failed attempt](evidence/release-n-lw8-disk-2026-12-13/failed.csv) record durations in seconds except columns ending in `_ms`. Memory and disk sizes are bytes. Cycle one has no predecessor to collect. Across the 20 cycles the maximum helper duration was 13,653 ms, minimum grant headroom 14,851 ms and maximum snapshot creation time 689 ms. [Observer samples](evidence/release-n-lw8-disk-2026-12-13/observations.csv) retain the CLI count and last published helper counts. The failed probe did not publish its new budget.

### Separate maintenance on the original boot

The failure summary was complete but non-atomic. A repeatable-read check confirmed 20 successful suspend and resume pairs, 19 collections, two running machines, two machine reservations and one checkpoint reservation. No stop, delete or 21st suspend had been admitted. A private schema dump passed a catalog and data comparison in a separate restore database. Its identity was checked before removal. The backup, work directory, original database, installation and reports remain protected on the guest.

The original certificate and qualification were still valid. The coordinator verified both running process bindings, the installed unit, the original binaries and loopback configuration. The first startup observation preceded the node executable transition. That attempt stopped before any workload admission. A bounded recheck on the same systemd PID confirmed the installed executable and service UID. The original session admitted primary stop, checkpoint deletion, peer stop and ordinary deletion. Each reached success before the next request. By 17:40 UTC independent reads confirmed two deleted machines, 20 retired checkpoints, a cleanup receipt with artifacts removed and zero compute, disk or checkpoint holds. No VMM or runtime namespace remained. The owned control plane exited cleanly and both services stopped. At 17:40 UTC network recovery matched the entire original interface and forwarding baseline. The parent comparison differed only in observation time.

The installed teardown planner refused 32 older archive anchors and one checkpoint owner. The product plan stayed inapplicable. The separate lab archive below preserved the earlier directories. A fresh attempt must start at cycle one. Revision `77d6dcb84` counts live intents plus verified retirements while preserving capacity limits. Revision `325c2558d` requires the new evidence before automatic cleanup. Neither revision ran in this attempt.

### Capacity during the Linux window

The owner authorized an exception through 15 December 2026 at 16:36 UTC including cleanup. Exclude only the future growth of powered-off lab01 with autostart disabled. Leave the separate CI guest running with its single disk fully allocated. Stop new work on a guest-state change, below 100 GiB actual free or below 30 GiB after allowing for all remaining active disk growth.

The unmodified parent observer returned false. It could not read block errors from the stopped guest. At 17:12 UTC its calculation including lab01 also left 32,206,221,312 bytes, 6,033,408 below its threshold. At 17:20:37 UTC the separate authorized check confirmed lab01 off, the expected two guests running, the CI disk fully allocated and lab02 free of block errors. The filesystem had 133,396,889,600 bytes available. Allowing 63,741,702,144 bytes of active growth left 69,655,187,456. Both authorized thresholds passed at that sample. These observations provide no continuous guarantee or standing exception for later windows.

### Installation settlement

The [plan-only diagnostic](../../scripts/lab/testdata/l08d-plan/README.md) linked the updated reader from `ee32dee60`. Both Linux amd64 builds produced SHA-256 `fe2060f4ae4a79c1cf7966642ce35ff3dcb6dcf9a3b64a7da8cf2b875b7f4370`. The coordinator verified that pin again on lab02. The new reader accepted the isolated warm owner with the same install binding. The 32 prior archive refusals remained. No product apply ran and no loss was accepted. This result cannot demonstrate paired snapshot attribution or close INS-46.

The [separate lab procedure](../runbooks/release-n-linux-100-cycle.md#teardown) permits a reviewed run-specific archive after typed recovery. The [manifest](../../scripts/lab/release_n_retained_manifest.py) covered the three disabled or static units and six installed directories. The coordinator checked the UUID and original boot, inactive processes, unit hashes, locks, open descriptors, interface inventory, cleared reservations, directory metadata, mount boundaries and old anchors. Two observations matched canonical digest `4574015144cd0368457a8ad9d0f2f73d40114ce27371759cc6cffb84fb1c212b`. The artifact-removal receipt from PostgreSQL, hashed as its JSONB text, had digest `2c1a472d32a15049be60cfddfc8dfa8e1dabbfd9e48d1ab3c61fd2153de93f79`.

All 15 temporary-tree tests for the [archive operation](../../scripts/lab/release_n_retained_archive.py) passed on Linux before use. At 17:50 UTC the separate operation preserved all nine objects by inode in four root-private directories. No-replace moves had individual intents and receipts. All original paths were absent and the three units unloaded after daemon reload. The 32 older anchor inventories matched. The failed run workspace, schema, backup, keys, service history and original report were retained.

The [account review](../../scripts/lab/release_n_account_review.py) verified the dedicated locked account created by this fixture and the absent pre-install baseline. An independent scan reproduced the reviewed digest before account removal. It covered 6,322 protected ownership matches, including the empty network namespace directory and two empty private locks. Six systemd user journals grant the same numeric user read access. Their ACLs remain unchanged. Reserve UID/GID 61002 for this same Shapebox service. The coordinator removed only the fixture account and group without recursive file removal. The name and numeric records were absent afterward. Archive identities and parent services, container inventory and firewall matched again. The installed T3 procedure, which retains pre-provisioned accounts, does not have this lab-only scope.

## Receipt-aware diagnostic

A bundle at `325c2558d` was staged but never launched. Independent review identified a separate admission race. The selected harness `3e72b3cffd17be98806017b5fdeb8f321805fb88` also handles explicit retirement non-admission. It preserves the same request key and never retries ambiguous guest exec. The release and image pins above are unchanged. The new source inventory SHA-256 is `be2803f58f4a0426b2bb60a381488290c4297ebc0a101cdd05bf426e4d280d68` and the diagnostic transfer archive SHA-256 is `9cdf5d102d0b86a6de194951ee4e003d184979e56bfc0f204c6d31947f1c5cbe`. The independent empty-host, release pin and parent checks passed. Diagnostic `service-split-4ea3d1d2ec09` started at 17:58 UTC.

Both [cycles](evidence/release-n-lw8-disk-2026-12-13/receipt-diagnostic.csv) passed in 401.505294 seconds. The result SHA-256 was `4306206d9a8de52b3fb8d733e4083fb9e4ec4428864cf009ed2540aa8a894c87`. Cleanup and reservation release passed. The canonical cleanup JSON SHA-256 was `4a977aba53e73a75aef336454fdd859baee724d62f6347a24dc0cb48c2936248`. A fresh preflight and independent checks confirmed the empty installation and matching parent inventory.

The eight CLI observations labelled `diag3` peaked at 42 requests. Both helpers started at three live intents. The primary ended with 22 live and 1,002 remaining. The peer ended with 15 live and 1,009 remaining. Neither retired an intent during this short version 2 exercise. Snapshot creation took 630 and 529 ms. Maximum helper duration was 13,931 ms with minimum grant headroom of 14,541 ms. The diagnostic contributes zero cycles to the required independent run.

## Second full attempt

At 18:13 UTC `service-split-42deeea7e95b` began from cycle one with the same
verified release, guest and receipt-aware source inventory as the second
diagnostic. The new transfer archive SHA-256 was
`361170fead9435256d189ca36ff4ec94742bbbb05769318fef5c23da26d80abd`.
The parent comparison, independent pin check and empty-host preflight passed.
The raw capacity verdict stayed negative with lab01 included. Under the
window-specific exception the pre-launch observation showed 133,974,405,120
bytes free and 70,341,586,944 after projected active growth. Lab01 remained
off with autostart disabled and the allocated CI guest remained running.

### Terminal verification

On 13 December at 21:00 UTC the launcher returned a clean QGA exit for
`service-split-42deeea7e95b`. The [100 cycles](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv)
took 10,011.563104 seconds including the fixture setup and cleanup.
The result SHA-256 was `2fefba857df5586b78a0caf23e5665eea0f82018badb6e69f93f5fef25d68e9b`.
The release was `185d6fd5f0e49f94813b20533da592c8b0037548`, with the
receipt-aware harness `3e72b3cffd17be98806017b5fdeb8f321805fb88`.
The binary, bundle and guest pins matched again after execution.

Each resume preserved the same RAM process and verified the writer prefixes
and peer isolation. The launcher and separate terminal observer confirmed
completion, deletion and cleanup. The fixture verified both machine
deletions, checkpoint retirement and removal of backing artifacts. It
asserted zero unreleased machine and checkpoint holds in its own database
schema before dropping it. The canonical cleanup receipt SHA-256 was
`8943169c3e0c686e6d24a9de9f9561f851a01ab2c54592f64f7d91c98ae3a9a4`.
The summary returned `passed`, `cleanup_verified` and `reservations_released`
all true. This meets the [CKP-31 criterion](../runbooks/release-n-linux-100-cycle.md).

### Request retention

Two initial checks at 18:13:25 and 18:14:56 UTC returned no sample.
The [108 subsequent observations](evidence/release-n-lw8-disk-2026-12-13/full2-counts.csv)
peaked at 389 CLI requests against a limit of 1,024. Elapsed time starts with
the first successful sample. The longest interval between successful progress
samples was 92.022 seconds. No observed count approached the limit. The
history check verified the terminal observation separately. These are samples,
so a continuous maximum is unknown.

| Helper | Initial live | Reserved additions | Issued | Retired | Final live | Final capacity | Unused reservation |
|---|---:|---:|---:|---:|---:|---:|---:|
| Primary | 3 | 832 | 705 | 589 | 119 | 905 | 127 |
| Peer | 3 | 432 | 404 | 337 | 70 | 954 | 28 |

Both helpers retained capacity throughout the observations. With the full
independent run and terminal verification this meets CKP-30 for this profile.

### Timing and resources

All 100 suspends had timing evidence and zero failed events. Snapshot
creation took 303 ms minimum, 560 ms lower median, 818 ms nearest-rank p95
and 859 ms maximum. The longest helper call was 15,426 ms and the least
remaining grant time was 13,125 ms. Keep the 30-second grant for this
profile under the [C5 rule](../design/checkpoint-suspend-grant-timing.md#4-proposed-rule).
The 41.372484-second maximum admission-to-suspended duration includes time
outside the grant. This run did not exercise a failed pause.

Across 34 parent capacity samples the minimum free space was 124,497,952,768
bytes and the minimum projected active-disk margin was 70,318,567,424 bytes.
The raw all-disk verdict stayed negative. The approved exception applied
only while lab01 was off with autostart disabled and the allocated CI guest
remained running. The [110 node observations](evidence/release-n-lw8-disk-2026-12-13/node-samples.csv)
showed three certificate changes. An accepted qualification was absent
at startup and twice later. The following sample in each case showed
acceptance at epoch 1. Samples cannot establish uninterrupted acceptance.

### Independent settlement

The [31 post-exit readings](evidence/release-n-lw8-disk-2026-12-13/post-free.csv)
on the same XFS mount spanned 60,008 ms. Free and available bytes stayed
at 85,782,085,632 and free inodes at 50,180,043. The counter readings alone
cannot prove resource release. The service paths, account, group, units,
listener, Firecracker processes and network namespaces were absent.
Forwarding was zero. Parent inventory matched after excluding observation
time. The same boot, mount and release passed the empty-host preflight.
The [retained marker check](release-n-profile-sequence-2026-12-13.md)
still blocked a new installation.

This is partial M0-09 evidence. Independent hardware, the external network
witness, power failure and wider recovery cases remain separate.

## Restore evidence review

On 14 December all 16 columns of the 100 published rows matched the
retained redacted cycle records at six decimal places for durations.
These records retain measurements. The following identity checks come
from the harness at `3e72b3cff` running against release `185d6fd5f`.

On each cycle the harness required source VMM exit, suspended accounting,
an assignment different from the preceding one, the next generation,
version 5 `machine.resume`, counter continuity, disk markers and unchanged
peer boot ID and disk markers. It checked the
runtime PID and start ticks, cgroup identity and regular 0444 backing
files of the expected sizes. The 99 predecessor collections checked
removal and compared the current backing device, inode, size and mode,
runtime identity and reservations. They did not rehash the current
backing after collection.

The disk strategy repeated both CLI calls with their respective keys
and compared the checkpoint ID and resume command on every cycle.
The CLI can return a cached admission after checking permissions. These
repetitions do not prove a second mutation reached the server.
The generic progress flag incorrectly marked only cycle two for this
strategy. Historical records remain unchanged. At `59a692b32` the
[fixture](../../scripts/lab/managed_checkpoint_fixture.py) derives the
flag from both observed reply pairs in each cycle and compares the
resume command to running status. The flag is informational. Retained
measurements cannot establish that extra comparison. The seven local
fixture suites passed 64 tests. At `a41b68b39` all 65 passed after
adding a check for changed numeric and boolean types in nested fields.
No installed rerun used these changes.

At `877303152` [local store tests](../../internal/checkpoint/resume_disposal_test.go)
also exercised competing retries and retirement, including refusal to
release backing for a mismatched process start time. Ten race runs
passed. These tests allow either race winner and simulate process exit.
M5-02 remains open for the wider restore and isolation requirements.

## Offline XFS clone proof

On 14 December the [warm restore fixture](../../internal/hostruntime/checkpoint_local_resume_linux_test.go)
from `a12fc416f` passed on Rocky Linux 9.7 ARM64, kernel
`5.14.0-611.5.1.el9_7.aarch64`, with XFS reflink enabled. The
disposable Mac VM had two CPUs, 2 GiB RAM, no network and no shared
folders. The first attempt stopped before running the test because
the guest root home was 0550. After changing that disposable directory
to 0700, the explicit `writable_clones` subtest passed in 0.01 seconds.

The production copy path used FICLONE for each synthetic 8 KiB disk.
The guard stopped at `runtime_cgroup` before boot. Root wrote offsets
4095 and 4096 on each clone in turn. Every write was followed by checks
of all four sources and destinations. Modes, owners and single-link
counts matched. This verifies file isolation. It does not measure shared
extents, runtime-user access, actual guest disk behavior or installed
resume. The fixture directory was empty and removed. The guest shut
down and its writable disk, EFI variables, seed and result disks were
removed. The original cached image digest was rechecked.

| Evidence | SHA-256 |
| --- | --- |
| Cached QCOW2 | `fc67069636d7c8afa5b71d1497f8c6628d026a0781d7ac743ec5f25995c72ee1` |
| Linux ARM64 test binary, independently rebuilt at `1072f7adf` | `d08887ab71d5394c9c4146ee6b2034b2abf23ed55a71cb9bda21c9818711f87b` |
| Second run log | `9ab5c9175a71eea97bbe7fb0eed9737539aded62081b08ff34fcae2d2d01e22e` |

### Paired disk growth and cleanup on 14 December

A second offline Rocky VM with the same configuration ran the
[measurement fixture](../../internal/hostruntime/checkpoint_xfs_measure_linux_test.go).
On a disposable XFS mount with a trusted root-owned 0700 test parent,
set `SHAPEBOX_CHECKPOINT_TEST_PARENT` to that directory. Run the Linux
hostruntime test binary as root with `SHAPEBOX_XFS_RESTORE_MEASURE=1`,
`-test.v -test.timeout=60s -test.run '^TestLocalCheckpointRestorePrivatePayload$/^xfs_measure$'`.
This selects the measurement in place of the ordinary fixture. Require
the explicit subtest pass, eight XFS_PAIR records and XFS_RESULT.
A passing content test can still report inconclusive space recovery.

Two 32 MiB synthetic disks passed through the production restore path
up to the pre-boot cgroup refusal. Each round overwrote and synced the
next 4 MiB on each clone. All 16 writes preserved the source files and
dense controls. Independent reconstruction matched all 16 recorded
disk hashes. The dense copies were a test control only.

| Observation | Result |
| --- | ---: |
| Initial XFS available bytes | 8,361,250,816 |
| Lowest sampled available bytes | 8,158,912,512 |
| Guarded restore time and mount growth | 102,083 µs and 53,248 bytes |
| Dense disk copy time and additional mount growth | 64,687 µs and 67,305,472 bytes |
| Peak sampled growth including sources and controls | 202,338,304 bytes |
| Directory removal time | 4,056 µs |
| First sustained return to baseline after removal | 3,269,955 µs |
| Confirmation after removal | 5,287,774 µs across 22 post-removal samples |

### Independent replay of the offline XFS measurement

The [retained log](evidence/release-n-lw8-disk-2026-12-13/xfs-measure.txt)
contains all 16 write observations and all 22 post-removal observations.
The [offline replay](../../scripts/lab/test_checkpoint_xfs_measure.py)
checks its digest and reconstructs both 32 MiB disk hashes for every
paired round from the seed pattern and the overwritten extents. It
compares each sample with the initial available bytes and verifies the
copy deltas, minimum headroom, peak growth and settlement interval.
Run `python3 -B scripts/lab/test_checkpoint_xfs_measure.py` from the
repository root. The replay passed on macOS and in a Linux container.
It checks the log only. The original fixture performed the writes and
compared the source disks and dense controls after each one. M0-05
still requires installed workload measurements on the target volumes.

After both writes in each round, the mount showed the following
cumulative growth relative to the sample just after both dense controls
were created. The source pair and both controls already existed at
this baseline.

| Round | Written per clone (MiB) | Additional mount usage (bytes) |
| --- | ---: | ---: |
| 1 | 4 | 8,437,760 |
| 2 | 8 | 17,059,840 |
| 3 | 12 | 25,452,544 |
| 4 | 16 | 33,841,152 |
| 5 | 20 | 42,270,720 |
| 6 | 24 | 50,663,424 |
| 7 | 28 | 59,273,216 |
| 8 | 32 | 67,854,336 |

The replay also differences successive available-byte readings, starting
after the dense copies. The 16 intervals ranged from 4,169,728 to
4,395,008 bytes of growth. Intervals ending after a root write totaled
34,000,896 bytes. Those ending after a data write totaled 33,853,440.
Combined growth exceeded the 64 MiB written by 745,472 bytes. These
are mount-wide changes. They cannot establish either file's exclusive
allocation or the cost of a write.

The last nine readings were at or above the initial available bytes
for 2,017,804 µs. The widest post-removal sample gap was 254,066 µs.
The fixture recorded its decision timestamps just after logging each
sample. This accounts for the small difference from its reported
2,017,819 µs confirmation interval.

The first sample after removal still showed 202,317,824 bytes in use
above baseline. Available space eventually exceeded baseline by
1,167,360 bytes. The detector required two seconds at or above baseline
with gaps no longer than 500 ms. Other guest writes and frees affect
these mount-wide counters. The two timed operations perform different
work. This single run establishes neither a performance ranking nor a
reclamation deadline for installed workloads. No Firecracker guest ran.
The fixture parent was removed, the VM shut down, its temporary files
were deleted and the cached image digest still matched.

| Evidence | SHA-256 |
| --- | --- |
| Linux ARM64 measurement binary | `0c5bd01b68158300b69dc39efa611c155ba4ad3295e25a28600999a69d9a7ea9` |
| Guest result log without disk padding | `fdad1e9664e29e23eebbb3c44ded96854559c5f41ff9c5a0553501c6805525bb` |

### Sampling time review on 15 December

The [XFS fixture](../../internal/hostruntime/checkpoint_xfs_measure_linux_test.go)
now uses the monotonic offset captured immediately after each filesystem
reading for both the sample log and the recovery decision. Previously
the decision clock included the time taken to write the sample log.
In a synthetic trace, 180 ms spent logging the final sample made 1,820 ms
of observations appear to span two seconds. In another trace, a 1 ms
delay logging the earlier reading hid a 501 ms gap.

The [timing tests](../../internal/hostruntime/checkpoint_xfs_settlement_test.go)
reject both traces and accept two seconds of uninterrupted observations
ending exactly 15 seconds after removal. Run
`go test -race -run '^TestXFSReclaimWindow$' ./internal/hostruntime`.
The historical readings above already meet the interval and gap checks
independently of the decision clock. This change adds no installed or
physical disk measurements.

### Separating write time from sample intervals

The retained trace includes verification reads and logging between
successive samples. Its timestamps cannot yield isolated write times.
For new runs require 16 `XFS_WRITE` records alongside the eight
`XFS_PAIR` records. Within each generation, disk 0 is root and disk 1
is data. Check `offset_bytes` against the generation's zero-based offset
and `length_bytes` against 4 MiB. The `synced_write_us` clock covers
opening one clone, writing, syncing and closing it. The signed
`mount_delta_bytes` is the preceding available-byte reading minus the
current one. It includes other activity across the sample interval.

Run `python3 -IB scripts/lab/checkpoint_xfs_writes.py PATH_TO_VERBOSE_LOG`
on a single passing fixture run. It checks the ordered samples, signed
deltas, write durations against sample intervals and both reconstructed
disk hashes at each generation before printing JSON. Require one copy
measurement, one ordered write sequence and a complete subtest pass line.
Review post-cleanup samples separately for reclamation. Only the exact
retained `xfs-measure.txt` can omit the write records. Its
`synced_write_us` values are `null`. This checks internal consistency
of the write sequence only. Review cleanup and hardware evidence separately.

Run `go test -race -run '^TestXFS(ReclaimWindow|TimedWrite)$' ./internal/hostruntime`
to check both clocks with synthetic observations. The new timing check
includes a delayed close and excludes the preceding comparison, mount
query and sample logging. No new physical or installed timings follow
from this test.

## Offline review of Linux process continuity on 14 December

The [interrupted-run reader](../../scripts/lab/checkpoint_interrupted_progress.py)
found 17 observations of the failed attempt. Its last sample was at
`suspend_21` with 20 verified cycles. The separate successful run's
[history check](../../scripts/lab/checkpoint_disk_progress.py) returned
108 progress samples and a peak of 389 CLI requests. The terminal
observation recorded 100 verified cycles. The launch summary for the
same run confirmed cleanup and reservation release.

All eight columns in all 108 [published samples](evidence/release-n-lw8-disk-2026-12-13/full2-counts.csv)
matched the retained history. Sampled helper capacity never fell below
880 on the primary or 941 on the peer. The progress samples skipped
from 16 verified cycles to 18. Cycle 17 is present in the
[cycle records](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv).
The terminal reading followed the last progress sample by 79.407 seconds.

| Retained input | SHA-256 |
| --- | --- |
| Successful progress and terminal history | `a061e6448c261f55e537345e6bb7ad516482579b7e990eb9b12a17856d98ffca` |
| Launcher summary | `15b898594387247447f42cf95930270c54c47bfb6893c601aa7137811f24784d` |

The previous observer checked guest process continuity and sampled host
memory against the resumed VMM. It could still accept a source exit
from a different process at cycle 50. At `a47ae2df9`, the observer
also checks the first exit against the original owner, each subsequent
exit against the preceding VMM identity, and each new resume against
the running machine's current operation. Node identity, node generation
and host boot must stay fixed. A reused PID is allowed with new start
ticks. These checks apply to progress and terminal reports.

All 35 disk observer, launcher, interrupted-run and cleanup tests passed
in a local Linux container with networking disabled. The
[100-cycle regression](../../scripts/lab/test_checkpoint_disk_progress.py)
covers eleven inconsistent synthetic histories. The retained local
measurements omit the VMM records required for this stronger comparison.
The installed result remains scoped to the original harness. M0-09 still
requires dedicated-host evidence and the network campaign has its own
witness requirement.

## Installed disk headroom replay on 16 December

The [offline replay](../../scripts/lab/test_checkpoint_xfs_measure.py)
checks the retained [cycle rows](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv)
and [post-exit samples](evidence/release-n-lw8-disk-2026-12-13/post-free.csv).
Run `python3 -IB scripts/lab/test_checkpoint_xfs_measure.py -v` from the
repository root. These measurements belong to the successful second
attempt only. The fixture at `3e72b3cff` sampled available bytes on the
workspace filesystem after resume verification and again after checking
predecessor removal and reservations. Cycle one had no predecessor.

| Observation | Bytes |
| --- | ---: |
| Lowest of 200 cycle readings, before collection at cycle 99 | 69,281,046,528 |
| Free space gained across the first collection, cycle 2 | 3,309,051,904 |
| Free space gained across each collection, cycles 3–100 | 6,490,046,464 to 6,558,580,736 |
| Free space consumed from each cycle’s last reading to the next cycle’s first | 6,490,050,560 to 6,563,917,824 |
| Available after each collection, cycles 2–100 | 75,806,158,848 to 75,869,380,608 |
| Net decline from the end of cycle 2 to the end of cycle 100 | 23,822,336 |

The lowest reading exceeded the 64 GiB installation preflight threshold
by 561,569,792 bytes. That threshold applies at entry. Samples cannot
exclude lower values during a cycle. The 99 collection operations took
7.173177 to 11.325994 seconds from admission request to observed retirement.
Those durations do not measure when XFS reclaimed space.

By the first post-exit reading the mount had 9,938,210,816 more available
bytes than at the end of cycle 100. All 31 readings agreed over 60,008 ms
with gaps at most 2,001 ms. There is no sample at removal that ties this
increase to a specific deletion. The figures include unrelated mount
activity and cannot establish per-clone growth or a reclamation deadline.

### Scope of M0-05 evidence

The [November control](m0-storage-clock-2026-11-06.md) recorded a fully
allocated 32 MiB copy matching its seed. A write to the reflink increased
its reported allocation by 4,558,848 bytes. The immediate post-cleanup
sample showed no increase in free space. The later [paired fixture](#paired-disk-growth-and-cleanup-on-14-december)
covered independent writes, matching generations and timed reclamation
on synthetic disks. The [installed run](#restore-evidence-review) checked
both markers, writer continuity and peer isolation. Dense copies were
experimental controls. The runtime still requires reflink support.

M0-05 remains in progress. Measure from removal through stable reclamation
on the installed workload and repeat the storage checks on the
[dedicated host volumes](../runbooks/lw18-two-host-lab.md).
