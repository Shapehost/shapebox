# Checkpoint readiness, 16 December 2026

## Transition checkpoint collection

A renamed checkpoint directory can remain accessible through an open file
descriptor. Before `2daee4256`, the [transition collector](../../internal/checkpoint/collection_transition.go)
could continue removing files from that directory after a replacement
appeared at the checkpoint path. It could also issue a collection receipt
while a replacement occupied the path.

The [regression test](../../internal/checkpoint/ownership_transition_lifecycle_test.go)
substituted an empty directory at seven points during collection of a
synthetic retired transition. All seven cases reproduced the problem on
macOS before the fix.

| Point of substitution | Before the fix |
| --- | --- |
| Immediately before each of five file removals | Collection changed the store after substitution, including when the next file was `memory.bin`. |
| Immediately before removing the directory | Collection removed the replacement and reported success. |
| After directory removal, before issuing the receipt | Collection reported success with the replacement present. |

The collector now checks that the checkpoint name still identifies the
expected directory and that each file still matches the recorded identity
before unlinking it. It checks the directory again before removal and
requires the path to be absent before issuing the receipt. Each substitution
returned `ErrRecoveryRequired` without a valid receipt. Paths, inode numbers,
sizes, modes and link counts matched the inventory taken just after the
substitution.

With Go 1.27.3, all 15 focused cases passed on macOS ARM64 and Linux ARM64.
These comprised seven replacements, four process crash and replay cases,
and four substitution or cancellation cases. The macOS package run took
10.148 s. The Linux run used a cross-compiled binary in a cached
`golang:1.27.3` container with networking disabled, all capabilities dropped
and no host mounts. Package vet passed on macOS.

```sh
go test -count=1 -run '^TestTransitionCollection' ./internal/checkpoint
go vet ./internal/checkpoint
```

The checks rely on the store locks to serialize cooperating writers. A
privileged writer could still change a name between the check and the
filesystem operation. The inventory comparison does not hash file contents.
Real power loss and installed helper or VMM interruption under concurrent
disk and network activity remain open for M5-05.

## Resume and delete admission

The [PostgreSQL race test](../../internal/machines/checkpoint_resume_delete_race_integration_test.go)
starts with a suspended machine and a synthetic checkpoint receipt. It
holds the checkpoint row and observes both database lock waits before
releasing it. Resume and delete each went first in separate cases.

| First transaction | Result |
| --- | --- |
| Rolled back | The waiting request won. |
| Committed but lost its acknowledgement | The first request won and the waiting request returned `ErrConflict`. |

In both cases the first caller received an error without a usable command.
Retrying the winning key replayed the same checkpoint and manifest digest.
The losing retry returned `ErrConflict`. The database retained one operation
for the two competing actions, one matching outbox request and one new audit
event. Both outcomes kept the machine disk and checkpoint reservations.
Resume advanced the generation once and recorded one attempt. Delete kept
the original generation and left compute released while cleanup was pending.

At `cdaa186ac`, five runs of the four cases passed under the Go 1.27.3
race detector on macOS ARM64, 20 cases in 9.892 s with no skips. The
disposable PostgreSQL 16.16 cluster used a private Unix socket with TCP
disabled. No fixture schemas remained before shutdown and removal.

For reproduction, point `SHAPEBOX_TEST_DATABASE_URL` at a disposable database.

```sh
go test -race -count=5 -tags integration \
  -run '^TestCheckpointResumeDeleteCommitRace$' -v ./internal/machines
```

This exercised transaction admission with simulated commit errors and
synthetic lifecycle receipts. PostgreSQL ran with fsync disabled. The
test provides no evidence of disk durability, process death recovery or
installed guest behavior.

## Full encrypted extents with a separate nonce and tag

**Remote suspend remains disabled.** The previous [encrypted retry
exercise](checkpoint-publication-2026-12-14.md#encrypted-object-retry-on-15-december)
left an 8 MiB extent 28 bytes over the object limit. At `ff335383e` the
[test fixture](../../internal/checkpointpublication/detached_transport_test.go)
kept each ciphertext body the size of its plaintext. It put the 12-byte
random AES-GCM nonce and 16-byte tag for each nonzero extent alongside
the encrypted synthetic index in a second authenticated envelope.
The order was memory then state. The independent index digest stayed
outside storage. No object limit or production encoding changed.

The input comprised 128 MiB of synthetic memory with two full nonzero
extents and fourteen zero extents, plus five bytes of state. Each backend
received three ciphertext bodies and a 1,245-byte index. The in-memory
backend simulated lost acknowledgements. A separate local MinIO process
on loopback exercised conditional writes and reads. After an identical retry with a fresh
source grant, the test cleared staging, revoked the source, advanced
the wrapping key version and granted the target access to unwrap with
the retained earlier version. The target recovered the expected sizes
and SHA-256 digests from both backends.

Missing, damaged and extra staged objects, a truncated index and missing
or wrong keys prevented publication before any storage call. Replaying
successful reads offline separated authentication failures from endpoint
errors. A wrong index digest and short or long authenticated trailers
failed before any chunk read. A short body or changed nonce failed on
the first read. A substituted state tag failed on the third read even
with a newly authenticated envelope.

MinIO initially returned HTTP 507 on a nearly full host filesystem. The
test transport waits up to one second for a continue response so an early
refusal can be reported. The successful run used a disposable 2 GiB APFS
volume for temporary files. The volume was detached after the tests.

A size check at `6a8a3b1de` covered the maximum 64 GiB memory shape
and 64 MiB state. With all 8,200 records nonzero, the two envelopes
require 762,656 bytes under a 33,554,432-byte index limit. The check
sealed placeholder metadata and verified the last permitted and first
refused object keys. It did not transfer a maximum-sized checkpoint.

The fixture keeps grants, key versions, wrapped key and trusted digest in
one process. It cannot establish recovery after loss of those records,
key backup, nonce limits, peak staging space or independent fencing.
M5-06 still requires a reviewed format, durable staging and accounting,
an external key manager per deployment and compatible two-host recovery.
No real guest memory was read or uploaded.

With a private PostgreSQL 16.16 Unix socket and the temporary MinIO
binary selected by `SHAPEBOX_CHECKPOINT_MINIO_BIN`, all 73 top-level
tests passed without skips on macOS ARM64 in 37.388 s. Go 1.27.3 vet
passed both with and without the integration tag.

```sh
go test -tags integration -race -count=1 -v ./internal/checkpointpublication
```

## Node resume observations

Before `5cd39e976`, the [node worker](../../internal/nodeclient/runtime_reports.go)
forwarded an internally consistent observation for a different guest boot,
a different profile or a launch before command issuance. Both ordinary
and transition resumes reproduced all three cases on Linux ARM64.

The worker now compares guest boot ID, network mode, launch profile,
runtime resources and runtime profile digest against the resume command
and manifest. Launch must be at or after issuance, as in the dedicated
resume completion checks. A stop following a warm resume must
identify that same guest. A bootless failed start cannot serve as its
cleanup proof. Cold recovery is a separate action.

The [regression](../../internal/nodeclient/checkpoint_readiness_test.go)
checks fresh reports, a stopped foreign guest, successful delivery of
matching evidence and replay after reopening the journal. Rejected pending
evidence remains on disk. Three shuffled race runs and related lifecycle
and recovery checks passed in offline Linux ARM64 fixtures. Guest clock recovery, vsock
reconnection and installed session recovery remain open for M5-03.

## Completion ordering

A [database regression](../../internal/machines/checkpoint_observation_binding_integration_test.go)
at the earlier node-only fix showed that the control plane still accepted
a different guest boot before either dedicated resume receipt arrived.
It stored one observation and marked the operation successful at revision
two while the machine was still resuming.

At `b4920adeb`, the [control plane](../../internal/machines/observations.go)
and node share the checkpoint identity check. A fresh generic report
requires the applied observation written by dedicated completion. Early
reports receive a conflict and cannot occupy the completion key, pin a
different launch time or settle the operation. Exact accepted replays
remain read-only. Independent checkpoint delivery can proceed while
the node retains the pending report. A valid stopped report survived a
node client restart after a conflict and applied once on retry. The tests
did not alter contradictory journals or repair historical receipts.

Nine focused PostgreSQL 16.16 integration tests passed under the race
detector in 9.778 s on macOS ARM64. No test schemas remained. The Linux
ARM64 node race tests passed in 14.230 s. Both used Go 1.27.3.

## Predecessor collection and successor resume

At `f4c53918e`, the [second race](../../internal/machines/checkpoint_collect_resume_race_integration_test.go)
held the machine row while predecessor collection and successor resume
competed. It reused the rollback and lost acknowledgement checks above,
including observation of both lock waits. Only the winning action was
dispatchable. The two requests added one audit event.

When collection won, a receipt missing backing removal failed and left both
reservations intact. A complete receipt released only the predecessor's
reservation. In both orders, the resume grant identified the successor
manifest and next generation. The machine retained compute and disk
reservations. Five repetitions of both race tests passed all 40 cases
under the race detector in 23.343 s with no skips. The same disposable
database conditions applied. No fixture schemas remained.

```sh
go test -race -count=5 -tags integration \
  -run '^TestCheckpoint(CollectResume|ResumeDelete)CommitRace$' -v ./internal/machines
```

## Ordinary collection and receipt publication

At `93d79ca75` the [ordinary terminal collector](../../internal/checkpoint/collection_ordinary_terminal.go)
also checks directory and file identities before removal. It checks for
an absent payload before staging a receipt and again after syncing the
receipt, before rename. The [shared metadata writer](../../internal/checkpoint/collection.go)
rechecks absence before linking a collection receipt. On error the callers
return an empty receipt.

Eight ordinary replacement cases and one transition replacement after
receipt sync failed before these changes on macOS ARM64. All passed after
the fixes. The focused run covered 17 top-level tests on macOS ARM64 and
offline Linux ARM64, including interruptions and replay. The same
filesystem timing limits apply as in the transition tests.

The full macOS ARM64 checkpoint package at `93d79ca75` passed in
141.642 s with Go 1.27.3. It passed 127 top-level tests and 396
subtests. Four top-level tests and four subtests skipped. Six skips
required root for ownership changes and two were subprocess helpers.

## Confirmation after publication and replay

A follow-up [receipt regression](../../internal/checkpoint/collection_postpublish_test.go)
reintroduced a directory during the publication or replay of a receipt.
Before `cc6ba8924`, all eight cases incorrectly returned success. The
ordinary and transition collectors each exercised two publication points.
Those two collectors, the generic collector and the relinquished collector
also exercised replacement just after a successful replay directory sync.

All four collectors now check for payload absence after the durability
barrier while still holding the store lock. On reappearance, the initial
call and retry each returned an empty receipt and `ErrRecoveryRequired`.
The replacement stayed in place and published evidence remained byte
identical. The focused run passed 20 top-level tests on macOS ARM64 and
21 on Linux ARM64 without skips.

An additional Linux ARM64 run exercised the ownership checks skipped on
the Mac. The first container refused fixture creation in a read-only home
directory. With a temporary in-memory home, eight top-level tests passed
without skips, including directory and file group changes, changed ownership,
the damage corpus and receipt reappearance. This disposable container
had no network or host mounts. It ran as root with only `CHOWN` and
`DAC_OVERRIDE` capabilities. Separate Linux source and host path guards
passed with all capabilities dropped.

After the final confirmation change, the full macOS package at
`cc6ba8924` passed again in 156.755 s. It passed 128 top-level tests
and 404 subtests. The same six ownership checks and two subprocess
helpers skipped.

## Related recovery and reporting checks

At `be9f8527d`, the [joint inventory fixture](joint-inventory-2026-12-16.md)
passed the single, restart, paired, warm and four-owner cases in 10.651 s.
The race-enabled PostgreSQL parent and isolated Linux test workers ran
through `bash scripts/lab/teardown-joint-test.sh colima`. The disposable
database stopped cleanly. The fixture provides no teardown authority.

All 17 focused Linux ARM64 tests below passed without skips using
Go 1.27.3 with CGO disabled and without race instrumentation.

| Finding | Evidence |
| --- | --- |
| [INS-40](../security/findings-register.md#ins-40) | Ten node client VMM exit tests and five machine store tests passed with no capabilities. PostgreSQL 16.16 used only a private Unix socket. |
| [CKP-114](../security/findings-register.md#ckp-114) and [CKP-115](../security/findings-register.md#ckp-115) | `TestPublishedTransitionLifecycleDrain` passed in 17.46 s and `TestTransitionCleanedShutdownHistory` in 4.53 s. The drain test exercised a missing record, writer groups 61002 and 0, and four service fixture invocations. |

All containers had networking disabled and no host mounts. The drain
fixture used memory-backed temporary paths, unpacked test binaries without
preserving archive ownership and required only `SETGID`, `CHOWN` and
`DAC_OVERRIDE` for ownership checks. The review selection did not change.
Installed exit accounting and the owner's G2 review remain open.

At `b4920adeb`, a broader machine store run with Go 1.27.3 on macOS
ARM64 and disposable PostgreSQL 16.16 passed 140 top-level tests in
896.830 s. Only `TestTeardownJointOrdinaryInventory` skipped for lack
of the separate Linux fixture. It passed with that fixture as described
above. The private cluster used a Unix socket and was removed after use.
Both vet modes passed for checkpoint, checkpoint publication, machines
and node client packages.

```sh
go test -tags integration -race -count=1 -timeout 25m -shuffle=1797394513366164000 \
  -run '^Test.*(Ordinary|Resume|Transition|Observ|CheckpointCollect|CheckpointRuntime)' ./internal/machines
```
