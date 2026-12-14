# Destination identity for imported checkpoints, 14 December 2026

[CheckImportedIdentity](../../internal/checkpointpublication/import_identity.go)
checks synthetic records for the ordinary cross-host path in
[§5.2](../design/m5-06-durable-suspend-fenced-recovery.md#52-target-pull-and-verification).
It uses the bounded durable manifest decoder and checks the length and
digest of the original local manifest. The source manifest stays unchanged.

The expected import binding is supplied independently of the sealed record.
It includes both manifest pins, the source fence digest, attempt, import
operation and command, project, successor, assignment, target instance and
workspace owner operation. The fixture uses a canonical JSON record capped
at 4 KiB. This is a test format. The existing checkpoint store does not
read or write it.

The [fixture](../../internal/checkpointpublication/import_identity_test.go)
publishes synthetic artifacts in memory and checks three ownership shapes.
The original design used version 3, which the store already assigns to
[transition ownership](../../internal/checkpoint/ownership_transition.go).
Version 4 identifies [relinquishment](../../internal/checkpoint/relinquish.go).
This offline fixture uses version 5 and refuses all four earlier families.
The production store still has no decoder for imported ownership.

| Phase | Checks |
| --- | --- |
| Imported | The helper observation matches the target, class and owner workspace. No claim or runtime is present. |
| Resume claimed | The resume command and operation match the independent claim identity. The assignment is the successor's, epoch one, with generation incremented once. |
| Resume running | The process identity binds the claim and uses the target boot ID. |

The tests substitute the source boot, node generation and assignment for
the target values. They also exercise an unrelated
assignment, reused source operations, wrong store, changed command or
fence digest, altered local and durable manifests, ambiguous JSON, class
drift and a target reboot between seal and claim. Each substitution was
refused.

## Ordered write and seal

The [stream validator](../../internal/checkpointpublication/import_stream.go)
retains the authenticated extent map and a rolling SHA-256 digest. It checks
root, data, memory and state in order, within each role by increasing
index. Each chunk is at most 8 MiB. Its role, index, offset, length, encoding,
digest and transmitted bytes must match the pinned map. Exact retries are
rechecked without adding bytes twice. Each completed role must independently
match the source artifact digest.

The [tests](../../internal/checkpointpublication/import_stream_test.go)
used 128 MiB of synthetic memory generated in chunks. They replayed every
write, changed a byte after each write, and tried sealing before every
chunk. A deliberately inconsistent manifest with a valid extent digest and
a different full artifact digest failed permanently. A changed class or
boot at seal returned no record. With matching observations, an exact seal
retry recovered the original bytes, and later writes failed.

## Restart from a synced scratch directory

The [replay reader](../../internal/checkpointpublication/import_replay.go)
requires a held, private scratch directory and an independently pinned,
canonical progress record of at most 4 KiB. It verifies the original command,
manifests and target observation again. It checks all four names, file and
directory identities, ownership, permissions and link counts, and rechecks
the names and metadata after reading. It rebuilds the hash state by reading
the ordered prefix in chunks of at most 8 MiB.

A complete, verified chunk can be one write ahead of the journal in this
serialized fixture. A torn chunk, missing committed bytes, a gap or multiple
unrecorded chunks halt replay without altering scratch files. A sealed replay
requires all chunks recorded and the exact canonical seal bound by the
journal. It returns the original record and rejects further writes.

The [restart test](../../internal/checkpointpublication/import_replay_test.go)
used a test-only writer with file syncs and a renamed, directory-synced
journal. It reopened scratch files, resumed midway through synthetic memory,
completed all four roles and recovered the first seal. It also tried altered
bytes, foreign and substituted files, extra links, changed permissions,
a symlink, invalid or excessive progress and a different target boot.
Only the test writer completed a torn chunk before retry. The reader never
repaired it. The caller supplies exclusive custody and the journal pin.

## Writer process death

The [child writer](../../internal/checkpointpublication/import_crash_test.go)
receives only synthetic bytes and open scratch descriptors. At each boundary
it syncs the file and parent directory, signals the boundary and terminates
itself with `SIGKILL`. The parent checks the signal and boundary before
reopening the files with its retained journal pin and directory lock.

| Last synced write | Replay result |
| --- | --- |
| Partial root chunk | Refused, three bytes preserved |
| Complete root chunk ahead of journal | Rehashed once, exact retry accepted |
| Partial seal | Refused |
| Complete seal ahead of journal | Refused until final journal commit |
| Final progress file renamed and directory synced | Original seal recovered, later writes refused |

An older valid prefix with the final pin, a missing seal, an incomplete
acknowledgement count and altered synthetic memory after sealing were all
refused. These tests assume the caller retains an independent current pin.
Rolling the pin itself back with the scratch files is outside this model.

## Verification

The four focused tests passed three times with Go's race detector on macOS ARM64
and three times in a Linux ARM64 container without network access,
capabilities or a writable root filesystem. The Linux process ran as
UID 65534. These six runs checked 30 writer deaths. The package suite
also passed on macOS.

```sh
go test -race -count=3 -run '^TestImport(edIdentity|Stream.*|Replay)$' ./internal/checkpointpublication
go test -count=1 ./internal/checkpointpublication
```

These comparisons assume authenticated inputs and an independently observed
target. They cannot establish single use across calls, validate live fencing,
authorize a return, dispose of an existing import or launch a guest. The parent
remained alive throughout each child death. Host power loss,
durable helper staging, imported ownership store support, marker verification
at claim and Linux privileged helper tests remain open.

## Scratch staging and seal

At `9afd840a8` the [staging writer](../../internal/checkpointpublication/import_stage.go)
resumes from an authenticated progress record in a caller-locked directory.
It verifies each synthetic chunk against the pinned map before writing,
checks the open file identity and exact append offset, syncs the file and
checks the directory entry before requesting a journal commit. After a
lost acknowledgement it stops. If one complete extent is ahead of the
journal, replay rehashes and syncs it without fetching or writing it again.

At `0c8ed8233` the [seal step](../../internal/checkpointpublication/import_seal.go)
requires every extent to be acknowledged. It rehashes and syncs all four
artifacts and syncs the directory before requesting a fresh observation
of the target. An exact retry checks the files and target again and leaves
the original seal intact.

The [staging test](../../internal/checkpointpublication/import_stage_test.go)
passed three times under race on macOS ARM64 and three times as UID 65534
on isolated Linux ARM64. It covers corrupt input, replacement or cancellation
during a read, failure before a progress commit, lost acknowledgements
after progress and seal commits, reboot and altered sealed bytes. The first
Linux fixture exhausted its 128 MiB temporary filesystem, which could not
hold the 128 MiB synthetic memory file alongside the other artifacts.
The repeat used 512 MiB of temporary space. No live guest data was used.

The journal callback uses in-memory test state. A persistent independent
journal, real helper custody, atomic publication into the successor's store
and the installed recovery exercise remain open. No live import is enabled.

At `0c8ed8233` all 61 top-level checkpoint publication checks passed
without skips in 27.906 seconds under race with PostgreSQL 16.16 and
loopback MinIO. The staging test itself reads only synthetic local inputs.

## Independent progress on PostgreSQL

At `e2f75f3a7` the [second fixture](../../internal/checkpointpublication/import_stage_integration_test.go)
stores the progress, digest and optional seal together in a disposable
PostgreSQL table. Each reload uses a new connection. An update requires
the previous digest and an unsealed row for that attempt. A delayed
writer cannot overwrite a committed update or a completed seal. The
same staging and lost reply cases passed three times each with both
backends. The full integration suite passed 62 top-level checks under
race with PostgreSQL 16.16 and local MinIO in 31.964 seconds, without skips.

The table belongs to a test controller. No production migration, helper
database access or remote payload transfer is involved. Recovery from a
rolled-back authority remains outside the test.

## Changes during final observation

Before `8ce2aafa6`, changing the root file during the final target
observation let the [staging test](../../internal/checkpointpublication/import_stage_test.go)
reach the seal callback. The reader now retains the open descriptors
and checks the original directory and four file identities and metadata
both before and after that observation. Changing the root contents or
adding a directory entry now stops the first seal and a sealed retry.
Existing corruption still stops the read before the observation.

Three race-enabled runs of the import tests passed on macOS ARM64.
The staging and PostgreSQL progress tests each passed three times with
the race detector on a disposable database (18.123 seconds combined).
The staging test also passed three times on Linux ARM64 as UID 65534
with networking disabled and no capabilities. These synthetic checks
require exclusive directory custody through commit. They provide no
installed import, physical fence or production guest-memory transfer.

The same callback could change the caller's progress bytes after validation.
A regression lowered the completed count before commit. At `a19b3d9d5`
the reader also compares the journal and seal buffers with their validated
copies. A changed count or a changed seal now stops replay. Three staging
runs passed on each of macOS ARM64 under race and isolated Linux ARM64.
Three further runs of each backend passed under race with PostgreSQL
available. No production store decoder was enabled.

## Ordinary store boundary

At `9a5095001` the [Linux store test](../../internal/checkpoint/import_refusal_linux_test.go)
published an ordinary synthetic checkpoint, recorded source exit and
substituted two canonical version 5 records. One used the proposed
`imported` phase. The other retained the otherwise valid source exit.
Ownership read, source exit replay, resume claim and retirement each
returned recovery required and preserved the original test bytes.
Restoring the ordinary ownership allowed a fresh claim. All three runs
passed in isolated Linux ARM64 tmpfs. Linux AMD64 vet passed. This checks
refusal only. Publication and claim of imported checkpoints remain open.
