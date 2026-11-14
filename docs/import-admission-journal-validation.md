# Publication import admission journal validation

This increment atomically publishes the publication-import fleet reservation,
`publication-import.json`, `restore.json`, `restore-prepared.json`, and
`publication-import-prepared.json`. Their formats and exact replay identities are
unchanged. Allocation records retain their existing atomic writer; other generic
journal writers remain outside this change. Seal hashes the full pair before
publishing the first prepared receipt and preserves the existing write fence.

## Test prerequisites

Run integration tests only on the isolated lab after stopping its helper and
confirming no live fixture is active. Tests use the real `NewPersistentFleet`
global identity lock; they do not bypass that lock or run guests.

Set `AGENTS_CLOUD_ADMISSION_TEST_PROFILE` to a protected, stable test profile whose
artifact paths point at the lab's pinned Firecracker/jailer, kernel, root/data
images and initrd. Do not use a transient live-fixture profile that cleanup removes.
The profile must pass normal `LoadProfile` validation. Its workspace is replaced
with a fresh private directory for each test. The tests use reserved UID base
710000 and GID base720000, validated by the normal fleet constructor against local
accounts, and require capacity for two instances of the supplied runtime shape.

Set `AGENTS_CLOUD_ALLOCATION_TEST_ROOT` to a root-owned0700 directory on the actual
lab data filesystem. The test creates and removes its own private child directories.

Run the focused tests:

```sh
go test -race ./internal/hostruntime -run 'TestPublicationAdmission|TestPublicationPrepared' -count=1
```

Without the profile variable, the actual fleet integration cases explicitly skip.
Compilation alone is not execution evidence. Record the executed cases, filesystem,
source revision and result. Process SIGKILL does not establish power-loss durability.

## Coverage and limits

Writer tests interrupt the child before link, after link and after directory sync
for all three records. Actual fleet tests interrupt Begin after its route, workspace,
import intent and restore intent, reopen the fleet, and exercise public resume or
abort. They assert stable original identities/accounting, exactly one reservation,
and distinct peer identities. Legacy-format intent replay and malformed-record
reservation retention are also checked.

Malformed legacy records are never silently rewritten by Begin. A malformed route
prevents fleet reopening; malformed import/restore intents prevent Begin and leave
the reservation charged. Historical abort has a narrower existing rule: a malformed
import intent is rejected, but a valid exact import intent plus a never-started,
provably empty destination can authorize abort even when `restore.json` is malformed.
That cleanup does not consume the malformed restore record as execution authority.
This increment preserves that existing behavior; it does not claim every malformed
restore record categorically blocks an explicitly authorized abort.

Linux process validation and source review have passed; see the
[dated evidence report](reports/m4-import-admission-recovery-2026-11-14.md) for exact
results and retained failed attempts. All 26 admission and 12 prepared guest-reset cases passed; installed-helper
acceptance remains pending and is tracked separately there; do not infer their completion from compilation.

The admission reset matrix comprises four actual Begin checkpoints and nine
reconstructed writer checkpoints, each with resume and abort. The latter first
validate an actual Begin-generated record, close the fleet, remove only that record
(and its exact empty owner directory for the route case), sync the removal, then
interrupt the production atomic writer. Recovery validates absent-or-exact JSON
before reopening the real fleet. These reconstructed windows are distinct from
interrupting Begin directly.

The prepared reset matrix enters actual Seal at each of the two receipt writers'
three atomic boundaries, with resume and abort. Resume independently hashes the
complete 4 KiB-per-disk fixture after public Seal replay. Both matrices require the
exact lab VM, protected stable profile, captured tmpfs readiness, a changed boot ID,
and scoped cleanup. Build and sync the executable and setup before resetting.
Use the test-only `AGENTS_CLOUD_ADMISSION_RESET_` or
`AGENTS_CLOUD_PREPARED_RESET_` variables with `ACTION`, `DIRECTORY`, `BOUNDARY`,
`RECOVERY`, and `PROFILE`; recovery also requires captured `READY_B64`. Require the
respective recovered output marker and receipt. The test does not itself reset a VM.

Physical-host power loss, independent-host recovery, off-host storage qualification,
and the original full milestone gates remain open.
