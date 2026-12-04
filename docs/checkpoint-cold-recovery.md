# Explicit cold recovery from an aborted checkpoint resume

Status: **bounded installed acceptance passed**. Run `service-split-988026252acf` at source `83cf08d` passed in 363.040771s with normal cleanup verified. See the [qualification report](reports/m5-checkpoint-cold-recovery-2026-11-15.md) for the first failed harness attempt, separate maintenance and final evidence. The accepted path requires an intact checkpoint and exact completed preclaim abort; full M5 remains IN_PROGRESS.

## User contract

Only an exact completed preclaim abort with intact authenticated checkpoint artifacts is eligible initially. The user explicitly acknowledges loss of RAM and running processes. The root/data disk pair comes from the same authenticated checkpoint and is **crash-consistent**, not application-consistent. There is no automatic cold fallback, generation rollback, retry of the aborted warm attempt, or claim that old processes survive.

Cold recovery keeps the logical machine but allocates a fresh operation, assignment, disk owner and workspace. Its generation is the failed resume generation plus one. It makes separate writable clones of the authenticated root/data pair and uses an ordinary boot, never loading the memory/state snapshot. The returned guest boot ID must differ from the checkpoint source. Original checkpoint artifacts and source ownership remain retained until explicit typed collection.

## Signed authority and evidence

`CheckpointColdRecoveryCommand` binds the exact `CheckpointAbortResult`, new identity, optional outer machine-command preimage hash, issue time, `ProcessLossAcknowledged=true` and `DiskConsistency="crash_consistent"`. The source manifest supplies artifact hashes and runtime shape. Current qualified node generation is explicit and may differ from historical source authority.

The command does not invent a future workspace profile hash or copy stale refusal compatibility. The helper derives the new profile and observes current compatibility. `CheckpointColdRecoveryResult` binds the exact command, ordinary running status, runtime identity, actual compatibility, completion time and `ProcessStateLost=true`. Host, boot, architecture, kernel, device layout and pinned Firecracker/jailer versions must match the source; CPU/microcode fingerprints may differ for this fresh boot. The control plane refuses the admission first, and writes nothing, unless the node's accepted qualification for the generation it reports names the source's host boot and host: another boot or host returns `409 {"error":"conflict","reason":"checkpoint_cold_old_boot"}`, and no such qualification naming a boot returns `409 no_capacity` ([CKP-102](security/findings-register.md#ckp-102)). Whether a pre-reboot pair may boot a fresh owner is CKP-10 Q6. Dedicated `linux_checkpoint_cold_recovery` grants remain bounded to 30 seconds and cannot authorize normal start or warm resume.

## Ownership, accounting and deletion

Admission reserves the entire additional new-owner disk/snapshot budget and compute while preserving old base-disk and checkpoint charges. Reflink sharing does not justify reducing the reservation. Durable source-side claims prevent multiple new owners from recovering the same aborted checkpoint. Partial clone/launch journals retain holds; missing receipts or timeouts never prove that no executor launched.

Deletion is a sequence of independently verified facts: ordinary Stop of the actual new runtime, typed collection of the old source/checkpoint, then ordinary Delete of the new owner. The old cleanup command carries the exact cold result and abort receipt, but its physical source operation/hash remains the original suspended source. The helper independently verifies the stopped new owner before collecting the old source. Global machine deletion and all-holds release require both cleanup receipts; a failure midway remains recoverable and held, not silently complete.

## Acceptance contract

- Explicit acknowledgment is required; wrong roles, mixed source/abort/identity, stale authority, generation reuse and incompatible non-CPU environment changes fail closed.
- Actual installed recovery boots a new guest, preserves authenticated root/data markers and proves the prior RAM-only process did not survive. No snapshot-load path is used.
- Exact command replay cannot create a second owner or boot. Interrupted clone/preparation/launch remains held until exact durable reconciliation or typed cleanup.
- Old checkpoint artifacts remain unchanged until authorized collection; unrelated runtime and newer work are preserved.
- Normal Stop and sequenced deletion remove all owned resources and release reservations only after exact receipts, followed by normal fixture teardown and independent parent preservation.

Corrupt-memory recovery using disk-only verification, old-host-boot adoption, arbitrary host migration and broader M5 fault acceptance remain separate gates. The initial slice requires an intact source checkpoint and no unresolved file-transfer holds. The older quarantined fixture is outside this work.

The initial recovered-owner lifecycle is bounded to running access, ordinary Stop, source collection and Delete. CP rejects subsequent Start and Suspend for the v6 cold-recovered incarnation; repeated lifecycle parity remains future work.

## Remaining interruption and recovery gates

A durable source cold claim followed by interrupted target allocation, clone preparation or launch is deliberately fail-held in this slice. Without a completed cold result, the successful Stop/collect/Delete sequence is unavailable. This does not establish automatic or typed disposal of abandoned preparation. Source tests must prove the full reserved capacity remains charged and a second cold successor is refused, including a claim persisted before a target fleet entry exists.

The next required gates are typed disposal of abandoned cold preparation; a grant-expiry and launch-uncertainty crash matrix with exact replay and no duplicate executor; and recovery from corrupt RAM using separately authenticated disk-only verification. Unknown launch state must never be treated as no launch, and expiry alone must never release disk or compute holds. These are explicit remaining M5 obligations, separate from successful fresh-boot and normal-cleanup acceptance.

## Observed installed acceptance

The accepted run required explicit process-loss acknowledgment, denied missing acknowledgment without allocation, and booted a distinct owner/runtime UID. The new guest boot ID was `bd67ba5b-65fa-4569-a0dc-d5958aaf0722`, differing from source `2da700d5-1654-47fd-b767-4b55ba44382d`. Root/data markers survived, new writes and sync/readback succeeded on both disks, and source checkpoint hashes remained unchanged. The volatile marker and transient source process did not survive. A second successor was denied while both owners’ holds remained charged.

Ordinary Stop preceded old-source typed collection, which released source debt while retaining the current disk reservation. Final ordinary Delete removed both owners’ payloads and released remaining holds. All 1,159 source hashes and four binary pins matched before and after; independent inspection at 03:58:17 UTC found owned resources absent, forwarding 0 and no namespaces, while local storage and the older quarantine remained preserved. Parent containers, services and firewall matched the baseline. CLI replay evidence is local admission-cache equality plus fresh CP terminal reads, not live lost-response injection.

This establishes the successful bounded path only. Typed abandoned-preparation disposal, uncertain-launch/grant-expiry fault coverage, corrupted-RAM disk-only recovery and subsequent Start/Suspend lifecycle parity remain open as described above.
