# Checkpoint resume refusal before launch

Status: **bounded installed acceptance passed**. Run `service-split-39539198c5ac` passed in 263.411920s with normal cleanup verified; see the [qualification report](reports/m5-prelaunch-refusal-2026-11-15.md). Failed generation/current operation remain immutable and deletion truthfully names the suspended physical source. This is a prerequisite to explicit cold-boot recovery, not completion of that plan requirement. M5 remains IN_PROGRESS; the older quarantine remains untouched.

## Problem and existing boundary

The managed resume path checks current compatibility and authenticated ownership before claiming a checkpoint. A refusal returns an error to the node; the durable node intent and CP `resuming` state can remain unresolved. The current dead-resume probe deliberately requires a complete accepted `ResumeResult`, so it cannot classify this earlier boundary.

A node timeout, missing receipt or ordinary helper error cannot prove that no executor launched. The implemented path requires independently checked protected ownership evidence and fresh, narrowly scoped authority. Existing no-cold-fallback and single-use ownership rules must remain unchanged.

## Agreed transaction and race fence

1. CP selects the exact current v5 resume command and checkpoint pin and persists a 30-second `CheckpointResumeRefusalProbe`. The dedicated read-only grant binds its domain-separated hash, node/generation and resume operation. Mere node errors do not establish refusal.
2. Under the helper lifecycle/workspace lock, verify the complete protected lineage, intact artifacts, exact source-exit receipt and unclaimed `source_exited` ownership revision 1. The actual compatibility must differ while host ID, boot and architecture remain the same. Return `CheckpointResumeRefusalResult` with the exact probe, source exit, ownership revision, current compatibility and fixed `incompatible_preclaim` classification. Diagnosis alone preserves all holds.
3. An explicit operator abort action issues a separate `CheckpointAbortCommand`, binding the original resume and accepted refusal. The refusal may be historical/expired; a fresh dedicated abort grant is required. The helper revalidates the complete no-claim/no-launch graph under the same lock as Resume and durably writes the exact attempt's abort fence before returning `CheckpointAbortResult`.
4. Every later Resume for that attempt must check the durable fence before claiming ownership. If a claim or launch wins the lock race, abort refuses and retains capacity. If abort wins, already issued Resume grants cannot launch afterward. A crash after the fence but before its completion receipt leaves the attempt blocked and held until exact replay completes. Expiry never erases the fence.
5. CP accepts only the still-current attempt and exact durable fence receipt. It retains the failed generation/current operation, exposes `resume_refused`, and releases only attempt compute. Desired state becomes suspended after abort, but observed state is not ordinary `suspended`, so existing Resume remains refused. Checkpoint/disk reservations remain held.
6. Explicit typed checkpoint deletion can dispose of this fenced state. `CheckpointCleanupCommand.Abort` binds the failed current incarnation and durable proof, while `StartOperationID`/hash remain the actual suspended source. This preserves truthful `DeleteReceipt` identity without inventing a runtime or graceful Stop for an attempt that never launched. Only exact typed cleanup completion releases storage holds.

The DTOs are bounded to 64 KiB and nonrecursive. The abort intent hash uses a separate domain from its command hash. Optional cleanup proof is omitted for legacy commands, preserving their wire bytes. Existing checkpoint source-generation-plus-one and single-use ownership rules remain unchanged; no warm retry or generation rollback is introduced.

Explicit cold recovery remains a required next capability: it must allocate a fresh monotonic generation, use a defined consistent disk snapshot and clearly tell the user that processes/RAM are lost. This increment does not offer that action, silently fall back to cold boot or present deletion as equivalent recovery. A future warm retry would require immutable canceled-attempt history and explicit generation-gap validation; it is outside this slice.

## Current source validation

At `3b1d4a15ef854dbf599ecd4c497ab776b26a3de1`, focused native race tests passed for hostruntime (1.942s) and executiongrant (1.458s): `go test -race ./internal/hostruntime ./internal/executiongrant -run 'TestCheckpointPrelaunch|TestCheckpointAbortCleanup|TestCheckpointGrantsFenceOperationScopeIdentityAndExpiry' -count=1`. Vet for both packages passed. These establish contract and authority checks only, not a durable fence or actual runtime refusal.

## Required source acceptance

- Wrong node certificate, challenge, command, generation, checkpoint pin, host boot, expiry or ownership revision is refused.
- Concurrent Resume/Stop/Delete and challenge replacement cannot convert a claimed or launched attempt into a pre-launch refusal.
- Missing files alone never establish no-launch proof; partial claim/intent/prepared/launched evidence remains held.
- Lost observation or recovery-action acknowledgments replay exact durable results without duplicate launch, double release or implicit cold fallback.
  The read-only refusal observation is durable on the CP only ([CKP-29](security/findings-register.md#ckp-29)). An identical re-post replays the stored result with `replay=true`. The node keeps no copy, so after a lost acknowledgement its next attempt requests a new probe and receives 409 because the observation already exists; a fresh re-observation is refused the same way. Neither request changes the classification, probe, observed revision, outbox or holds, and the node neither probes the helper again nor treats the conflict as evidence. The explicit abort is unaffected. Tests: `TestCheckpointRefusalObservationAckLossReplayIsIdempotent` (PostgreSQL) and `TestCheckpointRefusalAckLossRetryFailsClosedWithoutSecondObservation` (node client).
- Older ordinary observations cannot overwrite the refusal state. A separate explicit action is required to retry or delete.
- Historical completed checkpoints and unrelated machines retain their reservations and artifacts.

## Required installed acceptance

Use a fresh isolated fixture with no outstanding file transfers and an intact authenticated checkpoint. Introduce a deliberate, fixture-owned compatibility mismatch before the ownership claim, through a helper-only private systemd bind mount of a modified CPU-information fixture, rather than editing database timestamps or fabricating a helper receipt. Record this as a synthetic compatibility view, not an actual hardware upgrade; keep real host/boot/architecture and pinned product binaries unchanged. Record the exact rejected command and the protected source-exited ownership before and after refusal.

Prove zero resume VMM launch, zero duplicate runtime, unchanged checkpoint bytes/pins, visible CP refusal and retained holds. Exercise the explicit abort and typed deletion actions, verify exact replay, and complete normal typed cleanup, resource release, network teardown and parent preservation. For this bounded installed fixture, prove abort persistence across helper/node restart and refusal of ordinary API Start/Resume/Stop/Suspend after restoring the genuine CPU view. The fixture explicitly records `stale_valid_grant_injected=false`; it does not deliver a still-valid previously issued grant after the fence. That race requires source tests now and a separate future live fault gate. No retry-to-resume acceptance is claimed.

Artifact corruption is a separate acceptance branch. Existing collection verifies full artifact hashes before recording its deletion intent, so corrupt payloads must not be deleted by silently weakening that check. A separate ownership-aware quarantine/disposal design is required before claiming corrupt-artifact cleanup. Old-boot recovery, cross-host compatibility and remote durability remain separate gates.

## Next explicit cold-recovery contract to design

The next product action must be explicitly named cold recovery in API/CLI/UI and disclose that running processes and RAM state are lost. It must not reuse the canceled resume operation or lower the machine generation. Admission should allocate a fresh operation, assignment and generation `failed_generation + 1`, while binding the retained source checkpoint, abort fence and exact disk-owner lineage independently of that new generation.

The disk consistency source must be defined: use the authenticated root/data pair from the same completed full checkpoint, not whichever writable runtime files happen to remain. Verify both artifact hashes and manifest-last publication, preserve the original checkpoint until the new cold runtime has its own durable ownership, and use separate writable clones. Boot fresh through the ordinary guest readiness path; do not load memory/state or pretend to preserve the old guest process/session identity. Existing session/grant generation fences must reject old authority.

Capacity must account for retained checkpoint bytes, new clones and runtime overhead before any copy or launch. Failed/canceled cold recovery needs its own exact cleanup receipt and cannot release the old checkpoint's storage hold. Successful cold recovery must retain an auditable link to the lost-RAM decision and demonstrate new boot/process identity with the promised disk markers intact. Normal deletion must handle both the canceled warm attempt and new cold generation without fabricated exits.

These are design requirements only. Command version, durable attempt schema, cleanup lineage and safe checkpoint retirement remain to be agreed and implemented. A valid product action must not be inferred from this document or from the pre-launch abort acceptance.
