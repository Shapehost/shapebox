# Checkpoint resume refusal before launch

Status: **proposal only; not implemented or qualified**. This is a possible next M5-03 increment after the accepted installed dead-resume recovery run. It does not authorize changes to that completed fixture or the older quarantined runtime.

## Problem and existing boundary

The managed resume path checks current compatibility and authenticated ownership before claiming a checkpoint. A refusal returns an error to the node; the durable node intent and CP `resuming` state can remain unresolved. The current dead-resume probe deliberately requires a complete accepted `ResumeResult`, so it cannot classify this earlier boundary.

A node timeout, missing receipt or ordinary helper error cannot prove that no executor launched. The new path would require independently checked protected ownership evidence and fresh, narrowly scoped authority. Existing no-cold-fallback and single-use ownership rules must remain unchanged.

## Proposed transaction

1. Select the exact current v5 resume command and checkpoint pin at CP. Persist a bounded challenge with a separate read-only scope. Do not infer eligibility from an old generic failure report.
2. Under the helper lifecycle/workspace lock, verify the complete protected lineage and source-exited ownership. Prove that the targeted resume has no claim, launched/prepared ownership, attached runtime or ambiguous partial journal. A claimed or launched attempt must be refused by this pre-launch path and remain held for its own recovery protocol.
3. Return a typed refusal bound to the command, challenge, checkpoint pin, current host identity and verified ownership revision. Use fixed reason classes; do not expose raw guest paths or arbitrary backend error text.
4. CP accepts only the still-current attempt and preserves all disk/checkpoint holds. It exposes an explicit refusal state and fences stale ordinary observations and automatic retry from presenting the machine as running.
5. Choose and specify an explicit recovery action before implementation: either cancel the unclaimed attempt back to the exact suspended checkpoint, or separately authorize checkpoint deletion. Neither action may manufacture a graceful Stop or resume result. A later retry requires new current authority and exact ownership revalidation.

The action and its accounting transaction are unresolved design decisions, not promises of existing behavior. A cancellation must release only the failed attempt's compute reservation while preserving the suspended checkpoint/storage holds and their immutable ancestry. Deletion may release holds only after exact existing typed cleanup completion.

## Required source acceptance

- Wrong node certificate, challenge, command, generation, checkpoint pin, host boot, expiry or ownership revision is refused.
- Concurrent Resume/Stop/Delete and challenge replacement cannot convert a claimed or launched attempt into a pre-launch refusal.
- Missing files alone never establish no-launch proof; partial claim/intent/prepared/launched evidence remains held.
- Lost observation or recovery-action acknowledgments replay exact durable results without duplicate launch, double release or implicit cold fallback.
- Older ordinary observations cannot overwrite the refusal state. A separate explicit action is required to retry or delete.
- Historical completed checkpoints and unrelated machines retain their reservations and artifacts.

## Required installed acceptance

Use a fresh isolated fixture with no outstanding file transfers and an intact authenticated checkpoint. Introduce a deliberate, fixture-owned compatibility mismatch before the ownership claim, through a reviewed test mechanism rather than editing database timestamps or fabricating a helper receipt. Record the exact rejected command and the protected source-exited ownership before and after refusal.

Prove zero resume VMM launch, zero duplicate runtime, unchanged checkpoint bytes/pins, visible CP refusal and retained holds. Exercise the chosen explicit recovery action, verify exact replay, and complete normal typed cleanup, resource release, network teardown and parent preservation. If retry-to-resume is chosen, restore legitimate compatibility and prove actual same-RAM continuity under fresh authority.

Artifact corruption is a separate acceptance branch. Existing collection verifies full artifact hashes before recording its deletion intent, so corrupt payloads must not be deleted by silently weakening that check. A separate ownership-aware quarantine/disposal design is required before claiming corrupt-artifact cleanup. Old-boot recovery, cross-host compatibility and remote durability remain separate gates.
