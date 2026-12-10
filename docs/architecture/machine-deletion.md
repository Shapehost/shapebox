# Machine deletion and reservation release — draft contract

Branch `codex/machine-deletion` builds on [PR #33](https://github.com/Shapehost/shapebox/pull/33), merged `1ac16cb`, reviewed `6669943`. The bounded stopped-only deletion contract passed final live verification; PR #34 merged `1b46c1efe2efb0977a915b9f72caa5c97a9e6fd3`, reviewed `f57deeab2a8f246c46ade12147d4ea7f5aef7b4e`. It does not authorize deletion of ambiguous runtimes or unrelated resources.

An authorized project request records desired state `deleted` and a distinct durable delete operation. Delete authorization/grants are separate from start grants and bind the exact node, machine, assignment epoch, generation, command identity and deletion operation. Replaying a request must preserve the original operation; conflicting identities cannot reuse its grant.

The root helper must establish verified stopped ownership before deleting writable disks or runtime resources. A historical startup receipt, absent PID, expired heartbeat or desired-deleted flag is insufficient. Unknown runtime ownership blocks deletion. Existing owned journals and exact artifact paths must identify every removable resource; unexpected paths or changed ownership fail closed without broad cleanup.

A permanent durable tombstone prevents the deleted machine/assignment from being relaunched by delayed start requests or replayed historical commands. Tombstone and deletion progress must survive process restart and lost responses. The precise ordering must ensure a crash cannot remove disks while leaving an old start authorized, or release capacity before deletion is verified. Interrupted deletion resumes only against the same recorded ownership and operation identity.

The control plane releases reservations only after an authenticated exact deletion proof matching the pending delete operation and assignment. Observed deleted state, delete-operation completion, reservation release and events must commit atomically. Repeated identical proofs replay without double release; late running/stopped reports cannot revive deleted state. Partial deletion or cleanup uncertainty keeps reservations held and surfaces an actionable failure.

Journals and tombstones remain retained; this increment does not implement garbage collection. Deletion must not erase audit/replay evidence or independently qualify host recovery. Parent applications and resources outside the owned guest runtime remain untouched.

## Acceptance required

Test authorization and cross-project denial, distinct start/delete grants, running/uncertain refusal, stopped resource ownership, exact deletion/replay, interrupted file removal and tombstone durability across restart. Race delayed start against delete and prove no relaunch. Verify rejected stale/wrong-node proofs, atomic rollback, retained reservations on partial failure and exact single release after successful proof. Actual lab evidence must bind source, grant, runtime/disk identity, tombstone and control-plane state.

Complete this bounded slice without claiming new-generation restart, general networking, two-host scheduling or broader M0–M7 completion. Qualification and release gates remain explicit in the tracker.

## Current implementation progress

Deletion is explicit and stopped-only; it does not automatically dispatch or stop a running guest. The runtime remains fixed-profile, one-active and no-NIC. Final full and affected race suites, vet and live `--machine-deletion` acceptance passed with cleanup and 217 matching hashes. See the [verification report](../reports/m2-machine-deletion-2026-11-11.md). Reservations remain held until exact authenticated completion; no journal/tombstone GC is implemented.
