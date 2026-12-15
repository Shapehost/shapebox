# G2 A2 checkpoint dispositions, 15 December 2026

This review compares the 21 checkpoint disposition rows in the A2 candidate
ledger with the [register](../security/findings-register.md) and repository
evidence at `d11f934e6`. It changes no status. Dates and results below
refer to existing reports. No test or installed run was performed for this
review.

## Network and durability

| Finding | Evidence and remaining acceptance |
| --- | --- |
| CKP-01 | The [d03d failure](network-hundred-cycle-d03d-failure-2026-11-17.md) followed 12 successful network cycles. Recovery and witness retirement did not explain resume 13. Reproduce or diagnose that failure with the newer bounded diagnostics and retain evidence from a fresh witnessed campaign. |
| CKP-04 | The [13 December disk rerun](release-n-lw8-disk-2026-12-13.md) passed 100/100 and cleanup independently of the failed 20-cycle attempt. Preserve the disk result. L08N still needs 100 witnessed network cycles on a pinned candidate and resolution of the earlier failure. |
| CKP-34 | **The simulation-only description is stale.** The [two-cycle run](network-two-cycle-4b53-2026-11-17.md) includes an external witness and cleanup. The later [cycle verifier](s29-network-cycle-evidence-2026-12-14.md) tightened offline evidence checks. Require 100 installed cycles with deny probes, rebind, independent witness and cleanup. |
| CKP-03 | The [retry matrix](ckp03-retry-faults-2026-12-14.md) exercises modeled power loss, injected I/O errors and child deaths. [Direct Firecracker interruption](firecracker-cut-2026-12-14.md) covers a specific capture boundary. Installed helper and VMM failures under disk and network load and actual storage power loss remain unqualified. |
| CKP-08 | **Key ownership is decided.** The [14 December decision](../plans/completion/execution.md#remote-suspend-decision) assigns an external key manager per deployment, separate from storage. [Synthetic publication](checkpoint-publication-2026-12-14.md) establishes no real memory transfer. Keep remote suspend disabled. Require encryption before any real upload, key recovery, authenticated transfer, independent fencing and recovery on a qualified second host. |
| CKP-21 | The [store](../../internal/checkpoint/store.go) reconciles specific temporary metadata links under lock, but publication still refuses an existing random checkpoint stage. Generic interrupted-stage recovery and physical power-loss qualification remain open. |
| CKP-23 | The [journal summary](s34-checkpoint-journal-summary-2026-12-14.md) processes bounded input offline. Verify actual retention or prompt export across host failure and document the deployment's journal persistence choice. |
| CKP-24 | [Executor review](checkpoint-exit-proof-2026-12-14.md) confirms child identity and final cancellation checks. The store still trusts the supplied exit proof. Establish bounds or operational handling for blocked filesystem calls. |

## Recovery and accounting

| Finding | Evidence and remaining acceptance |
| --- | --- |
| CKP-10 | The [damage design](../design/checkpoint-damaged-recovery.md) records diagnosis and fencing through S2. [Commit confirmation](s25-damage-confirmation-2026-12-14.md) covers database behavior. Cold restart, typed damaged collection and operator disposal still need implementation and physical qualification. S4/S5 owner decisions in the [brief](../decisions-brief.md) are recorded. Reset is outside beta. |
| CKP-101 | The [damage fence](../../internal/hostruntime/checkpoint_damage_fence.go) does not by itself settle corruption observed during deletion, historical collection or transition cleanup. Verify those D8 triggers and typed collection, retaining holds until completion. Superseded checkpoints are collection-only. |
| CKP-25 | [Marker interruption](ckp25-cold-marker-interruption-2026-12-14.md) confirms both reservations remain held. A marker cannot establish launch outcome. Recovery needs authoritative launch evidence or a separately approved settlement path before retry or disposal. |
| CKP-26 | **The blanket ancestry refusal is stale.** [Restart history](s28-restart-ancestry-2026-12-14.md) covers ordinary stopped restarts locally and a bounded installed recovered-owner case after source collection. Demonstrate mixed installed history through warm cycles, final cleanup and release of both holds. |
| CKP-32 | [Contained recovery](m5-cold-contained-recovery-2026-11-15.md) used temporary service overrides to preserve the leaf. Reproduce helper loss and verify ownership, settlement and cleanup under the shipped service policy. |
| CKP-33 | [Resume acknowledgement recovery](m5-checkpoint-resume-ack-recovery-2026-11-15.md) and the [capture interruption](firecracker-cut-2026-12-14.md) cover particular boundaries. Exercise installed helper interruptions around ownership writes under active guest I/O and verify recovered data, single ownership and charges after restart. |
| CKP-35 | The [installed prelaunch run](m5-prelaunch-refusal-2026-11-15.md) left the still-valid grant case to source tests. Installed acceptance needs an already issued resume grant presented after the abort fence, with evidence of refusal and no launch. |
| CKP-36 | [Warm file cleanup](m5-warm-file-cleanup-2026-11-15.md) omitted live lost replies and concurrent helper contention. [Commit retries](s19-file-transfer-confirmation-2026-12-14.md) cover a different boundary. Verify installed historical release replay and successor preservation in both cases. |
| CKP-103 | [Retirement confirmation](s26-resume-retirement-confirmation-2026-12-14.md) distinguishes pre-execution refusal from a recorded execution. S6 keeps teardown-only handling in beta for unresolved execution. Verify installed teardown compatibility and retain holds. The [pre-GA proposal](../design/checkpoint-resume-retirement-abandon.md) grants no destructive authority. |

## Decision scope

| Finding | Evidence and remaining acceptance |
| --- | --- |
| CKP-29 | S6 of the [decisions brief](../decisions-brief.md) accepts the bounded 409 after a lost observation reply. [Exact store replay](s26-prelaunch-confirmation-2026-12-14.md) works, while a fresh node probe can still conflict. Preserve classification and holds. No further gate within that scope. |
| CKP-37 | **The ledger's proposed risk is an evidence question.** The [brief](../decisions-brief.md#accepted-risk-proposals-awaiting-acceptance) expressly excludes this row from risk acceptance. The old 13345 checkpoint remains ineligible. [W5 on 4 December](m5-lab02-w5pppp-2026-12-04.md) records 11/11 root and lane matches, transition continuity, successor resume and zero final holds. Reconcile this later evidence and its recorded deviation with the target release and resource envelope before requesting another run. |
| CKP-38 | **The register's pending-confirmation sentence is stale.** S6 option 1 accepts the completed delete receipt as storage release with `disk_released_at` null. [Peer cleanup](retained-d03-peer-cleanup-2026-11-17.md) is the recorded case. No extra release write is required. |
| CKP-116 | Batch C accepts the unreachable combination. [Shutdown verification](../../internal/hostruntime/persistent_shutdown_drain.go) handles transition cleanup separately and still uses collected history on the ordinary branch. If ordinary-cleaned owners can acquire graceful stop history, add dedicated dispatch and a regression in the same change. |
