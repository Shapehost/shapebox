# Checkpoint I/O reliability — pending validation ledger

[PR #123](https://github.com/ccycv/agents-cloud/pull/123) is a draft. Historical checkpoint collection and the continuous workload harness are implemented, but installed acceptance is pending. The first three-cycle diagnostic passed its workload and typed artifact cleanup assertions, then failed forwarding teardown. **The continuous 100-cycle run has not started.** Full M5 remains IN_PROGRESS. See the [authority and qualification contract](../checkpoint-io-reliability.md).

## Source validation

Source `8857c3b` passed actual Linux tests in **7.754s**, including three interrupted historical-collection boundaries and replay. This qualifies the exercised test cases, separately from installed service behavior. All **1,271 source hashes and four binary pins** matched before and after the installed diagnostic below.

The collection operation binds the target Suspend receipt, its consumed Resume receipt and the successor Suspend receipt proving that exact consumer exited. It removes only that historical generation's immutable artifacts, capture and consumed private backing. The active successor remains intact. A dedicated typed receipt releases only the target checkpoint reservation; final machine cleanup authenticates all historical pins and does not release already collected charges twice.

## Installed diagnostic attempt 1

Run **`service-split-875d7b436ad8`** used source `8857c3b` with a diagnostic count of three cycles. Its original result is retained unchanged with SHA256:

`68257ab568bf1da756b9a7df419ce260b65f6f9058c7bd5685b40465d9a52724`

Observed boundaries:

- All three managed Suspend/Resume cycles preserved the same guest RAM process and advancing disk writer.
- Two historical checkpoint collections completed with typed receipts.
- Final typed machine/checkpoint cleanup completed and released all fresh-run holds.
- The inner Linux product fixture reported `completed: true`.
- The overall installed result reported failure and `cleanup: false` because forwarding teardown rejected the new `checkpoint-collections` metadata directory.

Inner workload completion and typed artifact deletion do not imply complete installed teardown. This attempt receives no overall pass and no 100-cycle credit. Its original result is not rewritten by subsequent fixes or maintenance.

## Correction and pending work

Correction `256d361` adds `checkpoint-collections` to the forwarding walker's authenticated checkpoint-history path. It skips that directory only after `hostruntime.VerifyCollectedCheckpointHistory` succeeds. Negative service-install cases cover empty history, partial intents, symlinks, retained payloads and foreign complete-looking receipts.

Correction `96d523e` requires complete historical collection intent/result pairs during final network drain. This is stricter than runtime capacity accounting, where an incomplete collection intentionally remains charged while reconciliation is pending. Unknown or incomplete collection history must not authorize forwarding rollback.

Actual Linux regression checks and rebuilds for these corrections are running. Separate maintenance teardown of the retained diagnostic run is pending. Neither is recorded as successful until its own evidence is available. A fresh installed diagnostic must then establish normal teardown before the continuous 100-cycle attempt.

## Remaining evidence boundaries

The workload uses the isolated lab's no-NIC profile. Its fsynced root/data prefixes and process continuity are disk regression evidence; it does not qualify sustained tenant-network traffic, arbitrary application consistency, physical power loss, independent-host/off-host durability, Android cycles or the complete M0–M7 plan. Existing quarantine evidence and unrelated applications remain outside this operation's cleanup authority.

Normal node certificate rotation and qualification renewal exist in the reviewed source. Their presence is not a claim that this short diagnostic crossed or qualified either renewal interval. A longer run must preserve the actual renewal evidence, bounded resource observations, per-cycle timings and every failed attempt.
