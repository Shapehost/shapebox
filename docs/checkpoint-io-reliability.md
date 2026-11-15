# Continuous checkpoint I/O reliability

Status: implementation and qualification in progress. No 100-cycle managed-runtime acceptance is claimed by this document. The existing nested idle 100-cycle experiment and two-cycle managed I/O acceptance retain their original source revisions and scope.

The next regression run keeps one Linux machine, its guest boot and its in-memory workload alive through 100 consecutive managed Suspend/Resume cycles. The fixture must use the normal authenticated control-plane, node and helper path. Every attempted cycle, failure and subsequent maintenance result is retained; a restarted fixture is a new attempt rather than a continuation of a successful count.

## Historical checkpoint collection prerequisite

Retaining every full checkpoint and its consumed private backing would exhaust the lab. Historical collection is a separate operation on one consumed checkpoint; it does not delete or stop the logical machine. The dedicated `linux_checkpoint_collect` grant binds the entire immutable `CheckpointCollectCommand` and expires under the normal checkpoint authority policy.

The command binds three protected receipts:

1. The target's completed Suspend receipt, full manifest and original runtime exit.
2. The completed Resume receipt that consumed exactly that target, including its process incarnation.
3. A later completed Suspend receipt whose source is exactly that Resume incarnation and whose exit proof identifies that same process, host boot and cgroup object.

The receipts must share the machine, node generation, disk owner, runtime profile, guest boot, resource shape and compatibility. The successor advances the exact generation and assignment from the consumed Resume. The helper independently compares these receipts with its protected journal and ownership graph. Database state or a missing process alone cannot authorize removal.

Collection removes only the target immutable store and capture copy, and its exited consumer's private RAM/device backing and private disks. It retains the original disk owner, all lineage metadata, the successor checkpoint and the current runtime. A protected intent precedes deletion; existing inode-bound collectors preserve replay after partial removal. A distinct typed collection receipt is published only after all target artifacts and backing are removed. The control plane releases only the target checkpoint reservation on that exact receipt. An interrupted operation retains its charge. No machine compute, original disk or successor reservation is released.

The final machine cleanup includes historical collected pins so the complete lineage remains authenticated. Already released historical reservations require their valid collection evidence; they do not receive a second release. The last current checkpoint remains pinned until its consuming runtime has exited and final typed cleanup succeeds.

## Acceptance evidence

A successful continuous run requires all of the following:

- Exactly 100 completed cycles for one machine, with strictly advancing machine generations and distinct assignments; no replacement boot or reconstructed workload counter.
- Before and after each cycle, the same guest boot and workload PID/start time, an advancing RAM counter and fsynced writer acknowledgment, and a contiguous validated durable disk prefix. Root and data markers must remain intact. Workload byte counts and actual progress observations must be recorded.
- The exact source runtime is exited before the corresponding successor runs. The four checkpoint artifacts share one authenticated generation. The current memory file remains present while its successor uses it, including during historical collection.
- Historical collection succeeds between cycles without changing the running successor or peer. Checkpoint charge and free-space observations demonstrate bounded retention without treating reflink sharing as reserved capacity.
- Qualification renewals and node certificate state remain valid throughout. No clock, expiry, identity or database receipt is edited to continue the test. Any required certificate maintenance must use its documented authenticated procedure and be recorded separately.
- Per-cycle suspend/resume/collection durations and observed resource measurements are retained with source and binary hashes. They are measured lab results, not production latency or memory SLOs.
- Final Stop and typed checkpoint cleanup remove all fresh-run payloads and release all fresh-run holds. Independent guest cleanup and current parent container/service/firewall comparisons pass; the local object store and unrelated quarantines remain preserved.

The managed harness previously had a 2,400-second deadline, a one-hour node certificate, a 15-minute qualification lease, a 1,200-second writer limit, and capacity sized for two retained checkpoints. The continuous qualifier must explicitly account for each limit before execution. Default limits on other fixture modes remain unchanged.

## Scope of the result

A no-NIC workload qualifies sustained disk activity and the explicitly measured local transports only. Guest exec/vsock traffic is not evidence of sustained tenant network traffic. The original M5 exit gate additionally requires sustained network activity, broader fault coverage and fenced same-class host recovery. Independent-host/off-host durability, representative dedicated hardware, Android cycles and the complete M0–M7 milestones remain open.

The [pinned Firecracker I/O review](architecture/checkpoint-io-drain.md) explains why snapshot API success alone is insufficient proof of application quiescence or every queue/drain error. A successful fsynced workload regression demonstrates the observed committed-prefix and process-continuity assertions; it does not qualify arbitrary applications, Async I/O, physical power loss, external databases or an unimplemented freeze protocol.
