# Checkpoint resume acknowledgement recovery — 2026-11-15

Status: lab-only implementation and source review complete at `d0fb12040872a8f34bcb086535e415f39da33102`; actual Linux delivery and installed qualification pending. The merged PR108 baseline is `be7cd4ded8e1df4718aaaf08f9e3709642281ec8`. Its bounded two-cycle signed suspend/resume and normal cleanup pass remains separate from this fault gate. M5 is in progress; this document does not establish fault recovery.

## Exact fault boundary

The owned lab gateway must invoke the real authenticated `/v1/nodes/checkpoints/resume-complete` handler and independently establish its committed result before withholding the response. The node must not receive a successful completion response before its exact process is killed. Use an explicit synchronization barrier, not a sleep or merely polling CP state. No production fault environment variable, alternate authority endpoint, forged result or cold fallback is permitted.

Record the checkpoint/command/result hashes, node PID/start identity, helper PID/start identity and successor VMM PID/start identity before the fault. The node journal must contain the exact validated ResumeResult with `Completed=false`. The ordinary lifecycle command/receipt may already exist: `prepareCheckpointResume` reserves them before helper launch. Their preexistence is expected, not evidence that the resume completion response was received.

## Required installed observations

1. Prove actual CP transaction commit, withheld successful reply and exact node process death. Keep helper and VMM alive; no VM reboot, helper restart or guest restart belongs to this scenario.
2. Restart only the owned node through its unchanged service configuration. Confirm new node PID/start identity, same enrolled node identity and unchanged helper/VMM identities.
3. Reconcile the durable pending result through authenticated completion replay. Verify the CP response is the same immutable receipt and the local checkpoint phase becomes completed or is safely compacted after acknowledgement. A CP running row by itself is insufficient evidence of node recovery.
4. Verify the same guest process PID/start ticks/boot and advancing in-process RAM counter, both disk markers and independent clock bracket. No second resume claim, launch, alias or cold command may appear.
5. Verify exact lifecycle inbox command/receipt and a fresh helper-derived runtime observation after recovery. Exercise the next lifecycle operation and normal Stop; a replayed historical Running result must not substitute for current observation.
6. Preserve the peer machine and account reservations throughout. Complete typed checkpoint deletion, full artifact/private-copy collection and exact reservation release. Normal network and installation teardown must succeed.
7. Verify before/after source and binary pins, no owned process/cgroup/namespace residue, forwarding/network baseline and current parent containers/services/firewall. Preserve every failed attempt independently.

The fault controller must be bounded, owned-run-only, and release blocked requests/join its goroutines on success or failure. It must not intercept unrelated nodes or other checkpoint completions. Crash timing must prevent a second successful response from racing ahead of the kill. Capture metadata only, never certificate keys, session tokens or guest payload contents.

## Remaining gates

This single lost-ACK/node-crash boundary does not qualify helper interruption, every capture/exit/claim/load/readiness boundary, active disk-I/O crash consistency, mixed cold-restart ancestry or old-boot recovery. The prior quarantined fixture and unresolved ownership holds remain untouched; the cause of attempt 4's VM hang remains unknown. Idle policy, wake coalescing, access reconnect, independent-host/storage and full M0–M7 remain open.


## Frozen implementation review

Read-only review of `d0fb12040872a8f34bcb086535e415f39da33102` found no blocking issue. Only lab scripts, barrier package and documentation change; production `cmd` and `internal` sources remain unchanged. A separate Go-overlay-built lab server wraps the real handler and requires the fixed owned host/VM UUID, normal node TLS authority and private controls. The barrier is armed before resume admission, binds node/checkpoint/manifest, captures the validated committed response and withholds matching retries until release after exact node pidfd exit. Timeout does not open the gate.

Source tests cover withheld retries, timeout, wrong route/node, failed handlers, private control guards, wrong nonce, request cancellation, invalid successful receipts and Python boundary/publication/restart-count cases. This records test coverage and source review, not installed behavior. Root supplies actual Linux test/build results and runtime evidence separately. The nested ACK `completed` flag denotes recovered guest continuity; complete acceptance additionally requires the second cycle, typed cleanup and normal outer teardown.

## Linux preflight and first launch failure

PR109 is a draft. Actual Linux preflight at source `92bb` verified 1059 source files, passed barrier race tests in 1.357s and vet, and passed 24 Python checks in 0.116s. The separate lab server built with provenance; all four production binary pins exactly matched PR108. An earlier preflight attempt failed because HOME was absent; its `preflight-attempt1` logs remain retained.

The first actual launch failed in argument parsing before fixture creation: the `--runtime-install-policy` and Linux-candidate option allowlists omitted `checkpoint_resume_ack`. No VMM test started. The successful build and parser failure are retained separately under `launch-attempt1-*` in the owned local evidence state. A harness correction and behavioral parser regression are in progress; no installed fault-recovery result is established.

## Retained observer failure and storage prerequisite

Installed ACK attempt `service-split-1adfd83507d1` failed before the intended node crash: the process observer used strict host-path resolution for the jailed executable `/firecracker`. This does not establish that the fault boundary or node-crash recovery passed. Normal cleanup refused the retained state; the failed run remains held for investigation. A source correction is assigned separately; no metadata or ownership evidence is rewritten to imply recovery.

On 2026-11-15, the previously delivered local object-store fixture (PR67 onward) was found stopped after reboot. Before reactivation, root verified its exact image device/inode/size against the completed receipt, pinned executable SHA and exact service/mount unit text. Root explicitly started only the owned `agents-cloud-local-object-store.service`, then ran the existing preparation verifier. It returned `state: verified_existing`, `restarted: false`, endpoint `http://127.0.0.1:8333` and `off_host: false`; the false restart field describes the subsequent idempotent verifier, not the whole reactivation sequence. A separate authenticated signed S3 bucket HEAD returned HTTP 200. The active service retained one-CPU quota, `MemoryMax=1073741824` and `TasksMax=256`. This verifies restoration of the existing local prerequisite, not new storage, off-host durability or milestone completion.

The failed installed run remains unresolved on the same host boot `ff6f16db-9c08-4d09-91c8-1eb9109166c0`: node and helper are inactive, resumed PID 4052 is absent, but no `resume-exited` receipt exists and ownership remains revision 3, `resume_running`. Helper shutdown logged smoke recovery required and exited with status 1. Process absence alone is not durable ownership release, so no cleanup, adoption or successful recovery is inferred.

Current parent containers, services and firewall match the checkpoint-ACK run's baseline. Recovery requires a product capability to reconcile a dead resumed runtime on the same boot; that implementation is being developed separately. PR109 remains draft. No rerun, adoption or quarantine is authorized by this ledger update.
