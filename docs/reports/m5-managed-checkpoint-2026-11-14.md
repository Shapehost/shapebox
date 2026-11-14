# Managed checkpoint runtime library — 2026-11-14

The isolated Ubuntu manager-level test passed at source `dcfa6131ca39da3c6675d7876a0b2fb727310056` in **47.47s**. This is actual Firecracker RAM continuation through `PersistentManager.Start/Suspend/Resume`, not a synthetic store test or cold disk restore. CP dispatch, signed helper routes and CLI acceptance remain pending; PR108 remains a draft for the ongoing full vertical increment.

## Observed manager acceptance

The [runtime log](evidence/m5-managed-checkpoint/runtime-validation.log) records the same guest process PID 639, unchanged start ticks and boot identity, with its in-process shell counter advancing from 100001 to 100025. The tmpfs file was an observation surface; the counter was not reconstructed from that file. Root and data disk markers survived. Source pidfd exit preceded successor launch, all four artifact hashes were verified, and exact Resume replay returned the same runtime/receipt without another launch. Final manager Close verified successor pidfd exit; checkpoint artifacts remained retained.

An independent guest `/bin/date +%s` read returned 1794686980, equal to both host readings surrounding the request, within the test's ±3-second interval allowance. This is separate from the clock protocol acknowledgement. The pinned snapshot lacked Firecracker's `clock_realtime` state; the explicit guest-clock-sync policy loads once without that feature and requires guest synchronization before Running. No fallback load retry or weaker readiness claim follows.

The test uses backend guest exec for setup/probes, not the signed public helper execution path. It exercises one isolated manager and one suspend/resume cycle, not fleet reservations, multi-cycle lineage, interrupted runtime reconciliation, active disk-I/O consistency, public access reconnect, power loss or independent-host recovery.

## Failure ledger

All earlier attempts remain failed; later maintenance is separate from normal runtime cleanup.

| Attempt | Observed failure boundary |
| --- | --- |
| 1 | Guest probe `invalid_exec` after boot; fixture lacked explicit UID/GID/cwd/environment. |
| 2 | systemd expanded inline shell `$$` into a literal `$`; PID probe failed before suspend. Counter script moved to a quoted-heredoc file. |
| 3 | Compatibility observation returned recovery-required before capture; retained diagnostic log. |
| 4 | Unit/preflight failure; retained separately, not a runtime pass. |
| 5 | Compatibility observation still returned recovery-required; subsequent version-output handling fixed the pinned binary diagnostic boundary. |
| 6 | Suspend, publication and source exit completed; snapshot load returned HTTP 400 after the durable resume claim. |
| 7 | Bounded diagnostic identified `clock_realtime requested but not present in the snapshot state`. |
| 8 | Clock-capability check failed and normal cleanup reported recovery-required; no acceptance inferred. |
| 9 | Load progressed but guest boot identity was missing from the readiness observation. |

Per-attempt runtime/unit logs and source inventories are in [the evidence directory](evidence/m5-managed-checkpoint/). [Manual fixture cleanup](evidence/m5-managed-checkpoint/manual-cleanup-receipt.json) records exact selected file removal after mapping/FD absence checks; it does not qualify product garbage collection or erase earlier failures.

## Final verification and remaining gates

The [final environment receipt](evidence/m5-managed-checkpoint/final-environment.json) verifies all 771 source files after execution, exact source/successor process and cgroup absence, ownership phase `resume_exited`, an absent/inactive helper unit, forwarding 0 and no network namespaces. The successful workspace and checkpoint artifacts remain intentionally retained, with approximately 19.2 GB free. The [current parent comparison](evidence/m5-managed-checkpoint/preservation.json) confirms seven containers, **54 running services** and firewall unchanged against this run's baseline. Earlier historical 55-service baselines are not this comparison. This is bounded manager/runtime cleanup, not checkpoint artifact GC or full product teardown.

Next required delivery is fleet accounting/recovery, CP immutable admission and result processing, fresh signed helper authority, node reconciliation and CLI suspend/resume, followed by actual end-to-end RAM continuity. Temporary legacy lifecycle fencing deliberately blocks ordinary cold mutations against checkpoint journals until checkpoint-aware handling is available. Immutable memory backing remains pinned through VMM exit; logical retirement is not artifact GC. Full M5 and M0–M7 remain open.
