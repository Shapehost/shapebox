# Managed checkpoint integration — 2026-11-14

**Bounded installed vertical acceptance passed.** Attempt 5, `service-split-eb73fe14e91e`, completed in **370.159787s** at product source `024ae80`, with `passed: true` and normal `cleanup_verified: true`. Signed CP/helper/node/CLI suspend/resume completed twice, then typed checkpoint collection, reservation release, peer deletion and normal network teardown passed. All 1051 source-file hashes matched before/after. Full M5 fault qualification remains open; the unexplained attempt 4 VM hang and old-boot recovery are not resolved by this pass.

The earlier isolated Ubuntu manager-level test passed at source `dcfa6131ca39da3c6675d7876a0b2fb727310056` in **47.47s**. This is actual Firecracker RAM continuation through `PersistentManager.Start/Suspend/Resume`, not a synthetic store test or cold disk restore. At that revision, CP dispatch, signed helper routes and CLI execution had not been exercised; later installed evidence is recorded separately below.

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

At the manager-only checkpoint, the next delivery was fleet accounting/recovery, CP admission, signed helper authority, node reconciliation and CLI integration. Those layers subsequently reached actual two-cycle execution in installed attempt 3, while normal final teardown remains blocked. Temporary legacy lifecycle fencing deliberately blocks ordinary cold mutations against checkpoint journals until checkpoint-aware handling is available. Immutable memory backing remains pinned through VMM exit; logical retirement is not artifact GC. Full M5 and M0–M7 remain open.


## Historical vertical integration validation

The node worker now persists separate discovery/suspend/resume/cleanup phase journals, performs historical helper lookups before fresh mutation authority and reconciles lost helper/CP replies. Native full nodeclient race checks passed in 25.106s at worker commit `1899a80`; vet passed. These are source tests, not installed end-to-end acceptance.

Actual PostgreSQL validation at `bba44ca` passed four checkpoint cases in 2.019s, including cleanup exact-receipt binding and preservation of an unrelated hold. Actual Linux/XFS collection validation at `c44ff124` verified 795 delivered source files and passed race checks in 10.661s: 13 interruption/replay boundaries, eight unsafe-state negatives and live-claim refusal. See the [collection log](evidence/m5-managed-checkpoint/collection-validation.log). This qualifies physical collection of retired store artifacts under the tested boundary; it does not by itself qualify fleet private-copy cleanup or CP reservation release on an installed runtime.

Root expanded only the scoped lab VM's vdb backing disk from 64 to 96 GiB with UUID-bound block resize and XFS growth; approximately 49.3 GiB was free afterward. This is a lab-capacity preparation step, not a product auto-growth feature. The subsequent vertical runs used a separate parent baseline at `/tmp/managed-checkpoint-vertical-parent-before.json`; at that checkpoint final comparison and installed execution were pending. Final attempt 5 evidence appears below; M5/full M0–M7 remain in progress.


Further actual Linux/XFS validation at `1899a805` verified 803 source files and passed cleanup-file/accounting/authorized-stop race cases in 1.206s without skips. The [log](evidence/m5-managed-checkpoint/cleanup-files-validation.log) covers exact capture cleanup, replay/substitution, five negative cases, inactive-graph admission and pending-capacity accounting. Subsequent replay validation tightening remains a separate source change until revalidated.

Broader native checks passed for hostruntime (11.331s), HTTP API (1.636s), machines (1.891s), vmctl (1.456s) and node-agent (0.953s). The existing helper readiness socket test initially failed because macOS's default temporary path exceeded the Unix socket path limit. Re-running only localhelper with `TMPDIR=/tmp` passed in 0.442s; no source change or guard relaxation was made for that environment failure. After the scoped VM disk expansion, current parent fields matched the baseline apart from the observation timestamp.

Maximum cleanup pin-set validation found that 1024 pins duplicate the command in the node journal and CP acknowledgement beyond 256 KiB. Dedicated checkpoint-only 512 KiB journal and HTTP bounds now preserve strict ownership/decoding while unrelated 64 KiB inbox bounds remain unchanged. The 1024-pin HTTP/journal roundtrip and bound regressions passed native race checks in 1.888s. This is not a maximum-pin installed-runtime qualification.

The latest actual PostgreSQL run at `2132f89` passed five checkpoint and two existing Stop cases in 3.153s. The initial two-cycle test failure exposed a stop-shape mismatch and remains distinct from the corrected pass. This adds source-level current-observation and normal-stop coverage, not actual two-cycle guest execution.

Journal lifetime and resumed lifecycle integration at `c55cf3c` passed focused native checkpoint/incorporation race tests in 14.698s and nodeclient vet. Completed phases are removed only after validated durable CP acknowledgements; unresolved intents/results remain. Inventory prunes completed records before retaining pending state. Admission reserves 512 KiB per unresolved regular operation within an 8 MiB journal budget (16 slots), plus one separate 512 KiB cleanup slot. Tests exercise 1025 completed records, reopen with a pending intent, changed-record refusal and a 1024-pin cleanup while regular slots are full. This bounds journal retention, not total node heap/RSS. Resume reserves its normal lifecycle inbox record before helper launch and incorporates the exact completion before phase compaction; v5 lookup misses cannot cold-start. Installed execution was pending at that revision; it later passed in attempt 5, while injected lost-ACK acceptance remains open.

## Installed vertical qualification in progress

Combined native race checks passed before delivery: nodeclient 37.901s, localhelper 2.224s, machines 1.385s, HTTP API 2.767s, node-agent 2.084s and vmctl 2.508s. Subsequent bounded cleanup fairness at `a4207b5` passed focused race checks in 2.523s: a failed pending completion remains durable while one distinct cleanup may progress, and the original failure remains visible.

The first Linux preflight at `3776346` failed its positive drain fixture because its collection metadata omitted the required canonical newline. Negative cases and 20 serviceinstaller tests passed; the failed log and source manifest remain retained. The corrected fixture and bounded 3072-entry metadata inventory at `3e383d9` passed actual Linux hostruntime checks in 1.747s, including positive and six negative drain/capture/stop/capacity cases. Serviceinstaller checks passed in 1.036s (20 negative cases), and the separate maximum-inventory check passed in 1.233s. All 1050 delivered source files were verified before the build.

The first installed CP/helper/node/CLI vertical run began at `3e383d91`; at that checkpoint its outcome was pending. Its intended scope was a fresh machine with two suspend/resume cycles and final collected-history teardown. Mixed cold-restart ancestry before the first checkpoint remains conservatively refused. This run does not inject lost acknowledgements or qualify helper restart, active-disk-I/O crash consistency, independent-host recovery, or full M5 completion.

Installed vertical attempt 1 (`service-split-23b833dda8a6`, source `3e383d9`) failed after 28.70451s before tenant admission: the fixture supplied the runtime value `isolated_no_nic` to the template API, whose existing no-NIC representation is the empty string. Qualification passed, and normal cleanup reported `cleanup_verified: true` with network preservation. The result, logs and manifests are retained separately as `vertical-attempt1-*`; this did not exercise managed checkpoint execution.

Harness-only correction `00a6639` passed eight focused tests. Attempt 2 began with 1050 verified source files; all compiled product source files match `3e383d9`, and the same binary hashes were verified before reuse in `vertical-attempt2-binary-equivalence.log`. No complete installed vertical pass was established at that checkpoint.

Installed attempt 2 (`service-split-ec7c2d77335d`) failed when the second resume timed out: available disk was approximately 38992 MiB, below the mandatory 44160 MiB admission floor. No second-resume alias or ownership claim was created. The first signed CP/helper/node cycle did preserve guest PID 641, start ticks 7090 and the same boot identity, with the RAM counter advancing from 100006 to 100036; disk markers, independent clock and peer checks passed. These observations are a first-cycle result, not successful two-cycle acceptance.

At failure, both owned services were inactive and no network namespaces remained, but forwarding stayed at 1 and normal cleanup reported false. Network recovery correctly refused the partial checkpoint graph. Dedicated signed-helper maintenance cleanup was then reviewed against the actual graph and both manifest pins; its later outcome is recorded separately below. No receipt or lifecycle state was fabricated to bypass recovery. The original failure and retained metadata remain evidence. Capacity preparation and a stricter fixture preflight are planned separately before another full attempt.

Attempt 2 maintenance subsequently succeeded through a separate recovery procedure: the exact signed helper cleanup produced a typed receipt, actual `VerifyCollectedCheckpointHistory` passed, and normal network recovery restored forwarding to 0 and the complete saved network snapshot. Guarded teardown verified journal-backed account creation, exact schema/unit/path ownership and removal. The original failed result hash was preserved. Separate retained evidence is `vertical-attempt2-maintenance-cleanup.json`, `vertical-attempt2-maintenance-network.log` and `vertical-attempt2-maintenance-teardown.log`. **Attempt 2 remains failed with normal `cleanup_verified: false`; maintenance success does not replace that outcome.**

The scoped lab disk was expanded to 128 GiB, leaving approximately 80 GiB free. Current parent container, service and firewall comparisons remained unchanged. Attempt 3 started at harness revision `febf413` with 1050 source files verified, compiled product source equivalent to `3e383d9`, and all four binary pins verified. Nine Python fixture tests passed on Linux in 0.074s. Its terminal outcome is recorded below.


## Installed attempt 3: two cycles completed, final network cleanup failed

Run `service-split-5fa286a1693b` at harness revision `febf413` (compiled product source equivalent to `3e383d9`) completed both signed cycles. Actual result observations show guest PID **642**, start ticks **6682**, and boot ID `265f861e-14d2-41b5-9ee7-0f0dfbda5ea9` unchanged; the in-process counter advanced **100006 → 100035 → 100065** as machine generation advanced to 2 and 3. Exact-key replay passed for both cycles, with independent guest clock observations bracketed by host readings. The result records peer preservation, source/successor exit, typed two-pin checkpoint cleanup, removed artifacts, released reservations and unchanged source images. It explicitly records `lost_ack_injected: false`.

The overall run nevertheless failed: final network recovery returned ENOENT and `cleanup_verified` is false, with retained recovery state. Root/node investigation is ongoing. This is actual two-cycle CP/helper/node/CLI RAM-continuation and deletion evidence, **not** a normal full-teardown pass. No metadata is altered to manufacture cleanup proof, and any subsequent maintenance must remain separate from this failed result.

Attempt 3 maintenance later succeeded with corrected source `024ae80`: the read-only collected-checkpoint and shutdown-history verifier accepted the retained graph, normal network recovery succeeded, and guarded teardown completed. Separate `vertical-attempt3-maintenance-network.log` and `vertical-attempt3-maintenance-teardown.log` preserve that outcome; the original failed result hash remained unchanged. **Attempt 3 remains failed with normal cleanup false.**

Before this correction, the `3c6f449` Linux preflight failed all seven fixture cases; its `shutdown-preflight-attempt1-*` evidence is retained without product-pass credit. Corrected `024ae80` passed actual Linux hostruntime tests in 2.256s and serviceinstaller tests in 1.051s, with 1051 source files verified. New executable pins are retained in `vertical-build.log`. Attempt 4 began with this corrected source and new binaries; its interruption is recorded below.

## Installed attempt 4: interrupted, no terminal result

Run `service-split-7b59a63f0d71` at source `024ae80` was interrupted during peer stop. QGA heartbeat polling timed out; VM ping and serial access were unresponsive while libvirt still reported running, with no observed disk errors. ACPI shutdown received no response for 25 seconds. A reset scoped to the owned VM restored QGA on boot `ff6f16db-9c08-4d09-91c8-1eb9109166c0`. The prior boot's kernel log contains no recorded panic at the failure boundary; the cause is unknown, with no TSC attribution established.

No terminal runtime result exists, so this attempt is neither a pass nor a normal-cleanup result. Durable CP state records the checkpointed machine deleted at generation 3 and both checkpoints retired; the peer remained desired stopped but observed running at generation 1. Owned services were inactive after reboot. The interruption receipt and 104 runtime metadata JSON files are retained for investigation. Current parent containers, services and firewall matched before and after recovery. Product-mediated recovery of the old-boot peer remains under design; any later maintenance must be recorded separately, without inventing a successful terminal result.

The [curated installed evidence archive](evidence/m5-managed-checkpoint/vertical/README.md) now includes attempt 2/3 result projections, separate maintenance receipts, attempt 4's historical interruption receipt, full source-file inventories, corrected/failed Linux logs and recomputed parent interval comparisons. Original versus archived hashes are explicit in its index. Private configs and the full runtime metadata tree are excluded. Those failure/maintenance artifacts do not establish a normal final teardown pass; final attempt 5 evidence is separate.


Attempt 4 later received **manual lab-only quarantine**, not product recovery. After exact ownership guards, six installation directories and three units moved on their respective filesystems into private 0700 quarantine roots under `/var/lib/agents-cloud/quarantine` and `/opt/agents-cloud-lab/quarantine`. The account was removed only after journal-backed creation proof. The original runtime directory, private work and schema remain untouched, and old ownership holds remain unresolved. The [quarantine summary](evidence/m5-managed-checkpoint/vertical/vertical-attempt4-quarantine.json) explicitly records normal cleanup and runtime recovery as false. The new-boot baseline had forwarding 0 and no owned network namespaces; neither establishes recovery of the retained old-boot runtime.

Fresh attempt 5 began at the same product source `024ae80`, with 1051 source files verified. Its private polling wrapper records the guest PID and retries status reads only. No execution, cleanup or recovery outcome is inferred from that polling; at that point final acceptance remained pending.


## Final installed acceptance and remaining scope

The [curated final result](evidence/m5-managed-checkpoint/vertical/vertical-attempt5-result.json) records guest PID **639**, start ticks **6775**, and boot `75946b36-a346-48e5-b673-e1f9c48931c4` unchanged through both resumes. Its in-process counter advanced **100006 → 100034 → 100064**. Independent clock brackets, both disk markers, exact-key replay and peer checks passed. Both typed checkpoint cleanup, artifact removal and reservation release checks are true. `lost_ack_injected` remains false.

Fresh-run installation, runtime and private work paths were absent after cleanup; all three owned units were not found/inactive, forwarding was 0 and owned namespaces were absent. The earlier quarantined runtime/work remain intentionally retained with unresolved old-boot ownership; this pass does not erase that recovery debt. The [final parent comparison](evidence/m5-managed-checkpoint/vertical/parent-final-comparison.json) independently matches current-baseline containers, services and firewall. Archived source inventories and build/runtime logs are listed with raw versus normalized hashes in the evidence index.

Actual Linux legacy shutdown validation also passed ten cases in **1.034s** using selector `TestCompletedShutdownDrainBindsBothBoots`; this was not rerun for documentation. Earlier manager-only, store, CP and installer checks retain their separate revisions and scope above.

PR108 may proceed to final review for this bounded fresh-lineage vertical behavior. M5 remains IN_PROGRESS: injected lost ACK plus node restart, helper interruption at ownership boundaries, active disk-I/O/crash consistency, mixed cold-restart ancestry, old-boot recovery, idle/wake orchestration and independent-host/remote-durability gates remain open. The cause of attempt 4's VM hang remains unknown.

The [root post-run inspection](evidence/m5-managed-checkpoint/vertical/vertical-attempt5-final-observation.json) separately records final host observations. The [local PostgreSQL cleanup receipt](evidence/m5-managed-checkpoint/vertical/local-postgres-cleanup.json) records removal of the exact owned test container while all eight unrelated local containers were preserved.
