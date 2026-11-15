# Checkpoint I/O reliability — pending validation ledger

[PR #123](https://github.com/ccycv/agents-cloud/pull/123) is a draft. Historical checkpoint collection and the continuous workload harness are implemented, but installed acceptance is pending. The first three-cycle diagnostic passed its workload and typed artifact cleanup assertions, then failed forwarding teardown. Separate patched maintenance subsequently completed; the original diagnostic remains failed. **Continuous run `service-split-442922f5ee3c` was deliberately aborted after stalling during cycle 30, with 29 verified cycles. Its installation was manually quarantined; two machine and two checkpoint holds remain. There is no 100-cycle, runtime-recovery or normal-cleanup acceptance.** The fresh no-kvmapf run also subsequently failed after 77/100 verified cycles with cleanup failure and holds retained; see the terminal record below. Full M5 remains IN_PROGRESS. See the [authority and qualification contract](../checkpoint-io-reliability.md).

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

At source `96d523e`, actual Linux final-drain regression passed in **3.432s**, and the service-install forwarding matrix passed all **30 cases** in **1.033s**. Four binaries were rebuilt; 1,271 source hashes and the guest candidate remained unchanged during validation.

Separate maintenance used the patched `vmctl` to complete teardown at **11:09:54.495282 UTC**. Before removing the owned installation, it verified zero fresh-run holds and all fixture machines deleted. The original failed result SHA256 remained unchanged. This is maintenance recovery of teardown, not a retroactive diagnostic pass.

Independent guest verification at **11:10:13.635454 UTC** confirmed clean owned installation state, forwarding zero, the local object store active and both older quarantines preserved. The parent containers, services and firewall matched the current baseline exactly. These checks qualify this maintenance window; they do not alter previous failure evidence.

## Continuous run: observed stall and subsequent abort

Fresh run **`service-split-442922f5ee3c`** uses exact source **`96d523e6ef130e1476aca2097cf8544c651d2581`** and requested 100 consecutive cycles. Initial helper PID 8940 and node PID 8960 were observed active. The run reached **29 verified cycles** and was observed stalled during cycle 30. It remains unqualified; neither cycle 30 completion nor a terminal result or normal cleanup is claimed.

Managed-loop monitor snapshots at **11:57:55.940003 UTC** and **12:04:01.374090 UTC** reported `stage: resume_30`, `cycles: 29`, `completed: false`. The separate workload progress inspected at **12:09:48.844689 UTC** reported `progress_stage: suspend_30`, also with 29 verified cycles. These are different progress layers: neither label alone establishes the exact control-plane transition or an additional completed cycle.

The latter read-only kernel observation found harness PID **8777** waiting in `do_wait`. CLI process leader **14542** was a zombie, while its remaining thread **14544** was still in state **D**, waiting in `kvm_async_pf_task_wait_schedule`; its stack included `__kvm_handle_async_pf` and `exc_page_fault`. A zombie leader does not establish that the whole process has exited. The observation records `terminal_result_exists: false`. This establishes the observed kernel wait, not its root cause. No restart, signal, cleanup or recovery was performed by this observation.

The monitor also captured one acknowledged node certificate rotation: creation at **11:56:21.329693 UTC**, acknowledgment at **11:56:21.343346 UTC**, with the old certificate retired and the replacement active. Four qualifications had been accepted; the fourth was accepted at **11:55:18.660419 UTC** and valid until **12:10:18.660419 UTC**. These are renewal observations within the unfinished run, not evidence of successful 100-cycle completion or a guarantee of later certificate/qualification state. The last monitor recorded 68,040,704,000 free bytes.

This attempt was subsequently aborted as recorded below. A fresh reliability run must independently satisfy all 100 cycle assertions, final normal cleanup, source/binary verification and preservation checks. The earlier failed three-cycle diagnostic remains unchanged and is not converted to a pass.

## Separate isolated-VM maintenance and quarantine

Pre-maintenance observation at **12:17:27.993195 UTC** verified all **1,271 source hashes** and the four binary pins against original source `96d523e`. It retained a protected schema snapshot, progress hash and two machine plus two checkpoint holds. Besides the CLI thread, node thread **8969** was observed in the same KVM asynchronous-page-fault wait. These observations do not establish the root cause.

The coordinator deliberately aborted the harness and control plane before reboot maintenance; the original harness exited **137**. This is an operator abort, not a successful terminal fixture result. Automatic helper/node restart and boot startup were disabled for maintenance. Normal reboot of the isolated outer VM stalled, so the coordinator reset **only that VM**, with expected loss of live guest RAM. No parent-host reset or unrelated application cleanup is claimed.

At **12:30:02.193460 UTC**, the isolated VM was on boot **`b0a6125a-cb90-4700-a5a9-fcc03f5e1243`** with kernel parameter **`no-kvmapf`**. This is a candidate workaround, not a proven fix. Nine exact-owned installation paths were moved into run-specific quarantine. Original runtime/work paths, schema, progress and protected database snapshot were retained; **two machine holds and two checkpoint holds remain**. The observation explicitly reports `normal_cleanup_verified: false` and `runtime_recovery_verified: false`. Both prior quarantine receipt identities/hashes remained unchanged; three quarantines now exist.

The independent post-maintenance observation found installation paths and account absent, forwarding zero, no namespaces and the local object store active. The parent comparison at **12:30:02.867470 UTC** matched the current baseline's containers, services and firewall exactly. Historical baseline-drift fields in the retained raw parent report remain unchanged; the current-window comparison does not rewrite those older differences.

The isolated VM's existing data disk was expanded from **128 GiB to 144 GiB** without formatting. The expansion record binds VM UUID `7d884427-4524-4109-a73b-fc847229a72d`, disk `vdb`, backing device/inode and exact before/after sizes. The coordinator reports the same backing inode and filesystem UUID preserved. Post-maintenance available space was **78,174,162,944 bytes**. Expansion provides headroom; it is not a reliability result or evidence that the stall was caused by disk capacity.

PR #123 was rebased onto main `b04045e`; reviewed integration head **`beebfad`** retains both the typed persistent-network history verifier and the authenticated `checkpoint-collections` gate. Compared with the originally validated `96d523e`, code additions are the merged controlled-network fixture and staged-network foundation; historical collection and continuous harness code are unchanged. The rebased source requires its own fresh build/run evidence. No new 100-cycle run is claimed in this record.

## Remaining evidence boundaries

The workload uses the isolated lab's no-NIC profile. Its fsynced root/data prefixes and process continuity are disk regression evidence; it does not qualify sustained tenant-network traffic, arbitrary application consistency, physical power loss, independent-host/off-host durability, Android cycles or the complete M0–M7 plan. Existing quarantine evidence and unrelated applications remain outside this operation's cleanup authority.

The three-cycle diagnostic itself did not qualify renewal intervals. The earlier continuous-run observations separately record the certificate rotation and four accepted qualifications above. Those observations do not close the reliability gate.

Byte-exact diagnostic, validation and separate maintenance evidence is indexed in [the evidence manifest](evidence/m5-checkpoint-io-reliability/index.json). The index now also includes a byte-preserved kernel-stall observation and the last three monitor records available when this update was prepared. They are observations, not a terminal acceptance receipt. Separate abort/quarantine, disk-expansion and preservation evidence has also been indexed; the curated post-maintenance record hashes its retained full observation and distinguishes coordinator-reported actions from raw fields.

## Fresh qualification after isolated maintenance

Historical in-flight observation (superseded by the terminal failure below): after separate maintenance, new run `service-split-8fac286b8669` started on boot `b0a6125a-cb90-4700-a5a9-fcc03f5e1243` with `no-kvmapf` and the expanded 144 GiB lab data disk. Rebased source `beebfad3d1375de1004a9ee92464c7ef538cabcc` includes the merged staged-network reader; actual Linux affected race suites passed (hostruntime 10.626 s, serviceinstall 1.045 s), all 1,281 source hashes and four binaries were pinned, and the full guest candidate remained unchanged. At 13:27:26 UTC, 34 cycles were verified and cycle 35 was in progress. Certificate rotation was acknowledged at 13:19:52.545576 UTC, and four qualifications had been accepted. This exceeds the earlier attempt’s 29 verified cycles but does not yet establish the 100-cycle or cleanup gate. This is a fresh run, not continuation or success credit for the deliberately aborted 29-cycle attempt. Full 100-cycle acceptance remains pending.


## Terminal failure of the fresh no-kvmapf run

Fresh workaround qualification **FAILED — 77/100 verified cycles**: run `service-split-8fac286b8669` at unchanged source `beebfad3d1375de1004a9ee92464c7ef538cabcc` reached `resume_78`, then failed a peer CLI exec with no automatic retry. The terminal result reports `passed=false`, `cleanup_verified=false` and `retained_for_recovery=true`. Subsequent cleanup failed in `network-recover` after the owned services stopped. The 14:43:26.090813 UTC observation found both service MainPIDs zero/inactive and no runtime processes; this absence is not typed recovery or permission to release holds. Reservations remain retained. The original terminal result SHA-256 is `cf4bb299e62e87b86c1943243447a9021a13a8ecc15f9b6b54ae0c3fffc2c71e`; [sanitized evidence](evidence/m5-checkpoint-io-reliability/no-kvmapf-terminal-failure.json) binds the private result, origin and terminal observation without copying credentials. The leading cause is **CLI retained-request budget exhaustion**, inferred from the coordinator’s read-only count of exactly 1,024 request files (868 exec and 156 other requests; 1,026 total directory entries), the absent failed request file, and `internal/userclient/storage.go:requestBudget`, which rejects a new request at 1,024. `internal/userclient/guest_exec.go` performs that check before writing the request identity or sending the API call, consistent with 868 terminal exec rows in PostgreSQL. The failing CLI stderr was not captured, so this is a supported diagnosis rather than a quoted error receipt. Separate CP/node 1,024-entry limits remain additional later-run constraints; they are not established as this failure’s trigger. This run grants neither 100-cycle acceptance nor successful normal cleanup; it remains separate from the earlier aborted 29-cycle run.

The fresh run used boot `b0a6125a-cb90-4700-a5a9-fcc03f5e1243`, `no-kvmapf` and the expanded 144 GiB data disk. Its 77 verified cycles exceed the earlier run's 29 but do not prove the kernel workaround or close the reliability gate. The coordinator's read-only investigation found no PostgreSQL log errors at 14:35 UTC and ruled out a direct node/machine lock-inversion explanation; neither observation establishes the failure's cause. CLI request-budget diagnosis and further bound analysis are recorded above; typed recovery remains pending. Failed-result bytes, original schema/runtime evidence, existing quarantines and all unresolved holds must be preserved.


## Separate typed maintenance in progress

The original failed result remains unchanged. Same-node certificate recovery completed with a private schema backup and identity/invariant checks; it did not turn the failed reliability run into a pass. The subsequent normal-stop continuation reused the existing peer Stop and Delete identities. A read-only database observation at 15:48 UTC on 2026-11-15 confirmed the peer had reached desired/observed `deleted`, while the primary remained desired/observed `running` and its checkpoint history retained two running and 76 retired records. Primary typed recovery, final reservation release and installation teardown remain pending.

The reviewed v4 maintenance verifier recorded a single systemd process identity transitioning from initial root credentials and a nonmatching executable to the exact configured UID/GID 61002 and installed executable. This supports the startup-transition explanation for the earlier credential-verifier refusal. The parent host container inventory, running services and normalized firewall hash still matched this run's pre-maintenance baseline. Private startup observations and parent comparison are retained with the run's maintenance evidence; these observations do not establish complete cleanup.

The v4 attempt subsequently terminated with exit 1 in `typed_cleanup`; its public diagnostic retains a generic RuntimeError rather than a proven detailed cause. Its process-cleanup receipt reports no cleanup errors and the control plane exited. Independent systemd observation confirmed both owned service MainPIDs were zero (node inactive, helper failed). The original failed-result SHA-256 remained `cf4bb299e62e87b86c1943243447a9021a13a8ecc15f9b6b54ae0c3fffc2c71e`. This terminal maintenance failure must not be reported as complete primary cleanup.


## Completed typed maintenance, installation teardown pending

The separate targeted continuation `ebfebeb6f2aa8d4e0c1a5b6e16956335c7a2012fe25add0ac8bcfe1ea6af5339` completed successfully through the current resume's signed recovery observation and existing checkpoint deletion flow. Independent database reads confirmed two deleted machines, all 78 checkpoints retired, zero machine holds and zero checkpoint holds. The typed receipt reports `artifacts_removed=true`; process cleanup reports the control plane exited and no cleanup errors. Parent containers, running services and normalized firewall remain identical to the run baseline. [Independent sanitized evidence](evidence/m5-checkpoint-io-reliability/typed-maintenance-cleanup.json) records these checks and receipt/result hashes.

The failed 77/100 result remains byte-for-byte unchanged. This separate maintenance does not retroactively satisfy normal run cleanup or 100-cycle acceptance. Installation teardown remains pending. A separate source `0e1160c` bundle has been staged with all 3,625 source hashes and four binaries verified, and a fresh unpromoted guest candidate `candidate-mysv1aSX` built successfully with independently verified root/data/guest hashes. No fresh reliability run has started.


## Installation teardown and new retention run

Reviewed teardown driver `92be1fa3311af88a21bd84d3b9294b9af4cbb341f61f6d37c74e42219988c838` completed successfully. It verified archive contents before removal and retained work, schema, runtime metadata and the original failed result. Independent observation confirmed all six owned installation directories absent, IPv4 forwarding `0`, `all/accept_redirects=1`, no lab network namespaces, unchanged original result SHA and unchanged parent containers/services/firewall. The remaining dedicated account was then verified as UID/GID 61002, `/nonexistent`, `/usr/sbin/nologin`, with no processes or other group users, and removed through the fixture's normal `userdel` without `-r` and conditional `groupdel` flow. Account and group absence and original result preservation were verified.

The first fresh launch stopped before run admission because that account still existed; its separate log and exit-one record are retained. After account cleanup, a second launch created **`service-split-2b2e8f803323`** at frozen source **`0e1160c0881d8251441a5cae75c636622ab6f303`**, using `candidate-mysv1aSX`. All 3,625 source hashes, four binary pins, and candidate root/data/guest hashes were verified before entry. The control plane and exact node/helper services are active; the process is still running and no cycle-count acceptance is claimed yet. Private launch/handle evidence is in `agents-cloud-io-retention-run-9irajbgz`; the preflight-only attempt is in `agents-cloud-io-retention-run-fmd2297t`.

This frozen disk/RAM gate includes expiring CLI/CP/node retention and bounded stable-owner helper accounting. It does not include the later helper-retirement foundation merged into the working feature branch or pending CP/node retirement integration. Those changes require their own integrated qualification. Neither the new run's start nor separate maintenance replaces the original failed 77-cycle result.
