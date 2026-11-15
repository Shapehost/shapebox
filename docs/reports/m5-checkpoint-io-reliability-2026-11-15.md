# Checkpoint I/O reliability — pending validation ledger

[PR #123](https://github.com/ccycv/agents-cloud/pull/123) is a draft. Historical checkpoint collection and the continuous workload harness are implemented, but installed acceptance is pending. The first three-cycle diagnostic passed its workload and typed artifact cleanup assertions, then failed forwarding teardown. Separate patched maintenance subsequently completed; the original diagnostic remains failed. **Continuous 100-cycle run `service-split-442922f5ee3c` remains IN_PROGRESS but was observed stalled during cycle 30 after 29 verified cycles. No terminal result or cleanup acceptance exists.** Full M5 remains IN_PROGRESS. See the [authority and qualification contract](../checkpoint-io-reliability.md).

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

## Continuous run: observed stall, no terminal result

Fresh run **`service-split-442922f5ee3c`** uses exact source **`96d523e6ef130e1476aca2097cf8544c651d2581`** and requested 100 consecutive cycles. Initial helper PID 8940 and node PID 8960 were observed active. The run reached **29 verified cycles** and was observed stalled during cycle 30. It remains unqualified; neither cycle 30 completion nor a terminal result or normal cleanup is claimed.

Managed-loop monitor snapshots at **11:57:55.940003 UTC** and **12:04:01.374090 UTC** reported `stage: resume_30`, `cycles: 29`, `completed: false`. The separate workload progress inspected at **12:09:48.844689 UTC** reported `progress_stage: suspend_30`, also with 29 verified cycles. These are different progress layers: neither label alone establishes the exact control-plane transition or an additional completed cycle.

The latter read-only kernel observation found harness PID **8777** waiting in `do_wait`. CLI process leader **14542** was a zombie, while its remaining thread **14544** was still in state **D**, waiting in `kvm_async_pf_task_wait_schedule`; its stack included `__kvm_handle_async_pf` and `exc_page_fault`. A zombie leader does not establish that the whole process has exited. The observation records `terminal_result_exists: false`. This establishes the observed kernel wait, not its root cause. No restart, signal, cleanup or recovery was performed by this observation.

The monitor also captured one acknowledged node certificate rotation: creation at **11:56:21.329693 UTC**, acknowledgment at **11:56:21.343346 UTC**, with the old certificate retired and the replacement active. Four qualifications had been accepted; the fourth was accepted at **11:55:18.660419 UTC** and valid until **12:10:18.660419 UTC**. These are renewal observations within the unfinished run, not evidence of successful 100-cycle completion or a guarantee of later certificate/qualification state. The last monitor recorded 68,040,704,000 free bytes.

Acceptance still requires all 100 cycle assertions, final normal cleanup, source/binary verification and independent preservation checks. The earlier failed three-cycle diagnostic remains unchanged and is not converted to a pass.

## Remaining evidence boundaries

The workload uses the isolated lab's no-NIC profile. Its fsynced root/data prefixes and process continuity are disk regression evidence; it does not qualify sustained tenant-network traffic, arbitrary application consistency, physical power loss, independent-host/off-host durability, Android cycles or the complete M0–M7 plan. Existing quarantine evidence and unrelated applications remain outside this operation's cleanup authority.

The three-cycle diagnostic itself did not qualify renewal intervals. The unfinished continuous run separately records the certificate rotation and four accepted qualifications above. Those observations do not close the reliability gate.

Byte-exact diagnostic, validation and separate maintenance evidence is indexed in [the evidence manifest](evidence/m5-checkpoint-io-reliability/index.json). The index now also includes a byte-preserved kernel-stall observation and the last three monitor records available when this update was prepared. They are observations, not a terminal acceptance receipt.
