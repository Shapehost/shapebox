# Same-boot dead resumed-runtime recovery

Status: **bounded current-v5 same-boot product recovery accepted** in run `service-split-9d4433398230` at source `2da0daf`, 413.108056s with normal cleanup. The [report](reports/m5-dead-resume-recovery-2026-11-15.md) records actual helper/node replacement, signed read-only classification, retained holds and explicit normal typed deletion. M5-03 and full M5 remain in progress for pre-launch refusal, corrupt/incompatible recovery and broader boundaries.

## Current product contract and acceptance

The CP issues a persisted, single-use challenge bound to the complete accepted current-v5 `ResumeResult`. `CheckpointRecoveryProbe` has a strict issued-at/expiry window of at most 30 seconds and a domain-separated hash. The dedicated `linux_checkpoint_recovery_probe` grant authorizes read-only observation only. `CheckpointRecoveryProbeResult` echoes that request and binds the protected prepared/launched record hashes, observation time and classification `dead_resume_recovery_required`.

The helper independently validates the complete protected graph, exact current runtime and same host boot under its lifecycle lock. It must prove the original process incarnation is gone without touching a successor that reused its PID. The probe cannot drain resources, publish exit evidence, adopt a runtime or launch anything. CP acceptance must recheck the current assignment/generation/operation and accepted resume receipt, retain all holds, fence subsequent ordinary observations, and refuse ordinary Start/Stop/Suspend/Resume. Explicit checkpoint-delete uses separately signed cleanup authority and revalidates the graph; only its exact final receipt releases reservations.

The accepted installed fixture completed two warm resumes, verified the peer, then normally stopped and deleted that peer before killing the exact owned helper through a pidfd. A bounded transient systemd probe established that the installed `Requires`/`After` dependency restarts the node as well as the helper. Acceptance therefore requires exact installed unit/binary identities, one helper restart, replacement-node durable journal continuity, unchanged machine incarnation, `recovery_required`, retained holds and no fabricated graceful-stop or pre-cleanup exit receipt. It does not claim a running peer or unchanged node PID survives helper loss. Normal typed deletion, physical collection, reservation release and ownership-aware fixture teardown all passed in this bounded run.

The read-only probe opens the existing protected network ownership lock; it never creates missing infrastructure. The installed fixture first completes ordinary restricted qualification, which establishes that lock. A standalone no-NIC runtime without that prior lock fails held in this initial implementation.

The acceptance fixture has no unresolved file transfers. This slice does not invent release authority for outstanding transfer holds. Old-boot recovery, unresolved graceful-shutdown intents, live process identities and ambiguous or corrupt ownership remain refused. The older quarantined fixture remains untouched.

Focused source validation: `go test -race ./internal/hostruntime ./internal/executiongrant -run 'TestCheckpointRecoveryProbeIdentityAndWindow|TestCheckpointGrantsFenceOperationScopeIdentityAndExpiry' -count=1` passed (1.788s and 1.456s); `go vet ./internal/executiongrant ./internal/hostruntime` passed. These are source tests, not installed recovery evidence.

## Historical signed-maintenance contract

The following contract and ledger describe the earlier PR110 maintenance increment and its checkpoints in time. PR109/110 and the subsequent fresh ACK acceptance have since completed; references below to draft or pending status are historical.

## Trigger and authority

A resumed VMM can exit while its checkpoint ownership still says `resume_running`, without a durable `resume-exited` receipt. Mere PID absence is insufficient to release that ownership. Recovery must use the normal dedicated signed `CleanupCheckpoint` authority, bound to the current node/generation, machine, start operation and command hash, disk owner, profile and complete sorted checkpoint pin set.

Before changing ownership, validate that command against the entire durable graph. All suspend and resume intents must have matching typed results. Unknown entries, missing results, foreign pins or inconsistent ancestry remain held. Read-only lookup must not manufacture an exit or perform cleanup. The implementation must hold the manager/workspace lifecycle lock and refuse a live attached manager session.

## Required proof before mutation

- The runtime belongs to the current host boot. A boot change or unavailable boot identity is refused; the older quarantined fixture remains outside this contract.
- Exact durable ownership binds the resumed operation/hash, process identity (PID plus start ticks), executable and owned runtime resources. If the current process has the same PID and start ticks, recovery refuses regardless of executable identity. Different current start ticks prove that the original incarnation is gone; recovery must never signal or touch the unrelated successor using that PID.
- Every resource selected for cleanup matches protected ownership evidence. Symlinks, replacement inodes, unexpected contents, foreign cgroups/namespaces or ambiguous process ownership fail closed.
- The complete graph and signed cleanup command remain consistent throughout the serialized operation. Cancellation or a failed proof must retain recoverable evidence and capacity holds.

The implementation should reuse existing exact-resource recovery validators rather than broad directory removal or a special bypass of ownership checks. Tests must establish the actual checks implemented before this contract can be marked qualified.

## Durable outcome

After proving the exact resumed process has exited, persist an immutable exit proof bound to its original runtime identity, then reconcile the ownership journal. This is crash/dead-process recovery evidence: **it is not a graceful-stop receipt and must not claim guest shutdown acknowledgement**. Retries must accept only the same immutable evidence; interrupted recovery must remain replayable without launching a successor or releasing uncollected storage.

Only after the graph is inactive may existing checkpoint cleanup retire and physically collect artifacts/private backing, then publish its typed final cleanup receipt. CP reservations remain held until the normal exact cleanup completion is accepted. Network teardown still requires `VerifyCollectedCheckpointHistory` and normal ownership-aware network recovery; a recovery exit receipt alone is insufficient.

## Acceptance required

1. Source tests for wrong boot, the same live PID/start-tick identity, PID reuse with different start ticks and untouched successor, foreign resource identity, missing/changed graph evidence, wrong command/pins and cancellation.
2. Durable interruption/replay tests around exit-proof publication, ownership update and subsequent collection; no duplicate exit, launch or premature release.
3. Actual Linux validation of exact resource checks, including process and filesystem identity—not only mocked callbacks.
4. For the retained same-boot lab failure: record original failed outcome, exact signed cleanup request, actual dead-process proof, typed final cleanup, physical absence, normal network recovery and final scoped teardown. Record this as separate maintenance; never replace the failed ACK-run result.
5. A new clean ACK-loss/node-crash acceptance run remains required after recovery. No successful injected fault is inferred from repairing the old fixture.

An interrupted graceful Stop with an unresolved `persistent-shutdown` intent remains unsupported and refused. This dead-resume path must not synthesize graceful shutdown evidence or treat that intent as completed.

At that historical checkpoint these broader gates were open. Bounded idle/wake and active-I/O acceptance have since passed; old-boot recovery, the unexplained prior VM hang, broader failure boundaries and full M5/M0–M7 remain open. The local object store is a separately verified loopback prerequisite, not off-host durability.

## Validation ledger

[PR110](https://github.com/Shapehost/shapebox/pull/110) is a draft stacked on PR109. Source `19d942` received exact-source review with no blocking findings; this is not runtime qualification. Linux delivery verified 1064 source hashes. Actual checkpoint race tests passed in 15.941s and localhelper tests passed in 7.033s.

The full Linux hostruntime run failed after 29.271s: three new recovery fixture cases lacked required protected artifacts, and three existing cases selected a fixture parent through HOME in the HOME-less execution environment. These failed cases remain evidence; fixture corrections are in progress without weakening production ownership checks. No binary build or maintenance execution followed this failed preflight. At that checkpoint corrected Linux validation and maintenance were pending; their later results follow. Fresh ACK-fault acceptance remains pending.

Corrected source `5972c74` subsequently passed actual Linux validation with all 1064 source hashes verified: full race suites hostruntime **38.241s**, checkpoint **15.511s**, and localhelper **7.011s**; vet passed with no output. All 29 Python checks passed in **0.108s**, and all five binaries built. The node/helper SHA256 is `229985ca6dc823e131f79339c983d4ff06ef8582f76d4b0af275d8aba5d3baad`; exact build/source provenance is retained in the owned `vertical-build.log`. Exact-source review found no blockers. The earlier failed preflight remains separate evidence.

Root is preparing a scoped helper drop-in for maintenance of the retained fixture. Maintenance had not executed at that checkpoint; passing source tests and producing binaries do not establish recovery of the retained ownership or successful normal teardown. PR110 was held draft pending that evidence.

## Retained-fixture maintenance attempts

A runtime-only drop-in for the exact owned helper started corrected helper PID 6216 while the node remained inactive. Maintenance attempt 1 immediately refused without publishing a recovery intent or receipt. Diagnostic-driver attempt 2 reached cleanup and reported `helper_rejected`; it also produced no cleanup proof or ownership release.

Read-only diagnosis identified an overly restrictive GID-0 pin check: the retained memory/state files were UID 0, GID 61002, mode 0444, single-link and exact-size, consistent with the supported root helper running with Group 61002. A product correction and nonzero-GID regression were then prepared; their result appears below. Both attempts remain failed; no collection, exit reconciliation or released-hold success is inferred from the diagnosis or helper startup.

## Qualified same-boot maintenance outcome

Source `a5a395a94ff1d0344c621e6d415acea15f3819aa` corrected the supported nonzero helper-group pin check. Actual Linux focused race tests passed in **6.912s**, including real UID 0/GID 61002 artifact ownership; vet and all five binary builds passed. The earlier failed tests and two refused maintenance attempts remain separately archived.

Maintenance attempt 3 succeeded through normal signed helper cleanup at `2026-11-14T22:48:08.27223979Z`, operation `df2b97390e85b291ccde0ca59d41f226`. Exact replay returned the same typed receipt, with artifacts/disks removed. Strict collected-history verification then accepted both source and resumed operation histories. No `persistent-shutdown` directory existed; the first private verifier incorrectly required that optional family unconditionally, and corrected v3 used the normal walker's presence predicate. That driver failure is preserved; no graceful shutdown proof was manufactured.

Normal new `shapebox node network-recover` returned `owned_same_boot_forwarding` / `rolled_back`. The first finalizer attempted recovery again and was refused by the deliberate rollback tombstone; the corrected finalizer verified that exact tombstone and all saved baseline sysctls instead of rolling back twice. A subsequent private Python variable-shadowing error removed one qualification receipt before global teardown. The error was caught, the exact private archived receipt was restored, and finalization continued. These are retained maintenance-driver failures, not successful original-run cleanup.

Final guarded maintenance removed the owned runtime, work, global service paths, account, disposable schema and runtime override; forwarding was 0 and maintenance cleanup was true. Current parent containers/services/firewall exactly matched the checkpoint-ACK baseline. The older quarantined `7b59a63f0d71` fixture remained intact and the separately verified local object store remained active. **This is separate same-boot maintenance acceptance, not successful ACK-fault acceptance or normal CP reservation-release proof: the failed run's disposable schema was retired.** A fresh PR109 ACK run is still required.

Safe receipts, exact ownership/exit/cleanup metadata, validation logs, failed driver logs and source-file hash inventories are in [the evidence archive](reports/evidence/m5-checkpoint-dead-resume/README.md). Private configs, keys, command scripts and complete runtime trees are excluded. PR110 can proceed to final exact-head review for this narrow recovery capability; wider M5 gates remain open.
