# Cold-owner lifecycle — bounded installed acceptance

This increment follows merged PR #118 (`4342675`). It implements an ordinary restart and subsequent managed checkpoint lifecycle on the actual fresh cold owner after typed collection of the old source. Fresh run `service-split-0518cbd1461e` passed in 522.331501s with normal cleanup at product `6148a20`. Independent post-run cleanup and parent preservation passed. M5 and the full M0–M7 goal remain in progress.

The [contract](../checkpoint-cold-lifecycle.md) binds exact cold completion and source collection through a compact signed anchor. The helper independently resolves protected receipts and the collected graph. New generations and assignments retain the actual cold owner/profile; no fabricated warm predecessor or graceful-stop proof is introduced. Final checkpoint cleanup selects the current descendant graph rather than the retired original source.

## Source and validation checkpoints

- Shared contract `4ddd96c`: `go test -race ./internal/hostruntime -run '^TestCheckpointColdOrigin' -count=1` passed in 3.596s. Follow-up `62a743f` passed in 3.640s with actual JSON round-trip equality and changed-anchor refusal. The coordinator did not run vet for this isolated check; no such pass is inferred.
- Host/helper `e7f8e1fbbcdae00c7c96b23a8f10daecf45b28fe`: `go test -race ./internal/hostruntime ./internal/localhelper ./internal/serviceinstall -run 'ColdOrigin|Restart|CheckpointDiscovery|Suspend' -count=1` passed hostruntime 3.585s and localhelper 1.380s. Serviceinstall matched no tests and receives compile-only credit. Vet for those three packages passed. Linux test cross-compilation passed, but the Mac did not execute the new Linux root filesystem cases. Follow-up `83f930191030f89dca470be08db84568298d3dd9` verifies the origin before fleet alias/reservation and normalizes only cold-origin restart dispatch to the signed effective runtime shape. Its signed-helper regression passed in 1.406s; host/helper vet and Linux cross-build passed. Actual Linux at `83f9301` subsequently passed hostruntime 138.209s, localhelper 3.216s, executiongrant 1.090s, nodeclient 33.956s and serviceinstall 1.035s. All three new root cases executed and passed (20.21s, 6.25s and 0.11s). Existing opt-in actual-RAM and three VM-reset cases were skipped; no acceptance credit is assigned to them. All 1,208 source files, four binaries and the full guest candidate were verified. Test-only `52fd13e` then anchored synthetic restart time to the exact predecessor stop; its focused Linux rerun passed in 6.31s (package 7.327s), with all four binary pins unchanged and source equivalence showing only the Linux test changed. The initial full Linux run passed and is not a failed attempt.
- CP/API/UI/worker `737eadb`: actual disposable PostgreSQL lifecycle test passed in 5.68s (package 7.086s), covering denied viewer/missing/mixed/revoked authority, Start replay, two warm cycles and final cleanup. Native nodeclient/machines races passed in 1.597s/1.636s; vet and 42 UI tests passed. The final combined actual PostgreSQL regression passed all 19 top-level tests in 38.747s without skips.
- Harness `7511029` passed four new lifecycle, nine launch-recovery and six disposal Python tests. Follow-ups `08788a4` and `0d90ad9` added refused-Start zero-allocation and exact Start/Resume replay assertions; four focused lifecycle tests passed. The exact harness `0d90ad9860e99f2339cd3da4534a5c1900c045ee` was source-reviewed without blocking findings.

The shared/native JSON records explicitly transcribe observed output; they are not raw execution logs. Actual Linux execution and installed runtime evidence must be recorded separately.

## Corrected development failures

Initial PostgreSQL attempts exposed effective-profile comparison and pointer-identity equality bugs. Adding pointer-valued origins made decoded suspend/discovery receipts unequal despite identical contents. Shared `SuspendResult.ValidFor` now compares validated command hashes; CP replay and worker ACK checks use structural equality. JSON round-trip and mutation regressions exercise that boundary. The effective runtime shape comparison was corrected rather than weakening the expected shape.

Later negative-test attempts violated paired database-column constraints, and a final cleanup fixture omitted its stopped observation. Those were corrected fixture prerequisites, separate from the product bugs above. Their earlier logs remain retained by the executor; only the final passing test receives validation credit.

## Required installed acceptance

The isolated fixture must refuse Start before source collection without changing machine/owner state or allocating operations/incarnations. After source collection, Start must create exactly one new operation/assignment/generation and a new guest boot while preserving disk markers. Two subsequent Suspend/Resume cycles must preserve the new RAM counter process PID/start ticks/boot, advance its value and keep the guest clock inside independent host brackets. Source exits and held/released reservations are checked at their respective boundaries. Final typed cleanup must select the latest checkpoint, remove all owned payloads and release all holds.

Start replay exercises the server's idempotency response. Checkpoint CLI replay exercises its admission cache plus fresh CP terminal reads; it is not a lost-response injection. Direct cold-owner suspend has no installed acceptance claim here. Old-host-boot recovery, marker-only launch ambiguity, corrupted-RAM disk-only recovery, independent-host durability and broader lifecycle/fault coverage remain separate gates.

## First installed attempt — failed, retained for recovery

Run `service-split-22a47f7a31bc` remains **failed with cleanup false**. Original result SHA-256 is `a119c64665c694e9e54f7f82738122047752508a02630f6c9385449a8a79699b` (134,825 bytes); its error is `Cold descendant suspend failed`. Cold-owner Start and disk-marker verification passed, but the first descendant checkpoint remained in read-only discovery and never received a SuspendCommand. No two-cycle installed acceptance is inferred.

The node's strict completion ACK decoder omitted the server's `replayed` field on cold, disposal and launch-recovery envelopes. The durable cold journal consequently remained incomplete and blocked descendant discovery. Product fix `8fa44d02ea9656956cb26f61adc4ffadb4889cc9` adds that exact field without relaxing strict decoding or receipt equality. Actual HTTP-envelope tests cover initial and replayed responses, journal reopening, downstream discovery and compaction; native focused races passed in 16.324s and vet passed.

The helper's shutdown retained an honest current stopped receipt and services became inactive. Product-mediated maintenance used narrowly scoped pre-dispatch cancellation: only a discovery with no issued SuspendCommand may be retired, releasing its own checkpoint reservation while preserving machine resources and observed runtime. It must serialize with discovery completion and reject all later states. An authenticated cancellation proof must also allow the node to retire only its exact obsolete read-only journal so future discovery can progress. No database rewrite, fabricated stopped receipt or rewritten failed result is authorized or claimed.

Maintenance subsequently completed typed discovery cancellation and admitted ordinary Stop, but could not finish: the retained node certificate expired while offline (NotAfter 07:11:27; observed VM time 07:23). Node startup correctly refused that expired identity. The bounded maintenance attempt exited unsuccessfully, stopped its units/CP and restored its node override. The original failed result remains unchanged. A separately authorized administrator-mediated same-node certificate recovery capability is now being implemented; no expired-mTLS bypass, manual certificate forging, state replacement or database surgery is permitted. Installed lifecycle acceptance and final maintenance remain pending.

## Certificate recovery validation — pending installed use

The first actual PostgreSQL recovery selector failed because migration 0041 was not registered. Registration and a version-40 preservation test landed in `fb7326b`. The next actual run passed migration upgrade (2.952s) and HTTP tests (2.984s), but all three enrollment recovery tests failed at issuance with PostgreSQL `42P08` (inconsistent parameter typing for `$8`). SQL-only `e175304043eca627fe54c71016345b75c4102278` explicitly casts both lifetime uses to bigint; source review found no blocking issue in that delta. The actual enrollment rerun at `e175304` passed all three tests in 3.708s: expired same-node recovery (0.43s), concurrent redemption/admin revocation (0.42s), and expiry during signing (1.51s). Earlier failed attempts remain separate.

Source review also found ticket expiry could cross while signing. `ff773d9a2b9b2f9c6a57cbf7da86bf5a7a18d856` conditionally consumes only a still-unexpired, unconsumed ticket after signing, rolling back identity/readiness changes otherwise; its delayed-signer regression checks rollback. Exact source review cleared that correction. Offline client `b83dfe2a40538b0678b252a9326e945796182088` passed exact source review, including repeat-recovery archival without discarding unresolved pending state. Focused native races passed nodeclient 1.851s/userclient 2.077s; command packages receive compile-only credit, and four-package vet passed. These checks do not establish retained-fixture recovery or fresh lifecycle acceptance.

### Pinned Linux recovery validation

Frozen product `b83dfe2` passed actual Linux validation with all 1,222 source hashes verified. The nodeclient selector `CertificateRecovery|Checkpoint|CanceledDiscovery` passed in 29.180s and userclient in 1.051s; CLI packages compiled, vet passed, and the four focused Python groups passed (4/6/7/9 tests). These checks do not establish installed recovery.

Built binary SHA-256 pins:

- Control plane: `8e378fdbe133d4aac7cbd0d915271aea76e761006429ca39cfb4b1728771e41a`.
- Node/helper: `0654ee39356277550972d0860e271f0f3358e244db512a2f4c5540023d44f172`.
- vmctl: `fd6360c1ab8dab311ff9ae751788ed016decc926356dc7bfe45df7da1e6d1a2d`.

The full guest candidate remained unchanged. Maintenance executions are attempting explicit offline certificate recovery followed by normal typed Stop/Delete. Their final cleanup outcome is pending; the original failed lifecycle result and earlier unsuccessful maintenance remain distinct.

### Installed certificate recovery — cleanup still pending

Maintenance v2/v3/v4 refused configuration before identity mutation because the credential allowlist and protected host paths differed from the service bind layout. No identity recovery is credited to those attempts. V5 used a bounded transient process as UID 61002 with the same BindPaths; preparation, administrator ticket issuance and redemption succeeded, with returned redemption bindings exactly equal to preparation. Its input cleanup then stopped at a retained `.lock` file.

V6 independently checked the installed certificate against the pending replacement, key and CSR with the same NodeID, and checked current certificate validity through OpenSSL with a 300-second margin. It removed exact private inputs and resumed normal typed Stop/Delete. Final receipt and teardown results remain pending. Product source remains `b83dfe2`; these maintenance observations do not establish fresh cold-owner lifecycle acceptance or change the original failed result.

### Separate maintenance completed

Maintenance v6 passed typed Stop/Delete. Normal teardown completed at **07:45:41.813569 UTC**, with all machine and checkpoint reservations released before disposable-schema removal. Owned run/work/installation/account paths were removed and forwarding returned to zero. Independent inspection at **07:45:55 UTC** found no owned namespaces, with local storage active and old quarantine preserved. The original failed result SHA remains `a119c64665c694e9e54f7f82738122047752508a02630f6c9385449a8a79699b`.

Parent containers and firewall matched the prior snapshot. All previously running services remained running, but an unrelated `claude-sustained-34c378d3.service` appeared; exact service-inventory equality is **not** claimed. Curated [maintenance evidence](evidence/m5-cold-owner-lifecycle/failed-attempt-1-maintenance/index.json) includes selected typed receipts and nonsecret identity bindings, not credential files or unreviewed command logs. This completes recovery of the failed fixture; a fresh full lifecycle run remains required.

## Second installed attempt — functional lifecycle passed, final cleanup failed

Fresh run `service-split-dbe7bc90d4e0` completed both cold-owner warm checkpoint cycles, removed both owned payload sets and released all holds. Its overall result remains **failed with cleanup false**, SHA-256 `bdda2d21531aea0eed0af7a4e753378770ce5ab4cb896faf677b0152176def7d`, because final network recovery failed with `ENOENT`. The original result is preserved unchanged; functional subchecks do not imply normal teardown acceptance.

Investigation traced the shutdown verifier to selection of a checkpoint-stopped receipt for an ordinary cold predecessor after graph composition. The expected checkpoint-specific file was absent while the genuine ordinary `persistent` stopped receipt existed. A narrowly scoped receipt-selection correction and regressions are in progress. No fabricated receipt, metadata replacement or overall pass is claimed; source review and subsequent maintenance/fresh acceptance remain pending.

### Corrected shutdown verification and separate maintenance

Exact three-file fix `6148a2032aac6bd4a9046c82ec165fdf8881f5dc` passed source review. It selects checkpoint-stopped receipts only for validated resumed operations; ordinary composed predecessors retain their genuine ordinary stopped receipts. No missing-file fallback or weakened identity/interval/shutdown check was introduced.

Actual Linux passed hostruntime 19.977s (mixed provenance 18.11s, original collected case 0.81s, both-boot cases 0.01s), serviceinstall 1.048s, four-package vet and the 4/6/7/9 Python groups. All 1,222 source hashes and four binary pins were verified. Corrected vmctl then completed normal network recovery and separate teardown at **08:00:58.297554 UTC**, with all holds released before schema removal. The original failed `bdda2d…` result remains unchanged; [selected maintenance evidence](evidence/m5-cold-owner-lifecycle/failed-attempt-2-maintenance/index.json) preserves that distinction.

Independent guest inspection at **08:01:15 UTC** found cleanup complete, local storage active and old quarantine preserved. Parent containers, services and firewall exactly matched this run's pre-fresh baseline (distinct from the earlier maintenance interval with an added unrelated service). A fresh full lifecycle run at `6148a20` is now underway; terminal acceptance remains pending.

## Final fresh installed run

`service-split-0518cbd1461e` **passed with normal cleanup** in **522.331501s**, source `6148a20`, with all 1,222 source hashes and four binary hashes unchanged before/after. Original result SHA-256 is `bd15ec19efcf09efc105dfb26cae51b9dc6e666650c0f8ea5969a08b3270d806` (221,841 bytes), archived byte-for-byte with its origin record.

The run denied Start before source collection without allocation, then used the actual fresh cold owner for ordinary Start and two warm Suspend/Resume cycles. RAM process PID 635/start ticks 1247 and guest boot `2f3a1cf6-ffdf-44b7-babd-e3124e453978` persisted across both cycles; counters advanced and independent clock brackets passed. Disk markers and independent writable copies passed. All holds were released and both owner payload sets removed. Start server replay and checkpoint CLI admission-cache replay remain separately scoped; no live lost-response injection or corrupted-RAM recovery is claimed.

Independent inspection at **08:10:34.333524 UTC** verified actual run/work/installation paths and account absent, forwarding zero and no owned namespaces, with local storage active and old quarantine preserved. Parent containers, services and firewall exactly matched the final-run baseline. Owned local PostgreSQL and private DB files were removed; all eight original Docker container ID/name pairs remained unchanged. See the [complete evidence index](evidence/m5-cold-owner-lifecycle/index.json). The first two failed results and their successful separate maintenance remain unchanged. Final runtime evidence is distinct from earlier source validation and the original `b83dfe2` ACK/certificate-recovery build: `6148a20` additionally contains the reviewed shutdown provenance correction.
