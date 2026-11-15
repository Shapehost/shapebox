# Cold-owner lifecycle — validation in progress

This increment follows merged PR #118 (`4342675`). It implements an ordinary restart and subsequent managed checkpoint lifecycle on the actual fresh cold owner after typed collection of the old source. Installed acceptance remains pending; M5 and the full M0–M7 goal remain in progress.

The [contract](../checkpoint-cold-lifecycle.md) binds exact cold completion and source collection through a compact signed anchor. The helper independently resolves protected receipts and the collected graph. New generations and assignments retain the actual cold owner/profile; no fabricated warm predecessor or graceful-stop proof is introduced. Final checkpoint cleanup selects the current descendant graph rather than the retired original source.

## Source and validation checkpoints

- Shared contract `4ddd96c`: `go test -race ./internal/hostruntime -run '^TestCheckpointColdOrigin' -count=1` passed in 3.596s. Follow-up `62a743f` passed in 3.640s with actual JSON round-trip equality and changed-anchor refusal. The coordinator did not run vet for this isolated check; no such pass is inferred.
- Host/helper `e7f8e1fbbcdae00c7c96b23a8f10daecf45b28fe`: `go test -race ./internal/hostruntime ./internal/localhelper ./internal/serviceinstall -run 'ColdOrigin|Restart|CheckpointDiscovery|Suspend' -count=1` passed hostruntime 3.585s and localhelper 1.380s. Serviceinstall matched no tests and receives compile-only credit. Vet for those three packages passed. Linux test cross-compilation passed, but the Mac did not execute the new Linux root filesystem cases. Follow-up `83f930191030f89dca470be08db84568298d3dd9` verifies the origin before fleet alias/reservation and normalizes only cold-origin restart dispatch to the signed effective runtime shape. Its signed-helper regression passed in 1.406s; host/helper vet and Linux cross-build passed. Actual Linux root execution remains pending.
- CP/API/UI/worker `737eadb`: actual disposable PostgreSQL lifecycle test passed in 5.68s (package 7.086s), covering denied viewer/missing/mixed/revoked authority, Start replay, two warm cycles and final cleanup. Native nodeclient/machines races passed in 1.597s/1.636s; vet and 42 UI tests passed. The final combined actual PostgreSQL regression passed all 19 top-level tests in 38.747s without skips.
- Harness `7511029` passed four new lifecycle, nine launch-recovery and six disposal Python tests. Follow-ups `08788a4` and `0d90ad9` added refused-Start zero-allocation and exact Start/Resume replay assertions; four focused lifecycle tests passed. The exact harness `0d90ad9860e99f2339cd3da4534a5c1900c045ee` was source-reviewed without blocking findings.

The shared/native JSON records explicitly transcribe observed output; they are not raw execution logs. Actual Linux execution and installed runtime evidence must be recorded separately.

## Corrected development failures

Initial PostgreSQL attempts exposed effective-profile comparison and pointer-identity equality bugs. Adding pointer-valued origins made decoded suspend/discovery receipts unequal despite identical contents. Shared `SuspendResult.ValidFor` now compares validated command hashes; CP replay and worker ACK checks use structural equality. JSON round-trip and mutation regressions exercise that boundary. The effective runtime shape comparison was corrected rather than weakening the expected shape.

Later negative-test attempts violated paired database-column constraints, and a final cleanup fixture omitted its stopped observation. Those were corrected fixture prerequisites, separate from the product bugs above. Their earlier logs remain retained by the executor; only the final passing test receives validation credit.

## Required installed acceptance

The isolated fixture must refuse Start before source collection without changing machine/owner state or allocating operations/incarnations. After source collection, Start must create exactly one new operation/assignment/generation and a new guest boot while preserving disk markers. Two subsequent Suspend/Resume cycles must preserve the new RAM counter process PID/start ticks/boot, advance its value and keep the guest clock inside independent host brackets. Source exits and held/released reservations are checked at their respective boundaries. Final typed cleanup must select the latest checkpoint, remove all owned payloads and release all holds.

Start replay exercises the server's idempotency response. Checkpoint CLI replay exercises its admission cache plus fresh CP terminal reads; it is not a lost-response injection. Direct cold-owner suspend has no installed acceptance claim here. Old-host-boot recovery, marker-only launch ambiguity, corrupted-RAM disk-only recovery, independent-host durability and broader lifecycle/fault coverage remain separate gates.
