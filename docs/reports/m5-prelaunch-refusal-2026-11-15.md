# Checkpoint pre-launch refusal and abort qualification

Status: **source integration in progress; no installed acceptance**. The [contract](../checkpoint-prelaunch-refusal.md) defines a signed read-only compatibility diagnosis, explicit durable abort of the exact unclaimed attempt, compute release only on its exact receipt, and separately authorized typed deletion of the preserved suspended source. Failed generation/current operation remain unchanged. Explicit cold-boot recovery with process-loss disclosure remains a required subsequent capability.

## Source evidence

Shared DTO/grants `3b1d4a15ef854dbf599ecd4c497ab776b26a3de1` passed focused native race tests (hostruntime 1.942s, executiongrant 1.458s) and vet. Coverage includes historical diagnosis under fresh abort authority, domain-separated fence hashes, source-exit/revision/host/boot binding, physical-source cleanup identity and legacy nil-proof wire preservation. The first actual PostgreSQL draft selector passed two tests in 2.909s. At CP revision `e00a38b1bb6395000fad5be80b3aa09d124c88c9`, the expanded actual PostgreSQL run passed 21 machine tests in 13.397s (six managed checkpoint, two prelaunch, four recovery and nine idle tests) and two migration upgrade tests in 2.539s, without failures or skips. Exact node revision `519ce3d8a0a0b7182574b44192cf5a29eb591b3a` passed final source review. Actual Linux validation subsequently passed at `7dc11b0`, which contains that node revision and differs only in report text. These results are not installed runtime acceptance.

Root harness `1d0fc37` passed five new Python tests and nine managed-checkpoint tests. Follow-up `de19c586be7debc472a154585b6df1c58d51c38a` adds exact owned drop-in identity/content checks before removal and an explicit `stale_valid_grant_injected=false` evidence field. Exact source review found no remaining harness blocker. Unexpected override drift is retained for inspection rather than removed.

## Planned installed proof and limits

A bounded transient unit probe verified a helper-only private `/proc/cpuinfo` view with four changed microcode rows while the global microcode view remained unchanged. This is synthetic compatibility input, not an actual hardware upgrade. The installed fixture will suspend an authenticated checkpoint and normally delete the peer before helper/node restart under that view. It must verify no resume claim/launch, unchanged artifacts/ownership, visible refusal and retained holds before explicit abort; then compute release with checkpoint/storage retained, persistent ordinary-action denial after restoring the real CPU view, and normal typed collection/reservation release and fixture teardown.

The installed fixture does not inject a previously issued still-valid Resume grant after fencing. Source tests must establish that race; a future live fault gate remains separate. No warm retry, cold fallback, corrupt-artifact disposal, old-boot adoption, independent-host durability or full M5 completion is claimed. The older quarantine remains untouched.

Pre-freeze helper review found that a mismatched historical source-exit receipt could be rejected only after writing the abort intent. The corrected source compares the actual source-exit receipt and ownership revision before any fence write. Review confirmed this ordering and a changed-source regression that requires the full workspace tree to remain unchanged. The durable-fence test verifies a still-valid signed resume grant before exercising the production fence function; this is source-level coverage, not installed stale-grant injection. No installed run has started.

Read-only refusal-observation ACK loss is not durably replayed by the node: if CP committed the classification before the reply was lost, a later probe request may return 409 while CP retains the classification and all holds. Abort mutation receipt replay is a separate durable path. Full fault acceptance must retain this distinction.

## Actual Linux preflight and installed run

At `7dc11b0`, all 1,138 delivered source files were verified, four binaries were built and pinned, and the existing guest candidate was verified unchanged. The Linux race run passed hostruntime in 18.269s, localhelper in 1.397s, executiongrant in 1.066s, nodeclient in 22.361s and serviceinstall in 1.034s. Root-only manager cases actually executed: durable abort/replay (1.12s), refusal negatives (3.03s), read-only probe (0.90s), and collected-abort drain with valid, missing-fence and reintroduced-launch cases (0.61s). Python suites passed five tests in 0.017s and nine in 0.083s.

The broad Go selector also selected existing opt-in RAM, VM-reset and publication-crash tests that skipped; this run does not qualify those scenarios. The executor retained the full log at `vertical-build.log` in its private qualification state directory.

Installed run `service-split-ecdea2471286` has started once and remains active. No terminal runtime result, normal cleanup result or final parent-preservation result is available yet.
