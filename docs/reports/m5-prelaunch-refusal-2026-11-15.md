# Checkpoint pre-launch refusal and abort qualification

Status: **source integration in progress; no installed acceptance**. The [contract](../checkpoint-prelaunch-refusal.md) defines a signed read-only compatibility diagnosis, explicit durable abort of the exact unclaimed attempt, compute release only on its exact receipt, and separately authorized typed deletion of the preserved suspended source. Failed generation/current operation remain unchanged. Explicit cold-boot recovery with process-loss disclosure remains a required subsequent capability.

## Source evidence

Shared DTO/grants `3b1d4a15ef854dbf599ecd4c497ab776b26a3de1` passed focused native race tests (hostruntime 1.942s, executiongrant 1.458s) and vet. Coverage includes historical diagnosis under fresh abort authority, domain-separated fence hashes, source-exit/revision/host/boot binding, physical-source cleanup identity and legacy nil-proof wire preservation. The first actual PostgreSQL draft selector passed two tests in 2.909s; this is partial CP validation, not a final integration or runtime pass. CP/helper/node final review and actual Linux validation remain pending.

Root harness `1d0fc37` passed five new Python tests and nine managed-checkpoint tests. Follow-up `de19c586be7debc472a154585b6df1c58d51c38a` adds exact owned drop-in identity/content checks before removal and an explicit `stale_valid_grant_injected=false` evidence field. Exact source review found no remaining harness blocker. Unexpected override drift is retained for inspection rather than removed.

## Planned installed proof and limits

A bounded transient unit probe verified a helper-only private `/proc/cpuinfo` view with four changed microcode rows while the global microcode view remained unchanged. This is synthetic compatibility input, not an actual hardware upgrade. The installed fixture will suspend an authenticated checkpoint and normally delete the peer before helper/node restart under that view. It must verify no resume claim/launch, unchanged artifacts/ownership, visible refusal and retained holds before explicit abort; then compute release with checkpoint/storage retained, persistent ordinary-action denial after restoring the real CPU view, and normal typed collection/reservation release and fixture teardown.

The installed fixture does not inject a previously issued still-valid Resume grant after fencing. Source tests must establish that race; a future live fault gate remains separate. No warm retry, cold fallback, corrupt-artifact disposal, old-boot adoption, independent-host durability or full M5 completion is claimed. The older quarantine remains untouched.

Pre-freeze helper review found that a mismatched historical source-exit receipt could be rejected only after writing the abort intent. The exact comparison must precede all fence writes, with a no-mutation regression. This finding remains open until the corrected source is reviewed; no installed run has started.
