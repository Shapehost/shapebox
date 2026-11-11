# Durable operation SSE verification — 11 November 2026

Actual [run operation-events-6b7f9d9b0e7b](evidence/m2-operation-events/result.json) passed in 62.658 seconds with verified cleanup and all 262 [source hashes](evidence/m2-operation-events/hashes.json) matching. This verifies the standalone authenticated control-plane TLS endpoint using synthetic transactional operation fixtures. It does not boot guests, prove runtime behavior or integrate UI/CLI consumers.

## Actual endpoint acceptance

The control-plane process restarted and replay resumed exactly at revisions 0, 1, 2. Terminal history closed at EOF; duplicate/cross-scope cursor checks passed and rollback remained invisible. A pending stream stayed open for 60.0 seconds with 10 heartbeats, proving the bounded SSE write handling works beyond the ordinary server timeout. Logout/revocation closed the stream. Outbox dispatcher state remained unchanged.

The [endpoint contract](../../internal/httpapi/operation_events.md) exposes only requested/transitioned lifecycle notifications. Machine-observation revisions are excluded. Audited same-operation row locks serialize the included chain through commit, and a single authenticated snapshot validates the bounded history. Frames contain immutable metadata, not raw outbox commands, artifact manifests or inferred status; consumers must refresh snapshots separately.

Limits remain 32 streams per handler, two per session, 64 retained events, 2 KiB frames and five-second query/write deadlines. Polling rechecks current authorization each second, heartbeat interval is five seconds and nonterminal stream lifetime is 60 seconds. Gaps fail closed. Revocation is enforced once observed, not claimed atomic with an in-flight network write.

## Tests and preservation

[Captured tests](evidence/m2-operation-events/tests.log) passed race suites: auth 11.178 s, HTTP 23.300 s and operations 12.508 s; vet passed. Both control-plane and vmctl builds passed, with binary hashes in the live receipt. Cleanup completed for the standalone test processes and synthetic fixture.

Direct comparison of [before](evidence/m2-operation-events/parent-before.json) and [after](evidence/m2-operation-events/parent-after.json) at 12:18:00→12:20:47 found `containers`, `services` and `firewall_sha256` identical. Earlier historical-baseline discrepancies remain separate; this interval does not imply their restoration.

Next correctness gate is safe qualification renewal with active fleet capacity. UI/CLI SSE consumers, guest terminal/files/desktop, broader profiles/two-host scheduling, retention and original M0/M1/M3–M7 acceptance remain open. Endpoint delivery alone does not close M2.
