# Explicit qualification retirement and durable history

Final installed-service run `service-split-5505895f4a3a` passed with verified cleanup in the isolated Ubuntu lab. Recovery retrieved lost helper/acceptance replies, preserved their exact historical evidence, retired the old challenge, blocked late acceptance and allowed a separate fresh qualification with a different request key and operation ID. This is explicit recovery of completed or never-started attempts, not adoption or deletion of uncertain runtimes.

## Server contract

Migration 8 records paired immutable retirement time/key and excludes retired evidence from effective readiness. Both endpoints require the current node's verified client certificate; browser credentials are rejected.

- `POST /v1/nodes/qualification/status` with `{key}` returns `found`, original `challenge`, optional original `accepted`, and optional `retired_at`/`retirement_key`. Historical status does not require fresh heartbeat or matching current generation. It does not renew acceptance validity or grant Ready.
- `POST /v1/nodes/qualification/retire` with `{key, retirement_key, challenge_id, epoch, generation_sha256}` compares the exact historical identity under node/row locks. The same retirement key replays unchanged; conflicting identity or retirement key is rejected. Retirement clears current node qualification only if it points at this challenge. A retired challenge cannot be reissued or accepted, even by replay.

Node revocation/certificate authentication still apply. Status for another node cannot disclose history. Unknown request keys remain unresolved; no absence tombstone is manufactured. Retirement and acceptance serialize through the same identity lock, preventing late acceptance from reviving readiness.

## Client command and persistence

```sh
node-agent qualification-recover --config FILE
```

Run with the existing protected configuration and service identity while the daemon is stopped. The existing state-directory process lock and client mutex serialize recovery with normal activity. The command persists a fresh retirement key before contacting the control plane, resolves the exact challenge, and uses read-only helper lookup if a started operation lacks a local receipt. Missing, unfinished, malformed or cleanup-uncertain helper evidence blocks advancement. Recovery never launches a microVM.

For a completed receipt, the client retains original acceptance metadata, retires the exact challenge and writes an immutable record under `STATE/qualification-history/ORIGINAL_KEY.json`. The record includes the old progress, receipt, accepted result and retirement acknowledgement. Exclusive creation, owner/mode checks, bounded reads, file sync and directory sync precede clearing active progress. Identical archive replay is safe; conflicting or partially written history is retained and blocks advancement. A lost retirement reply is resolved through status using the same durable key.

Normal generation changes and accepted-result renewal now archive old progress before replacement as well. Failed progress publication restores the in-memory pointer to the retained attempt. Recovery intent is saved again before remote mutation so a retry after a failed save cannot use an undurable retirement key. History is capped at 1024 records with no automatic deletion; retention/export is still required before sustained use reaches that limit.

The installed-service lab invokes recovery as a temporary oneshot command with the original node unit's UID, credentials and sandbox, then restores the exact unit in a finally block. It does not copy credentials or run a root client. Fresh automatic qualification is started only after recovery has completed.

## Validation

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/enrollment ./internal/nodeclient ./internal/httpapi ./migrations ./cmd/node-agent
go vet -tags=integration ./internal/enrollment ./internal/nodeclient ./internal/httpapi ./migrations ./cmd/node-agent
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification --readiness-policy --journal-inspection --qualification-recovery
```

Focused Go 1.27.3/real-PostgreSQL race tests passed: enrollment 13.458 seconds, HTTP 3.102, migrations 8.221 and command 1.011. After final client persistence fixes, the affected nodeclient race suite passed in 1.628 seconds and vet passed. Tests cover expired historical status, original acceptance metadata, cross-node/revoked denial, retirement conflicts/replay, concurrent acceptance/retirement, migration preservation, lost retirement response/reopen, crash after archive before clear, absent helper receipt, archive collision/partial records and publication failure retaining active progress. Python syntax and diff checks passed.

The [final live evidence](evidence/m1-qualification-recovery/service-split-5505895f4a3a.json) includes the old archive, immutable server retirement, late acceptance denial, fresh qualification and cleanup. [162 source/module/SQL/harness hashes](evidence/m1-qualification-recovery/tested-source-sha256.json) match the tested files. The [earlier passing run](evidence/m1-qualification-recovery/service-split-548f406b16c9.json) is retained before final save-retry fixes and is not treated as final-source verification.

## Preservation and remaining work

The [read-only parent observation](evidence/m1-qualification-recovery/parent-observation.json) preserves eight container ID/name pairs and normalized firewall rules. The existing rtkit discrepancy remains: 54/55 baseline services running, with uuidd additionally running. Cause remains unknown; no parent service was changed.

Started attempts with absent helper records still require an authoritative absence/fencing mechanism before they can be retired locally. Unfinished runtime reconciliation, history retention/export, scheduler capacity admission, signed packaging and the original independent-host/off-host/Android-cycle/active-I/O gates remain open. Full M0–M7 completion is not claimed.
