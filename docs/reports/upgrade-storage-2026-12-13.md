# Upgrade history and restore verification · 13 December 2026

[Migration 0099](../../migrations/0099_node_service_upgrades.sql) adds
installation heads, immutable issuance records and outcomes.
[Migration 0100](../../migrations/0100_node_upgrade_unresolved.sql) indexes
unresolved outcomes. Tests used disposable PostgreSQL databases on macOS,
synthetic records and grants signed with disposable keys.
No installed database was changed. INS-01 and CKP-09 remain open.

## Candidate identity

At `0b4837966` the [release verifier](../../scripts/lab/release_n_migrations.py)
passed all 20 tests. The 100-entry source list had SHA-256
`d5000b8e81c93612168dc9c39dcffea4b7ef88b1c4189fa2381050ba0899a86e`.
The recovery CLI reported zero applied and 100 pending before migration,
then 100 applied and zero pending. Both reports passed verification and
all 100 ledger entries matched. The earlier restore below used schema 99.

At `49960a309` the 20 tests passed with the 99-entry list. Its SHA-256 was
`6a28ba94400a0435ca754f51fb806edc34b182f7d45259de1dcc81af9dc5df63`.
The actual recovery CLI reported zero applied before migration, then 99
applied and zero pending. Both reports and all ledger rows matched the
list digest. This local consistency check grants no release approval.
Keep the [98-entry result](local-storage-recovery-2026-12-13.md#managed-roles-and-migrations)
for its original build. Use the matching recovery release for older backups
before upgrading.

## Results

| Revision | Observation |
|---|---|
| `5178616d4` | All 91 control-plane recovery tests passed. The first migration suite failed because three new tables lacked a reboot fence classification. |
| `49960a309` | Schema 98 to 99, [append and outcome checks](../../migrations/node_upgrade_history_integration_test.go) and runtime privilege reconciliation each passed three times. Incomplete appends failed at commit. A voided completion retained its receipt. |
| `9ac1c81a6` | All 98 migration tests passed after classifying the new tables as node installation history. They contain no machine lineage, restart authority or reservation release. |
| `9919ab47c` | The [role-separated restore](../../internal/cprecovery/role_split_restore_integration_test.go) retained a voided completion, exact binary envelope and receipt. The restored node was revoked. The restored runtime could neither rewrite issuance nor delete heads or outcomes. |
| `a86f20431` | All ten selected upgrade tests passed three times. These covered the [history reader](../../internal/machines/upgrade_history.go), policy contention, maintenance and scratch-schema retries. The separate administrator guard needed a read-only classification for the lock helper. Its focused rerun passed at `65be3e0d2`. |
| `4ff8b26d1` | [Heartbeat invalidation](../../internal/enrollment/upgrade_heartbeat_integration_test.go) passed three times with changed and omitted generations. |
| `72e4c3ea1` | Fifteen upgrade tests passed three times, including [cordon exit and mixed histories](../../internal/machines/upgrade_invalidation_integration_test.go), [placement](../../internal/machines/upgrade_placement_integration_test.go) and [expiry](../../internal/machines/upgrade_expiry_integration_test.go). A locked node was skipped and a busy audit head rolled back the pass. The next three passes recorded 64, one and zero expiries in deadline and grant ID order. |
| `0b4837966` | All 100 migration tests passed, including [schema 99 to 100](../../migrations/node_service_upgrades_integration_test.go). PostgreSQL reported a valid, ready, live nonunique index with the expected keys and partial predicate. See the [separate plan comparison](upgrade-expiry-plan-2026-12-13.md). |
| `102d05460` | The [schema lock test](../../migrations/upgrade_schema_integration_test.go) passed three times. |
| `cf99a161c` | Nineteen upgrade tests passed three times, including [atomic append](../../internal/machines/upgrade_append_integration_test.go) and [original response replay](../../internal/machines/upgrade_retry_integration_test.go). |
| `c9335d13a` | The [composed issuer](../../internal/machines/upgrade_issue_integration_test.go) and [signed history projection](../../internal/machines/upgrade_history_wire_integration_test.go) each passed three times. |

The composed test refused a non-administrator, a stale schema and a stale
issuer checkpoint. A busy audit head yielded no envelope. Two simultaneous
matching requests returned identical signed bytes with one audit event.
A simulated independent refresh supplied the winner's checkpoint. A retry
without the archive returned the same bytes and a changed lifetime failed.
The projection test compared canonical rows for minimal and complete signed
payloads, with issue times one microsecond apart.

These PostgreSQL runs used the race detector without skips. Independent
[authorization separation tests](../design/upgrade-domain-verification.md)
used disposable keys. The [witness verifier](../design/upgrade-issuer.md)
requires an independent trust pin and retained prior checkpoint.

## First issuance and delayed audit checks

All 23 selected PostgreSQL tests passed three times with the race detector
at `4a4a87b02`, without skips. This includes the following corrections.

- `bcfb74dea` registered a missing head atomically. Review found a
  pre-provisioned empty head could still bypass the independent check.
  `70f9a56a7` requires the same evidence in both cases. Both reject absent,
  canceled and mismatched proofs. An audit failure leaves no new head.
- A one-second grant expired while waiting for the audit lock and still
  returned bytes. At `af851aabf` the [delayed lock test](../../internal/machines/upgrade_append_window_integration_test.go)
  confirmed rollback when the final audit update falls outside the grant
  window. This does not guarantee validity at delivery.
- `d5852dc9f` handles a winner that commits during the other caller's
  [genesis review](../../internal/machines/upgrade_genesis_race_integration_test.go).
  An independently refreshed checkpoint allows one lookup. Matching retries
  recover the same bytes. Changed keys and lifetimes refuse. Each case
  leaves one event.

The separate [restore check](../../internal/machines/upgrade_reconcile.go)
at `fffd03266` compared one installation with independently supplied pins in
a read-only repeatable-read transaction. The unit and PostgreSQL fixtures
passed three times under the race detector. The test used the expiry
worker and simulated void and report rows. It cannot establish complete
inventory or authenticate a live source.

## Remaining limits

Restore preserves history. It cannot recall signed bytes already delivered
to a node. Before enabling issuance, resolve outstanding grants and pending
node intents for both restore modes, verify the independently witnessed
prefix and current head, and qualify authenticated transport, refusal
auditing and completion reporting. The [internal transaction](../design/upgrade-issuer-storage.md)
requires independent installation evidence even for the first grant.
No production signing, installed apply, rollback or crash recovery was tested.
