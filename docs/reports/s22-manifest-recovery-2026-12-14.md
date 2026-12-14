# Recovery catalog behavior with a damaged manifest, 14 December 2026

**A snapshot whose manifest fails validation now appears as unavailable
without hiding healthy snapshots.** This extends the
[local reservation and receipt checks](s22-snapshot-backing-2026-12-14.md)
and preserves the [recovery view contract](m4-snapshot-recovery-view-2026-11-14.md#product-behavior).

## What operators see

In the dashboard and `shapebox user snapshot-recovery --project PROJECT`,
the affected item retains its recorded state, identity, current reservation
and live reference counts. A recorded state of `ready` can therefore appear
with local availability false. Consistency and historical durability are
unknown. Restore, publish and delete are disabled with a manifest validation
message. The JSON projection includes `manifest_invalid: true` and omits the
damaged manifest and its digest.

A publication retains its remote reservation. Restore depends on validated
source metadata matching the publication's original pin, even when the local
disk pair has been deleted. If that check fails, the view disables publication
restore. A missing local reservation alone still allows publication restore
when the required source metadata remains intact.

## Scope of the change

The [recovery query](../../internal/machines/snapshot_recovery.go) continues
to use a single bounded repeatable-read transaction. The
[snapshot decoder](../../internal/machines/snapshot.go) checks the identity
and capture command first. Invalid identity, invalid command or database
errors still stop the query. Only the advisory recovery view can return a
row after manifest validation fails. Authoritative snapshot reads, lists
and new actions continue to require validated records.

This does not reconstruct a damaged manifest or verify physical disk bytes.
Preserve existing reservations and references while investigating. A
failed validation alone does not establish that the disks are gone.

## Verification

Before the fix, the [store regressions](../../internal/machines/snapshot_recovery_damage_integration_test.go)
failed the whole catalog for each of five fixtures. They used an unexpected
object shape, an invalid disk length type, an oversized manifest, JSON null
and a wrong digest. The tests paired a damaged snapshot with a healthy
neighbor. The damaged item held 256 MiB, one restore reference and one
transfer reference.

At `85795ccf6`, a clean archive passed 17 selected machines and HTTP tests
with the integration tag and race detector. The disposable PostgreSQL 16
cluster used only a Unix socket and was removed. The [TLS API test](../../internal/httpapi/snapshot_recovery_integration_test.go)
verified project isolation, no caching, a complete four-snapshot and
four-publication response without the injected payload, and generic HTTP
409 responses for direct reads and delete on a damaged item without a
live reference. The [dashboard fixture](../../internal/httpapi/snapshot_recovery_browser_seed_integration_test.go)
now records matching synthetic capture results so healthy rows exercise
the same checks.

Integration-tagged vet for both packages and the CLI recovery output test
passed. All 57 [dashboard JavaScript tests](../../internal/httpapi/assets_test.mjs)
passed under Node, including disabled controls, retained charges and a
usable neighboring snapshot. No installed guest or external storage took
part. This was a simulated DOM test, with no live browser run.
