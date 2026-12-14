# Upgrade checkpoint recovery across PostgreSQL clusters, 2026-12-14

The [later role-separated run](upgrade-issuer-roles-2026-12-14.md) replaces
the minimal parent tables in this historical fixture and adds atomic audit
verification. The observations below describe the earlier revision.

Revision `81369e993` tests the [offline upgrade publisher](../../internal/serviceinstall/upgrade_issuer_publication.go)
with [two disposable PostgreSQL clusters](../../internal/serviceinstall/upgrade_issuer_pg_recovery_integration_test.go).
The [shared helper](../../internal/pgtestcluster/cluster.go) from `c67408483`
creates fresh data directories and private Unix sockets. The test verifies
distinct system identifiers, disabled TCP listening, enabled fsync and
synchronous commits. Each shutdown targets only a cluster created by the test.
No existing database URL is required.

## Observations

The [fixture](../../internal/serviceinstall/upgrade_issuer_pg_integration_test.go)
uses a conditional update for the reserved statement in one cluster. The
other runs [migration 0099](../../migrations/0099_node_service_upgrades.sql)
with minimal parent tables for foreign keys. A history transaction inserts
the exact canonical row and outcome, then advances the head conditionally.
The checkpoint responder verifies a fresh challenge against both sources.

| Point of immediate PostgreSQL shutdown | Result after restart |
|---|---|
| Reservation committed before the callback acknowledged it | The checkpoint retained the successor. History remained at genesis. No checkpoint reply was available. |
| History inserts and head update completed before commit | All uncommitted history changes disappeared. The reservation survived on the peer. |
| History committed before the callback acknowledged it | The expected signed head was available. An exact retry left the successful write count at two. |

During each outage a fresh connection failed, the witness returned no head
and retry made no progress. The peer kept its original system identifier
and process start time. The restarted server retained its identifier and
had a newer start time. A different request digest for the same grant
never reached the history writer.

An omitted outcome triggered `node_upgrade_complete_append` at commit and
left history at genesis. The test selected database copies created at
genesis to simulate rollback. A separately retained newer prefix detected
rollback of both stores. Restoring only history allowed the original row
to be reconciled against the existing reservation. A stale or divergent
checkpoint blocked publication. A conflicting row lock withheld a reply
until the lock was released.

## Verification

Go 1.27.3 on Darwin ARM64 used PostgreSQL 16.16. With
`SHAPEBOX_TEST_POSTGRES_BIN` set to the absolute server binary directory,
each command passed three times with the race detector and zero skips.
The first command exercised nine immediate shutdowns in total. The second
checked the original teardown fixture after extracting the shared helper.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^TestUpgradeIssuerPublicationAcrossClusters$' ./internal/serviceinstall
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^TestRetainedPublisherAcrossClusters$' ./internal/nodeteardown
```

Integration-tagged `go vet` passed for all three packages natively and
for Linux AMD64. No test cluster directories remained after cleanup.

## Scope

Both clusters shared a host and filesystem. The historical grant used
disposable keys, a fixture request digest and one installation. This
exercise covers the SQL storage constraints and recovery protocol only.
The [control-plane transaction](../design/upgrade-issuer-storage.md#transaction)
still needs a coordinated publisher adapter, including authorization,
expiry, audit, retention of the original candidate and recovery when the
candidate cannot be committed. A common rollback still requires a newer
independent pin to detect it. No installed upgrade or delivery took place.
