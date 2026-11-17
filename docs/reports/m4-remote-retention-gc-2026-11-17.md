# M4 remote publication retention and garbage collection — 17 November 2026

Status: **local source and contract evidence only.** Everything below ran on one
macOS workstation against disposable loopback containers (PostgreSQL 16 and
SeaweedFS 4.53 under Colima). It is not independent-provider qualification, not
second-host restore, and not lab or production acceptance. No lab VM, LAN parent,
Hetzner host or cloud account was used. This advances the source side of M4-04
(and the TLS part of M4-01's adapter contract); M4-02 and the provider-dependent
parts of M4-04 remain open.

## Product behavior

**Tombstones and grace.** `POST /v1/projects/{p}/publications/{id}/delete`
(`TombstonePublication`) records an idempotent, synchronously succeeded
`snapshot.publication.delete` operation and a durable row in the new
`snapshot_publication_tombstones` table (migration 58). Only verified/released,
uncanceled publications with a live remote reservation qualify; one live
tombstone per publication. The grace period is trusted control-plane policy
(`publication_retention_grace_seconds`, default 7 days, bounded to 1 hour–1 year),
never tenant input. `POST .../delete-revoke` revokes the tombstone during grace,
before collection starts. `GET .../retention` returns the latest tombstone.
The snapshot-recovery projection gains an additive `retention` field
(`tombstoned`/`collecting`/`collected`) and reports restore ineligible while a
tombstone is live. The remote charge stays held until collection is reported.

**Concurrent delete/restore.** A live tombstone fences new restore admission
immediately (application check plus a `BEFORE INSERT` trigger on
`publication_restore_references`). Tombstoning during an admitted restore is
*deferred*, not refused: the admitted restore keeps its import authority, and its
active reference blocks collection (`deferred_reason=restore_reference`) until
released. Tombstone and restore admission both take the project quota row lock,
so the race serializes; tests cover restore-first, delete-first and concurrent
orderings.

**Fenced collection.** The publication's node polls
`/v1/nodes/publications/collection-next` (mTLS, exact node authentication, CP
backend identity must match). A collection is handed out only after grace and only
when, under the project quota locks:

- no active restore reference holds the target;
- the target's source transfer reference is released (`state=released`);
- no upload in the project is dispatched-pending or `canceling`;
- no other collection is active in the project (unique partial index);
- every uncollected publication in the project uses the same destination identity
  (a changed identity might alias the same objects, so collection waits).

Otherwise the tombstone records a deferral reason and is rechecked after one
minute; deferral never deletes or releases. While a collection is active,
`publicationFresh` refuses fresh export authority for the project (dispatch and
every chunk read), so no upload can write or re-verify a shared chunk the
collector has judged unreferenced. Started collections are irrevocable.

**Plan and sweep.** The plan names the target (pinned to the CP-recorded manifest
digest) and every other uncollected verified/released publication in the project
(pinned) plus dispatched-canceled publications (unpinned: they may or may not
have a manifest). `snapshotpublication.Engine.Collect`:

1. reads the target manifest; absence means a prior run completed (the manifest is
   always deleted last);
2. reads every protector completely before deleting anything — any read error,
   decode/binding error, pin mismatch, or a missing *pinned* protector aborts with
   `ErrRetained`;
3. deletes only target chunk keys referenced by no protector (v1 and v2 keys,
   zero extents excluded);
4. deletes the manifest last and verifies its absence by readback.

Deletes are idempotent, so a lost completion reply is resolved by replaying the
same plan. `/v1/nodes/publications/collection-complete` accepts only a report that
matches the current plan digest and target pin, with verified manifest absence;
it records the result and releases the remote reservation. Exact replay returns
the recorded result; a different report conflicts.

**Multipart cleanup.** `Store.AbortStaleMultipartUploads` lists multipart uploads
only under the installation prefix (bounded: 10 pages × 1000, listing body capped
at 4 MiB), and aborts only uploads whose key matches the publication object
schema and whose provider-reported initiation is older than the minimum age
(≥1 hour; the node uses 24 hours, at most every 6 hours, when idle). Uploads under
other prefixes, unknown key shapes, or with no initiation time are never aborted.
The publication engine itself still never creates multipart uploads.

**TLS.** Plaintext remained refused for non-loopback endpoints (existing). New:
an optional pinned CA (`ca_file` in the node backend file → `RootCAPEM`) that
*replaces* system roots, accepts only bounded PEM `CERTIFICATE` blocks, and is
refused with plaintext endpoints. It is trust material, not destination identity:
the canonical destination digest is unchanged. The managed installer refuses a
`ca_file` until it can stage the bundle.

**Control-plane recovery.** (Added in review, after merging the CP backup/restore
work.) A backup's required artifact set excludes publications under a live
tombstone and counts them as `excluded_by_state.tombstoned`: the original
installation may collect their objects after the backup, and restore admission
is fenced for them anyway, so verifying them could fail a correct restore. A
tombstone revoked on a restored installation is not re-verified; restore import
still checks every digest.

## Executed checks

Go 1.27.3 (`GOTOOLCHAIN=local`), darwin/arm64.

| Check | Result |
| --- | --- |
| `go vet ./...`; integration-tagged vet of machines/httpapi/snapshotstore/migrations | pass |
| `go test -race` snapshotpublication, snapshotstore, publicationconfig, config, serviceinstall, httpapi, machines (unit), cmd/control-plane, cmd/node-agent | pass |
| `go test ./internal/nodeclient` (full suite, incl. new collection worker tests) | pass (326.5 s on a shared, loaded host) |
| `go test -race ./internal/nodeclient -run Publication` | pass (29.9 s) |
| `go test -race ./internal/nodeclient` (full) | not completed: hit the 40-minute limit on the overloaded host after unrelated `TestOrdinaryCleanupExplicitRepairPreservesPriorIntents` failed at 715 s with "invalid ordinary cleanup execution receipt"; that test passes in isolation (102 s). Recorded as an environment/timing result, not as a pass |
| New PostgreSQL tests: tombstone/grace/revoke/collection/upload fence, protectors + in-flight fence + per-project serialization, delete/restore race (restore-first, delete-first, 3× concurrent; both concurrent outcomes observed) | pass |
| PostgreSQL `./internal/machines -race -run 'Publication|Snapshot|Restore|Recovery'` on the committed source | pass (363.5 s) |
| Full `./internal/httpapi` integration (race), incl. authz matrix with the three new routes | pass (251.5 s); this run compiled every final non-test source file. A later rerun failed only with PostgreSQL `No space left on device` because the shared Colima Docker disk filled up, so it is not counted as evidence either way |
| SeaweedFS 4.53 contract: shared-chunk retention, wrong-pin retention, manifest-last, replay, final collection leaves prefix empty; owned-only multipart abort | pass |

The migration package's upgrade-history tests
(`TestCheckpointCold*UpgradePreserves*`, `Test*UpgradePreservesPendingAdmissions`,
`TestExecRetirementUpgradePreservesVersion44`) fail identically on the unmodified
base branch in this environment; they are not caused by migration 58 and are
recorded here rather than claimed as passing.

The S3 contract test is opt-in (`-tags integration` plus
`AGENTS_CLOUD_TEST_S3_ENDPOINT`/`_BUCKET`/`_ACCESS_KEY_ID`/`_SECRET_ACCESS_KEY`;
loopback only). Each run uses a random prefix, cleans it, and verifies the prefix
is empty. A skipped run is not storage acceptance.

**Independent review rerun (Go 1.27.3 linux/arm64 container, PostgreSQL 16.15 on
tmpfs, SeaweedFS 4.53 on tmpfs; after merging the integration branch at
`91bc294f`; the final merge was re-checked with vet, config/cprecovery/control-plane race tests and the PostgreSQL machines `Publication|Observability` and httpapi authz/publication/readiness/maintenance sets).** `go vet ./...` and integration-tagged vet pass. Race tests pass for
snapshotpublication, snapshotstore (incl. both SeaweedFS contract tests),
publicationconfig, config, serviceinstall, cprecovery, cmd/control-plane,
`nodeclient -run 'Publication|Collection|Multipart'`, and PostgreSQL
`machines -run 'Publication|Observability'`. PostgreSQL
`machines -run 'Snapshot|Restore|Recovery'` passed except
`TestOrdinaryResumeRecoveryDeliveryRetainsHistoryAndRequiresIssuedGrant`
(context deadline under load; passes alone). Full PostgreSQL `httpapi` passed except
an intermittent `DROP SCHEMA` cleanup deadlock against still-running test-server
queries on `auth_sessions`/`machine_incarnations` (desktop/terminal gateway
tests; pass on rerun; no migration-58 relation involved). Migration upgrade-history
failures are the same nine as on the base branch. The full `nodeclient` race suite
was not run (compiler OOM on the shared host).

## Remaining gates

- **M4-02**: restore to a second qualified host with the source unavailable.
  Collection currently runs only on the publication's source node, which holds the
  backend credentials; collection after source-node loss needs a reassignment rule.
- **M4-04 (provider)**: retention/GC and multipart behavior on the qualified P0-11
  independent namespace, including its delete/list consistency, versioning or
  object-lock interaction, and TLS with its real CA.
- Remote debt from dispatched cancellations (`canceled_dispatched`,
  `remote_cleanup_required`) is still retained, not collected: chunk keys of
  partial uploads are unknown without an uploaded-key journal or a bounded,
  reference-checked prefix sweep.
- No CLI/desktop delete action yet (API only); the recovery view only reports
  retention state.
- Live lab acceptance of the node collection worker and full M0–M7 gates.
