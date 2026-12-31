# Durable class (ii) upgrade issuance

The [internal issuer](../../internal/machines/upgrade_issue.go) combines a
signed release check, PostgreSQL transaction, typed signature, retained
history and atomic audit event for a helper-only [node service upgrade](node-service-upgrade.md).
Its caller must supply independently authenticated installation, execution
key, release catalog and [issuer history](upgrade-issuer.md) evidence.
No public command or endpoint accepts these inputs. Installed apply and
rollback remain held.

## Records and invariants

[Migration 0099](../../migrations/0099_node_service_upgrades.sql) separates
the issuer head from the node's attempt journal. Issuing an unused grant
advances only the issuer head. Reinstallation starts a separate history
without releasing old request keys.

| Table | Contents and limits |
|---|---|
| `node_upgrade_heads` | One row per node and installation receipt digest. The initial head uses the installation-specific digest defined by `initialUpgradeIssuerHead`, a pinned execution key, zero entries and zero bytes. The first grant requires independent verification even if this empty row already exists. |
| `node_service_upgrades` | Immutable entries numbered 1 through 1,024 per installation. The grant ID, envelope digest and administrator plus request-key digest are each unique across installations. Each canonical entry and envelope is at most 16 KiB. Canonical entries total at most 16 MiB per installation. |
| `node_upgrade_outcomes` | One row per issuance. An initially empty outcome can record a void or expiry observation. A later report preserves earlier evidence. Receipt bytes are limited to 16 KiB. |

The database stores raw SHA-256 digests and exact signed bytes. The wire
format uses lowercase hexadecimal digests. The [runtime role](../operator/audit.md)
can read and append grants, update heads and outcomes, and delete none
of this history. A deferred constraint refuses incomplete appends.
The [integrity check](../../internal/machines/upgrade_integrity.go) verifies
trigger bindings, firing conditions and schema pins before a history read.
It cannot authenticate the trigger function bodies.

## Transaction

1. Bind the enabled administrator and a 1–256 byte request key without
   NUL bytes. The [v1 digest](../../internal/machines/upgrade_request.go)
   covers class ii, node, installation receipt, expected generation, target
   manifest, policy and validity of 1–1,800 whole seconds. The server chooses
   the grant ID, timestamps and signature.
2. Within a 30-second context, begin at READ COMMITTED. Take the
   [shared migration lock](../../migrations/verify.go), verify the ledger,
   then [lock the administrator, node and capacity](../../internal/machines/upgrade_maintenance.go).
   Lock the installation head and compare its key, sequence, byte count and
   digest against the reviewed evidence. An advanced head requires a fresh
   independent check. Never derive the trusted pin from this database.
   For an empty or missing initial head, require an independently authenticated
   [genesis observation](../../internal/serviceinstall/upgrade_genesis.go) of
   the active node, installation receipt, trust, empty issuer history,
   empty journal and helper generation. The private callback runs outside
   SQL locks after release verification. Its caller must protect the
   installation through issuance. The [in-process lease](../../internal/upgradegrant/genesis.go)
   covers the first grant through commit or rollback. The issuer binds
   cancellation to both the request and lease, compares the proof again
   before signing and releases the lock before a replay refresh.
   [Registration](../../internal/machines/upgrade_genesis.go)
   inserts a missing head only within the first grant transaction. No
   live adapter connects these two private boundaries.
3. [Look up the request](../../internal/machines/upgrade_retry.go) in a
   separate statement. A key reused with changed inputs conflicts. On a
   match, verify the retained history, signatures and canonical envelopes.
   Reconstruct the request digest from the signed payload and installation.
   Return the original bytes only after commit, even if the grant has expired
   or been voided. This creates no new authority or audit event and needs no
   access to the original archive.
4. On a miss, release the locks before [verifying the archive](../../internal/machines/upgrade_release.go).
   Require the pinned release or its actual predecessor, a separate publisher
   key, exact manifest digest, compatible Linux amd64 release, preflight v2,
   security floor and executable `bin/node-agent`. Acquire the locks again
   and repeat the request lookup. Check retained history, the current schema
   version and database security floor in the final transaction.
5. [Derive the target](../../internal/machines/upgrade_target.go) by changing
   only the helper digest of the supplied host generation. Lock the exact
   unrevoked artifact policy in the enrolled pool. Require both the full
   JSON manifest and its digest to match. Recompute the [maintenance plan](../../internal/machines/node_maintenance.go)
   in this transaction. Require configured capacity, full cordon, drained
   runtime, no blockers or reasons, exact reported generation, a heartbeat
   less than two minutes old and at least 30 minutes of certificate life.
6. The [typed signer](../../internal/executiongrant/upgrade.go) uses the
   active execution key, the [upgrade signing domain](upgrade-domain-verification.md)
   and UTC database time at microsecond precision. The [append operation](../../internal/machines/upgrade_append.go)
   checks the signature and caller binding, inserts the issuance and outcome,
   then conditionally advances the original head with the exact canonical
   entry digest and byte count. Issue times cannot decrease. An expired
   candidate, stale head or failed audit rolls back the transaction.
   The [recorder](../../internal/audit/record.go) checks database time again
   on the final audit head update after waiting for the audit lock.
   `node.upgrade.authorize` commits with the rows before any bytes return.
   For the first grant the final check also requires an observation less
   than 30 seconds old and more than 30 minutes of certificate life.
   Delivery may occur later. The node must still enforce expiry at use.

Two nodes can race on the same administrator and key. Only the named
`issuer_request_key` uniqueness violation permits a bounded lookup of the
winner in a new transaction. Resolve an ambiguous commit with the same
request key and independently refreshed evidence. Preserve the original
bytes.

If the head advances during genesis verification or SQL locking, the caller can supply
one independent refresh outside database locks. The installation and
execution key must stay fixed, and both sequence and canonical byte count
must increase. The caller must authenticate the extension. The issuer
then performs one lookup with the refreshed head. A miss or another head
change conflicts. A refresh can recover an existing grant only.

### Lost response and witness outage

A failed refresh returns no authorization, even when the callback also
returns a checkpoint. Preserve the request key and retry once independent
verification is available. The issuer reacquires the administrator lock
and checks current authority before returning retained bytes. The
[PostgreSQL outage matrix](../reports/upgrade-witness-retry-2026-12-14.md)
covers role changes while the lock is released.

## Invalidation and reporting

[Invalidation](../../internal/upgradeevents/void.go) runs under the triggering
node lock. The transaction commits the state change and one
`node.upgrade.voided` event per affected grant together.

| Trigger | Effect on open, unexpired grants |
|---|---|
| Full cordon ends, including a move to draining | Void with `uncordoned`. |
| New machine creation, snapshot restore or publication restore placement | Void with `placement`. An idempotent retry leaves later grants intact. |
| Changed or omitted heartbeat generation | Void grants whose generation differs from the new report with `generation_changed`. An omitted generation matches no grant. |

The [expiry worker](../../internal/machines/upgrade_expiry.go) records
`node.upgrade.expired` for up to 64 overdue grants per pass, ordered by
expiry then grant ID. It skips busy nodes and leaves reported, voided and
previously expired outcomes alone. The control plane gives the pass five
seconds in its 30-second maintenance loop. [Migration 0100](../../migrations/0100_node_upgrade_unresolved.sql)
indexes unresolved outcomes to avoid repeatedly scanning settled rows.
The [query plan comparison](../reports/upgrade-expiry-plan-2026-12-13.md)
measures a synthetic workload. Node-side deadline checks remain mandatory
even if a worker is delayed or a node disconnects.

The outcome table and audit registry support `node.upgrade.reported`.
The [offline report comparison](upgrade-report.md) cannot authenticate delivery. The authenticated completion path remains open. It must bind the reporting
node, installation, grant ID, envelope digest, target and receipt chain,
then record evidence and the event under the same lock. An exact retry
must preserve the original report. Reject conflicting evidence. A new
generation heartbeat can precede completion, so retain a voided grant's
verified completion with `authorization_state=voided` for review. Delivery
time alone cannot establish when the node used a grant.

## Restore inventory verification

The [private receipt check](../../internal/machines/upgrade_restore_receipt.go)
loads the configured [protected recovery receipt](../../internal/cprecovery/receipt.go)
and checks the target configuration, loaded CA set, current execution key
and effective retired keys. Takeover uses the original execution public
key. Fenced restore requires a retained source public key in the loaded
verification-only set. A compromised source key or a legacy fenced
receipt with no disposition cannot establish trust. The comparison accepts
a single trusted key ID. Mixed-key histories need separate rotation evidence.

The receipt supplies the backup manifest SHA-256, schema and trusted
source key ID. All three must match the independently witnessed inventory.
The [inventory snapshot](../../internal/machines/upgrade_reconcile_inventory.go)
includes the restored migration prefix check. At `3b3283ffe` the
[concurrent drift regression](../../internal/machines/upgrade_restore_snapshot_integration_test.go)
confirmed the migration read and inventory share one transaction.
Keep the receipt, installation and trusted database selection protected
across both reads. The inventory comparison rechecks the current schema
and binds each installation's public key to the trusted ID. An empty
inventory has no signature to check. Neither step reopens the backup,
proves fencing, changes the startup decision or promotes a retired key.

Supply up to 1,024 distinct node and installation receipt pairs, including
earlier installations of the same node and retained zero-entry heads.
An explicit empty list requires an empty issuer inventory. A missing list
fails. For each installation supply the independently witnessed head and
a complete, locked journal review with pending state resolved. Cancel the
review if those observations cease to hold.

The comparison uses a read-only REPEATABLE READ transaction with a
30-second ceiling or the caller's earlier deadline. It sets
`row_security=off` so PostgreSQL refuses a query that would filter rows.
It checks trigger metadata, counts the heads, rejects orphaned grants and
outcomes, and requires every distinct supplied pair to exist. Together,
these checks establish exact coverage of registered heads at that snapshot.
The [single-installation diagnostic](../../internal/machines/upgrade_reconcile.go)
cannot establish inventory coverage.

For each history the comparison checks the signed envelopes, request
digests, chain, count and canonical byte total. It matches consumed grants
by envelope digest and ID. A reported grant must have a matching journal
receipt digest and the expected open or voided state. Results count
reported grants and three groups of unreported grants, separated by
recorded voiding, recorded expiry or neither. Consumed but unreported
grants are a subset of those groups. Errors return no partial counts.

The issuer head authenticates immutable entries only. These counts cannot
prove delivery, distinguish completion from rollback, authenticate every
void or expiry observation, or exclude changes after the snapshot. They
grant no permission to resume issuance or apply an upgrade.

## Executable scope

With `SHAPEBOX_TEST_DATABASE_URL` set to disposable PostgreSQL, run
the following checks. Without a database, integration cases skip.

```sh
go test -race -tags integration -count=1 -run '^TestUpgrade' ./internal/machines
go test -race -tags integration -count=1 -run '^TestUpgradeHeartbeat' ./internal/enrollment
go test -race -tags integration -count=1 -run '^Test(NodeUpgradeHistory|UpgradeIssuerMigration|UpgradeUnresolvedIndex|UpgradeSchemaLock|RuntimeRoleUpgradeHistoryDrift)' ./migrations
```

The [scratch-schema contracts](../../internal/machines/upgrade_issuer_storage_integration_test.go)
use unsigned synthetic bytes and an audit probe. The separate
[composed test](../../internal/machines/upgrade_issue_integration_test.go)
uses a disposable signed release, real application tables and an audit
lock failure. The [wire test](../../internal/machines/upgrade_history_wire_integration_test.go)
checks retained signed entries. See the [migration and restore report](../reports/upgrade-storage-2026-12-13.md)
for executed revisions and limits.

The [protected-file tests](../../internal/machines/upgrade_restore_receipt_test.go)
cover source key selection, legacy and compromised receipts, missing
retired keys, configuration drift and file permissions. The [database cases](../../internal/machines/upgrade_restore_receipt_integration_test.go)
use a synthetic receipt for each restore mode and check refusal of a
wrong migration prefix, changed backup digest and omitted installation.
At `2ba2837aa` all five reconciliation tests passed three times with
the race detector on disposable PostgreSQL, with no skips.

At `697610423`, three race-enabled runs of `TestUpgradeReconcile` cases
passed on disposable PostgreSQL. The [inventory test](../../internal/machines/upgrade_reconcile_inventory_integration_test.go)
covers reordered, absent, extra, duplicate and substituted installations,
a retained empty head, pending state, source mismatches and late deadlines.
The [journal tests](../../internal/machines/upgrade_reconcile_test.go) cover
forks, cycles and repeated grants. The [restore comparison test](../../internal/machines/upgrade_reconcile_integration_test.go)
checks signed entries, expiry, a voided report and receipt substitution.
These fixtures construct records locally. The earlier [restore rehearsal](../reports/upgrade-storage-2026-12-13.md)
was a separate exercise. Neither proves an installed recovery workflow
with independently retained inventory.

The [fenced history rehearsal](../reports/upgrade-fenced-history-2026-12-14.md)
at `fb31bf437` compared two real restores using signed histories, actual
protected target receipts and a synthetic node journal. The restored
outcomes differed under the same issuer head. Both refused a later head.
This test also requires `SHAPEBOX_TEST_POSTGRES_BIN` and a separate
`SHAPEBOX_TEST_RESTORE_DATABASE_URL`. Without them the case skips.

### First grant on an installed node

The [installation observer](../../internal/serviceinstall/upgrade_genesis_installed_linux.go)
can prepare a single-use verifier for an installation that has never
received a grant. Supply an independently retained install receipt,
the empty issuer head for that receipt, an explicit empty history, the
execution key, both signed witnesses and protected directory handles.
Missing history cannot stand in for an empty inventory.

The owner supplies the authenticated public node certificate and its
enrollment fingerprint. The verifier checks the active issuer, node URI
and validity window. While the agent runs, the observer checks the
identity file's owner, mode and file identity. It leaves the agent's
private identity with the agent.

The verifier acquires DATA only when the issuer requests first-grant
evidence. It checks the running service pair and helper generation,
verifies both witnesses and checks the empty journal again. The owner
must exclude changes to the observed installation through commit or
rollback and cancel on any loss of control. The lease retains DATA until
the caller closes it. Under database locks, evidence checks use the
lease and cancellation state without another filesystem scan.

The [Linux tests](../../internal/serviceinstall/upgrade_genesis_installed_linux_test.go)
exercise custody, live enrollment changes, cancellation and competing
locks using fixture service observations. A production caller must still
supply the independent owner and verify the running installation.

### Comparing an authorization response

The [Linux receipt check](../../internal/serviceinstall/upgrade_issuer_receipt_linux.go)
answers one question. Does the response match the administrator's
original request for this installation, and is it still within its
validity window and unused in the local journal?

Supply the original request fields, administrator ID, request key
digest, trust and installation pins independently of the response.
Keep DATA locked throughout the comparison and cancel on any loss of
protection. The check verifies the signed bytes, both witnesses, the
issuer prefix and the exact row for the administrator and key. A retry
may refer to a row before the latest grant. An expired or consumed
response fails even when that row matches.

This comparison cannot detect a control-plane void. It grants no
permission to execute, consume the authorization or advance either
checkpoint. The caller still needs a current review before use.

## Restored checkpoint session

At `f6556a533`, the [private adapter](../../internal/serviceinstall/upgrade_issuer_postgres.go)
checks the actual checkpoint session for fsync, full-page writes and
synchronous commit set to `on` or `remote_apply`. It refuses row filtering,
rewrite rules, triggers and table inheritance and reads the new bytes back
before commit. Grant the checkpoint role SELECT on the table and UPDATE only
on its head column.

Operators must exclude concurrent role, schema, policy, trigger and
inheritance changes throughout publication and review. The access share
lock alone cannot enforce this. The [restore tests](../../internal/serviceinstall/upgrade_issuer_checkpoint_integration_test.go)
use fresh logins. Existing pooled sessions can retain earlier defaults.
A durable local commit still needs an independent witness to establish
which history is current.

## Administrator transport for class (ii)

The [operator handler](../../internal/httpapi/upgrade_authorize.go) accepts
`POST /v1/nodes/{node}/upgrade-authorize` only when explicitly provisioned
through `NewWithUpgradeAuthorization` or `EnableUpgradeAuthorization`.
A valid request on the default handler returns 404. Both require TLS, a signing store sharing
the authentication database, one administrator ID and an independent
[review source](../../internal/machines/upgrade_authorize.go). Keep one
writer per administrator across replicas. Use the existing browser
session, origin, CSRF and authentication age checks.

For a dashboard with enrollment or relays, first assemble the complete
handler. Before serving, call `EnableUpgradeAuthorization` once on that
handler. Registration preserves the heartbeat review registry. A second
registration fails and leaves the original operator, source and refusal
window in place. The heartbeat observer cannot provide issuance approval.
The control-plane binary leaves this registration disabled.

The body is at most 16 KiB. Encode `UpgradeAuthorizationRequest` with
`json.Marshal` and send the exact bytes without a trailing newline.
In order, its fields are `key`, `class` (the string `ii`), `node_id`,
`install_receipt_sha256`, `generation_sha256`, `manifest_sha256`,
`policy_id` and `validity_seconds` (1 through 1800). The node ID must
match the path. Additional fields, duplicate keys and alternate encodings
fail canonical comparison.

The review source independently authenticates the actor, request key
digest, complete proposal, current head, installation and signed release.
Its observation must have a deadline within 30 seconds. Cancel it on
loss of continuity. Each retry needs another current review. The issuer
rechecks the session and maintenance under the transaction locks. The
earliest applicable request, review, certificate or session deadline
limits the commit.

A successful response contains the exact signed bytes committed with
the audit event. A lost response or a review that expires during delivery
can leave a committed grant. Reconcile with the original input and request
key under a fresh review before taking further action. A grant alone
cannot launch an installer, acknowledge completion or reopen admission.

## Requesting a reviewed grant

On Linux or macOS, sign in with the designated administrator profile.
Use the explicitly configured HTTPS handler above. The standard
control-plane binary leaves issuance disabled.

Obtain the target file and a SHA-256 digest approved independently by
the reviewer. Computing a digest of a newly downloaded file cannot
establish approval. Keep the file in an owner-only directory (0700),
as a regular file owned by the operator (0600, one link). Use absolute
paths without symlinks. The [client](../../internal/userclient/upgrade_authorize.go)
reads up to 16 KiB and requires the exact `json.Marshal` encoding of
`UpgradeAuthorizationTarget`, without a newline. In order, supply the
following fields.

| Fields | Reviewed values |
|---|---|
| `version`, `origin`, `actor_id`, `request_key_sha256`, `class` | `1`, the exact HTTPS origin, administrator ID, lowercase SHA-256 of the UTF-8 request key and `"ii"`. Use an opaque public idempotency key. |
| `proposal` | Object containing `node_id`, `install_receipt_sha256`, `generation_sha256`, `manifest_sha256`, `policy_id` and `validity_seconds` in that order. |
| `execution_public_key` | Independently trusted public verification key in unpadded base64url. |
| `cp_schema_version`, `cp_release`, `previous_release`, `stopped_machines` | Expected control-plane schema, current release, predecessor (empty if absent) and exact stopped count. |
| `artifacts` | [Runtime artifacts](../../internal/runtimeartifacts/artifacts.go) in declaration order. Omit an absent `initrd`. Supply `amd64` and the six required content digests. |

Use an unused output path in a private directory. Protect the file
against replacement and preserve stdout byte for byte.

```sh
(
  set -euC
  umask 077
  shapebox user node-upgrade-authorize \
    --origin "$ORIGIN" --state-dir "$PROFILE" --ca-file "$CA" \
    --node "$NODE" --class ii --target-artifacts "$REVIEW_FILE" \
    --review-sha256 "$REVIEW_SHA256" --request "$REQUEST_KEY" >"$NEW_GRANT"
)
```

The [command](../../cmd/shapebox/user_upgrade_authorize.go) checks the
live administrator session and makes at most one submission. Only the
key, class and proposal fields go to the issuer. The client verifies
the canonical signed response against the target, including the
execution identity, validity window, release, artifacts and count.
Treat even a partial write or a timeout as an uncertain result. Preserve
the original inputs, discard incomplete output and reconcile with the
issuer under a fresh review before using the same key again.

The signature omits the actor, request key and install receipt. Verify
their association through independently witnessed issuance history and
the locked installation check. A successful request leaves the node
unchanged and grants no permission to skip these checks.

To exercise the [integration test](../../internal/httpapi/upgrade_authorize_cli_integration_test.go),
build `./cmd/shapebox`, set `SHAPEBOX_UPGRADE_CLI` to the absolute path
of the executable and run `TestUpgradeAuthorizationCLI` with the
`integration` tag against an isolated test database. It signs in again
and checks that replay returns the original bytes with a single
issuance and audit record.

## Remaining deployment work

A production caller still needs a single writer, an independently
provisioned review source, protected installation observations, a trusted release catalog, independent
witness publication and retention, signing-key rotation and completion
reconciliation.

The [private adapter](../../internal/machines/upgrade_session.go)
binds one administrator to a shared refusal window across sessions and
nodes. It checks the session under lock and limits the commit window to
the earlier of expiry and the configured authentication age limit.
A missing matching target policy and a verified maintenance refusal
share the same `conflict` window. For maintenance, the locked plan must
have a current heartbeat, the reviewed generation and at least one
reason. Every reason must describe an active node, a draining node
that still permits resume, or a confirmed running machine. An ambiguous
runtime, checkpoint or unknown reason keeps the decision unclassified,
even alongside a known reason.

The issuer rechecks the enrollment window, any initial installation
witness and the administrator session before rolling back. It calls the
[refusal recorder](audit-log.md#42-refusals-and-failures) after rollback
and lease release. A failed witness, invalid session, generic conflict or
replay cannot consume this window. Other decisions still need review. Export
the failure counter and coordinate suppression across issuers. A restored database may contain an older
consistent history. Reconcile outstanding grants and node intents against
independent checkpoints before any issuance after restore. A database
change cannot recall signed bytes already delivered. Installed interruption
and rollback drills remain required.
