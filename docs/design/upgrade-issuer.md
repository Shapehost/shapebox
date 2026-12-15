# Checking upgrade issuance history across reviews

The [offline checker](../../internal/serviceinstall/upgrade_issuer_history.go)
compares two independently authenticated checkpoints for one installed node
using one active control-plane signing key. It checks the continuity of
committed class (ii) authorizations, including any grants that never reached
the node. This addresses part of [U2](node-service-upgrade.md#8-current-status-and-s08-handoff).
No product command calls it.

## Inputs

- Pin the enrolled node ID, original installation receipt digest and execution
  trust document separately from the issuer records.
- Retain the last accepted count and digest independently. For a first
  review use the installation-specific starting digest computed by
  `initialUpgradeIssuerHead`. Obtain the latest count and digest through a
  separate authenticated read. Computing either pin from the supplied rows
  would let a rewritten prefix or a deleted suffix go undetected.
- Supply all committed issuance rows in order. The projection bounds a
  review to 1,024 entries and 16 MiB. Keep the exact canonical signed
  authorization, administrator ID and SHA-256 of the request key in each
  entry. The digest of an empty key is invalid. A retry reuses that entry.
  A second issuance for the same administrator and request key fails even
  if the signer used a new ID.
- Supply the envelope digest to authorization ID map from the
  [verified node journal](../../internal/serviceinstall/upgrade_plan_replay.go).
  An explicit empty scan is distinct from missing evidence.

## Challenging the current issuer head

The [offline witness verifier](../../internal/serviceinstall/upgrade_issuer_witness.go)
requires a separately pinned Ed25519 key. It refuses the journal witness,
any publisher key in the supplied archive catalog and either active or
retired execution keys in the pinned trust document. The witness receives
the node ID, installation receipt digest and a fresh random 32-byte nonce.
It must select its own committed head and matching runtime trust digest.

The signed bytes start with `linux_node_service_upgrade_issuer_current/v1`
and a NUL byte, followed by the raw nonce and compact JSON with no trailing
newline. Fields in order are `node_id`, `install_receipt_sha256`,
`runtime_trust_sha256`, `count` and `head_sha256`. Hash the exact original
completion and trust file bytes. The nonce is different on each read.

1. Authenticate the issuer head and check its count against the supplied rows.
2. Run the existing [journal review](../../internal/serviceinstall/upgrade_plan_source.go)
   under the caller's installation lock, with its own inventory challenges,
   installation evidence and signed archive checks. Reconcile only the
   consumed authorizations returned by that verified scan.
3. Check issuer continuity from the previously retained prefix. Challenge
   the issuer again and require an identical count and digest. A concurrent
   issuance requires a fresh review. Only success returns a checkpoint for
   independent retention.

The offline review has a 30-second ceiling or the caller's earlier deadline.
Both witness callbacks must honor the context. A delayed or canceled review
returns no checkpoint even if a callback ignores cancellation. The ceiling
limits acceptance and cannot interrupt a blocked scanner. The
[fixtures](../../internal/serviceinstall/upgrade_issuer_witness_test.go)
use disposable keys. A live issuer witness, authenticated provisioning,
durable independent retention and installed locking remain outstanding.

## Confirming the responder's source

An unused issuance can disappear from a consistent history without changing
the node journal. The private issuer responder therefore requires a second
source to confirm the committed count and digest before and after signing.
Provision its Ed25519 key separately from the issuer, journal, publisher and
active or retired execution keys. Each confirmation uses a fresh nonce and
the statement encoding above with the domain
`linux_node_service_upgrade_issuer_checkpoint/v1` followed by a NUL byte.
The checkpoint source must select its own head for the node and installation.
If publication is pending or uncertain, it must return an error.

A successful two-read issuer review with this responder requires four
checkpoint answers within the existing review budget. Each responder call
pins the checkpoint key across its two observations. Either disagreement
withholds the reply. The [local rehearsal](../reports/upgrade-issuer-checkpoint-2026-12-14.md)
uses an in-memory source. A production deployment still needs independent,
durable publication coordinated with issuance.

## Recovering interrupted publication

The [offline publisher](../../internal/serviceinstall/upgrade_issuer_publication.go)
accepts an independently reviewed successor and its complete signed history.
It validates the extension from the retained prefix before either write.
A checkpoint reservation binds the exact next count and digest. The history
transaction must still enforce the [issuer rules](upgrade-issuer-storage.md#transaction)
and commit exactly that canonical row. Never issue or deliver a grant on
the strength of a reservation.

| Checkpoint | Committed history | Action for this candidate |
|---|---|---|
| Prior | Prior | Reserve the successor, read it back, then commit the row. |
| Successor | Prior | Require the original candidate and retry the conditional history transaction. |
| Successor | Successor | Recheck agreement and return success without writing. |
| Other combination | Any | Stop for recovery. Never truncate, replace a reservation or infer a new pin from history. |

The checkpoint signer reads the reservation on both sides of each complete
history verification. It repeats this check after signing. A pending
reservation therefore withholds a checkpoint reply, including a reply for
the old head. The [process-exit rehearsal](../reports/upgrade-issuer-publication-2026-12-14.md)
covers lost acknowledgements at both write boundaries. The
[two-cluster rehearsal](../reports/upgrade-issuer-postgres-2026-12-14.md)
adds immediate PostgreSQL shutdowns around the reservation and the migration
0099 history transaction. The [full migration rehearsal](../reports/upgrade-issuer-roles-2026-12-14.md)
repeats these cuts with separate issuer, checkpoint and audit logins. It
also verifies the database privileges on a restored copy before replay.
Both clusters ran on one machine. Real deployments
still need separate failure domains, protected retention of the exact
candidate and a recovery policy when it can no longer be committed.

### Read-only comparison after interrupted publication

The [reservation comparator](../../internal/serviceinstall/upgrade_issuer_reservation.go)
checks a previously reserved grant offline. Supply the independently
reviewed predecessor, successor, installation trust, administrator,
request key digest and complete original payload, including the grant
ID and timestamps. Keep the exact signed envelope separately. Never
reconstruct those pins from the candidate or from a restored database.

The comparator rebuilds the canonical row and checks its digest against
the reviewed successor. It checks the reservation on either side of
two complete history reads. Both reads must agree. It returns only a
classification.

| Result | Required evidence |
|---|---|
| Pending | The history still ends at the predecessor. The original row extends its verified chain without reusing a request or grant. A separately protected maintenance observation matches generation, cordon, permission and stopped count. The review window and grant must both remain open through the check. |
| Committed | The exact row ends the verified history at the reserved successor. A historical match is possible after expiry and conveys no renewed lifetime. |
| Recovery required | A read failed, the observations changed, the reservation is missing, or any comparison failed. Preserve both stores and the original candidate. |

The [process-exit fixture](../../internal/serviceinstall/upgrade_issuer_publication_crash_test.go)
checks both cuts with signing and writes disconnected from the comparator.
[Additional tests](../../internal/serviceinstall/upgrade_issuer_reservation_test.go)
cover a second grant, a different valid envelope for the same request,
a lost reservation, changed maintenance, cancellation and clock rollback.
These are local fixtures. The caller must authenticate the observations,
protect them throughout comparison and cancel on loss of protection.
The comparator cannot detect changes between observations or authorize
a commit. A pending reservation still requires the issuer transaction
and its full maintenance review. There is no automatic recovery or
replacement grant.

## Offline PostgreSQL adapter

The [adapter](../../internal/serviceinstall/upgrade_issuer_postgres.go)
expects dedicated connection pools with independently pinned logins,
schemas and installation scope. Its [history reader](../../internal/machines/upgrade_issuer_snapshot.go)
checks the runtime role, migration ledger and trigger metadata, then
validates every indexed request digest and signed grant under a shared
installation head lock. The database supplies a candidate history. The
publisher still checks the retained prefix and independent reservation.

Use a separate checkpoint store for each installation. The adapter expects
one durable `reserved` table with a single true `id` and canonical `head`
bytes. The provisioned checkpoint login can read the row and update its
head. A busy row, unexpected role, noncanonical statement or stale caller
prevents an update. Provisioning and protected retention remain external.
The [two-grant rehearsal](../reports/upgrade-issuer-adapter-2026-12-14.md)
uses this adapter for both reads and the reservation. Its grant writer
exists only in tests. Connecting the issuer transaction and activating
signing remain separate work.

## First installation and lock lifetime

The [private responder](../../internal/serviceinstall/upgrade_issuer_responder.go)
checks retained history and trust independently on both sides of signing.
It never advances the retained point. The [first-grant verifier](../../internal/serviceinstall/upgrade_genesis.go)
requires the original completion digest, an independently authenticated
empty issuer history, a fresh host and helper observation, the execution
key and an empty journal without pending state. Clock rollback refuses.

The [Linux fixture](../../internal/serviceinstall/upgrade_genesis_data_linux.go)
takes ownership of the original exclusive DATA descriptor once. It
compares directory identity and stamped journal contents after the host
observation and both witness refreshes. The [lease](../../internal/serviceinstall/upgrade_genesis_lease.go)
keeps the descriptor until the consumer closes it after commit or rollback.
Its limit is the earliest of caller cancellation, the 30-second review
budget, 30 seconds from observation and the certificate safety margin.
The caller must protect the path throughout and cancel on loss of protection.
This in-process interface supplies no remote proof or signing authority.

## What a successful review establishes

Each canonical row links to the prior digest with a consecutive number.
The checker recomputes both checkpoints, checks each signature at the
signed issuance time, rejects decreasing issue times or repeated IDs,
and accounts for every consumed grant by both digest and ID. Even an
unused grant must name a valid control-plane release and, if present,
a strictly older predecessor. Checking that the target archive is one
of those releases still requires the separate manifest review.
An expired grant may appear in the issuer history. This does not renew
the grant. The [node verifier](../../internal/serviceinstall/upgrade_plan_authority.go)
still enforces expiry at use.

The [tests](../../internal/serviceinstall/upgrade_issuer_history_test.go)
use disposable keys. They include a changed prefix with a fully recomputed
head, truncation, changed signatures, cross-node substitution and an ID
reused in a freshly signed envelope.

## Control-plane integration

The [internal transaction](upgrade-issuer-storage.md#transaction) uses a
caller-supplied installation and current issuer head. The [database reader](../../internal/machines/upgrade_history.go)
reconstructs the ordered canonical entries, compares the retained envelope
bytes and indexed projections, checks parent links, counts, times and
outcome presence, and refuses partial results. A matching retry verifies
the entire signed history and returns the original envelope after commit.
The [typed issuer](../../internal/executiongrant/upgrade.go) and node
verifier share the [wire format](../../internal/upgradegrant/wire.go).

An authorization signature covers its payload. The canonical row also
binds the administrator, request-key digest, sequence and parent through
the independently retained checkpoint. The issuer history does not prove
that a node received or consumed a grant. The node journal and the
[separate outcome records](upgrade-issuer-storage.md#invalidation-and-reporting)
answer different questions about use, invalidation and expiry.

## Remaining work

The [restore rehearsal](../reports/upgrade-storage-2026-12-13.md) retained
a voided completion. Restoring those rows cannot prove that the database
contains the latest issuer head. Require an authenticated witness service,
independently retained checkpoints, a current locked journal review and
reconciliation of outstanding grants across restore and key changes.
The [expiry index measurements](../reports/upgrade-expiry-plan-2026-12-13.md)
cover candidate selection only. Live issuance transport, authenticated
completion reporting, installed apply and rollback remain open.
