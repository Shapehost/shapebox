# Audit log (SEC-07)

The control plane records security-relevant actions as an append-only, hash-chained event
log in the `audit_events` table (migration 0078). The design is
[`docs/design/audit-log.md`](../design/audit-log.md); §8 there lists what is built. This
page covers what an operator sees today.

## What is recorded

Each event is written in the same database transaction as the action it records. If the
action rolls back, the event rolls back with it. If the event cannot be written, the action
does not commit. Idempotent replays, refused requests and repeats that change nothing record
no event.

| Action | Actor | Notes |
| --- | --- | --- |
| `node.revoke` | administrator | previous state; optional reason `compromised`, `decommission` or `other` ([nodes](nodes.md#revocation)); `holders_withdrawn`, the number of live publication credential holder rows the revocation withdrew, when there were any; `checkpoint_hold_leak` (`accepted` or `compromised`), `checkpoint_holds` and `checkpoint_hold_disk_mib` when the revoke left checkpoint holds charged ([checkpoint holds block the revoke](nodes.md#checkpoint-holds-block-the-revoke)) |
| `artifact_policy.revoke` | administrator | |
| `quota.machine.set`, `quota.publication.set`, `node.capacity.set` | administrator | new and previous values; for the machine quota pool, only whether it changed |
| `machine.create`, `machine.stop`, `machine.start`, `machine.delete` | user | outcome `accepted` and the operation ID; a delete names the stop it implies |
| `snapshot.create`, `snapshot.delete`, `snapshot.restore`, `publication.create` | user | outcome `accepted` and the operation ID |
| `auth.login`, `auth.logout` | user | method `password`, `oidc` or `bootstrap`; the auth session ID, never a token |
| `exec.start` | user | the command's SHA-256 only, never argv, environment or output |
| `terminal.attach`, `preview.attach` | user | method `ticket`; IDs only, never the ticket |
| `preview.customer.reserve` | project owner or administrator | Internal pending reservation only. The event names the project, binding, generation and authorizing session. It excludes the origin and proof material. |
| `preview.customer.withdraw` | platform administrator | Records the project, binding, generation, session and reason for retiring proof authority. Reasons are `revoked`, `proof_expired`, `delegation_changed`, `ownership_lost` and `invalid_tls`. |
| `preview.customer.issue`, `preview.customer.verify` | platform administrator | Internal proof operations record the project, binding, generation and authorizing session. Neither the TXT value nor the DNS answer enters the event. |
| `qualification.accept` | node | the SHA-256 of the node's certificate |
| `authority.node_ca.stage`, `authority.node_ca.cutover`, `authority.node_ca.retire` | administrator | the rotation generation and public CA identities only (SHA-256 of the certificate DER and of its key); cutover also counts the non-revoked nodes, the ready nodes and the exclusions; retire also records the phase it left ([nodes](nodes.md#node-ca-rotation)) |
| `authority.node_ca.cutover_exclusion` | administrator | one per node excluded from a cut-over: the node ID (target), the generation, the successor CA's SHA-256 and the node's report class (`no_report`, `unknown_report`, `not_trusted`, or `ready`) |
| `publication.holder.grant`, `publication.holder.revoke`, `publication.holder.rotated` | administrator | the holder ID, node, public destination identity (ID, config SHA-256, scope) and role; never a credential, and never the node's reported role ([publications](publications.md#credential-holders)) |

An HTTP event also carries the request's `X-Shapebox-Request` ID and, for the user's own
actions, the auth session that authorized it. Actions taken before migration 0078 are
pre-chain: they stay in their own tables, and no event is backfilled for them.

Not recorded yet: refused logins and other refusals, the host CLI's direct database writers
(bootstrap, OIDC bind, local recovery, user provisioning), node-receipt completions, user
cancels and aborts, and the checkpoint operator routes. Design §8 lists each with the
question or slice it waits on.

## Verifying the chain

```sh
shapebox audit verify --database-url-file /etc/shapebox/audit-reader.url
shapebox audit verify --config /etc/shapebox/control-plane.json --allow-writer
```

A reader role needs only `SELECT` on the two audit tables. For example, as the database
owner (`<schema>` is the control plane's schema, `public` unless its URL sets another):

```sql
CREATE ROLE audit_reader LOGIN PASSWORD '...';
GRANT USAGE ON SCHEMA <schema> TO audit_reader;
GRANT SELECT ON audit_events, audit_chain_head TO audit_reader;
```

The command reads the whole chain, or the chain from `--from-seq N`, in one read-only
snapshot. It recomputes every row hash and checks that:

- `seq` has no gaps;
- every row links to the row before it;
- `audit_chain_head` names the last row.

It prints one JSON line: `receipt` and `receipt_sha256`. The receipt's `result` is
`pass_unanchored_tail` or `fail`, and a failure names the first `seq` and a `kind`
(`hash_mismatch`, `chain_break`, `seq_gap`, `schema_unknown`, `row_invalid` or
`head_mismatch`). The exit code is 0 for a pass, 4 for a failed verification and 1 for a
usage or database error, including a `--from-seq` past the head with no row to read. That
is not a pass: if the `--from-seq` was `last_seq + 1` of an earlier receipt, the chain has lost
its tail, so handle it as a failure. A role that can write the audit tables, or that is a
member of their owner (even without `INHERIT`), including the Compose superuser, is refused
unless you pass `--allow-writer`. The receipt records that flag as `writer_role`.

On `fail`, keep the database as it is and treat the affected range as a security incident.
Never repair the chain in place.

The verifier requires both audit relations to be permanent base tables without inheritance.
A child table can have separate privileges and independent sequence constraints.
The reader refuses either direction of inheritance, even with no child rows.
If row-level security would filter the reader, PostgreSQL refuses the
scan. Check the role and schema with the database administrator before
retrying. Do not treat a failed read as an empty audit log.

## What it cannot detect yet

The hash-only result is never plain `pass`. Its checks include no per-row MAC, signed checkpoint or
off-host anchor yet (design questions Q1, Q2 and Q4), so the receipt reports
`mac: unchecked`, `signatures: none` and `anchor: none`. Until those exist:

- a database writer who edits a row and re-hashes every later row is not detected;
- deleting the newest rows and resetting `audit_chain_head` to match is not detected.

The triggers on the audit tables stop application bugs. They do not stop the database role
that owns the tables, which can switch them off. Without the
[database role split](#database-role-split) the control plane logs in as that role. With the
split, the control plane's own credential can no longer change or remove an audit row; the
owner role and a database superuser still can, and a writer who has either is what the MAC,
checkpoints and anchors above are for.

## Database role split

Source: `migrations/runtime_role.go`, migration `0092`, `cmd/shapebox/db.go`,
`cmd/control-plane/database_role.go`. Design: [audit log §3.5](../design/audit-log.md)
(question Q12, decided yes by the owner, K8, 2026-12-05).

With the split, two PostgreSQL roles share the control plane's database:

| Role | Logs in from | Owns | May do |
| --- | --- | --- | --- |
| owner (migration) role, for example `shapebox_owner` | `migration_database_url_file`, read only by `shapebox db migrate` and `control-plane-recovery restore` | the database, its schema, every table, trigger and function | everything; applies the migrations |
| runtime role, for example `shapebox_cp` | `database_url_file`, the control plane | nothing | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on ordinary tables and views. `SELECT, INSERT` on `node_service_upgrades` and `audit_events`. `SELECT, INSERT, UPDATE` on `node_upgrade_heads` and `node_upgrade_outcomes`; `SELECT, UPDATE` on `audit_chain_head` (its trigger lets the head only move forward); `SELECT` on `schema_migrations` and `release_security_floor`; `USAGE` on the schema |

The runtime role holds no `TRUNCATE`, `REFERENCES` or `TRIGGER` on any table, no `CREATE`
on the schema, and no `TEMPORARY` on the database: it cannot create a temporary table, so no
temporary `audit_events` can stand in for the real one in a control-plane session
([SEC-91](../security/findings-register.md#sec-91)). The control plane uses no temporary
table. So the control plane's own credential, for example through SQL injection,
cannot update, delete or truncate an audit row, cannot disable, drop or replace the audit
triggers or their functions, cannot take ownership, and cannot set
`session_replication_role` (a superuser setting that turns triggers off). It is not a
superuser, so it also loses the file-read and program paths of design §3.1. There is no
separate checkpoint or anchor writer yet: when signed checkpoints are built (design §3.1),
the runtime role gets `SELECT, INSERT` on `audit_checkpoints` and nothing more. Until then
`shapebox db migrate` refuses any `audit_*` table it has no rule for.

### Set up

1. As a database administrator (on a managed service, its administrative role), create the
   two roles and a database the owner role owns. `<generated>` are two different
   passwords; neither belongs in a shell history or a log:

   ```sql
   CREATE ROLE shapebox_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '<generated>';
   CREATE ROLE shapebox_cp LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '<generated>';
   CREATE DATABASE shapebox TEMPLATE template0 ENCODING 'UTF8' OWNER shapebox_owner;
   ```

   The runtime role must not be a member of the owner role (even `WITH INHERIT FALSE`, since
   `SET ROLE` would reach it), of `pg_read_server_files`, `pg_write_server_files` or
   `pg_execute_server_program`, or of any superuser or `CREATEROLE` role, must not own the
   database or hold `CREATE` on it, and must own no function in the schema. On PostgreSQL 15
   or later it must not have `SET` on `session_replication_role`. It must not be a member
   (even `WITH INHERIT FALSE`) of a role that holds `TEMPORARY` on the database: a
   temporary table created after `SET ROLE` stays in the session. `CREATE DATABASE` gives
   `PUBLIC` `TEMPORARY`; `shapebox db migrate` revokes it (step 4), which only the database
   owner can do, so the owner role must own the database as above.
2. Write the two URL files. `database_url_file` holds the runtime role's URL and is owned by
   the control-plane account (`shapebox-cp`), mode `0600`, as before.
   `migration_database_url_file` holds the owner role's URL and is owned by the account that
   runs migrations, normally `root`, mode `0600`, in a directory the control-plane account
   cannot enter. The control plane refuses to start if it can open that file.
3. Add both keys to the control-plane configuration:

   ```json
   "database_runtime_role": "shapebox_cp",
   "migration_database_url_file": "/root/shapebox/migration-database-url"
   ```

   Both or neither. The role name is a lower-case unquoted identifier.
4. As the account that owns `migration_database_url_file`, run:

   ```sh
   shapebox db migrate --config /etc/shapebox/control-plane.json
   ```

   It applies every pending migration and the security-floor check
   ([upgrade](upgrade.md#control-plane)) in one transaction as the owner role, and in the
   same transaction grants and revokes the runtime role's privileges so that they equal the
   table above. It also revokes `TEMPORARY` on the database from `PUBLIC` and from the
   runtime role; this affects every role that relied on `PUBLIC` for it, so give
   `TEMPORARY` back by name to any other role of that database that needs temporary
   tables. It prints one JSON line (`migrated_version`, `runtime_role`,
   `security_floor`, `security_floor_raised`) and never a URL. Every statement is idempotent:
   run it after every install, upgrade and restore. A refused role (a superuser, a member of
   the owner or of a superuser role, a role that may create roles, `CREATE` on the database, a
   function the runtime role owns, an audit trigger function without a pinned `search_path`
   (migration `0092` pins it), a view over an audit table, a `SECURITY DEFINER`
   function, an `audit_*` table without a rule, a relation the owner role does not own,
   membership of the database owner or of a role with `TEMPORARY`, or `TEMPORARY` that
   the revoke could not take away because the owner role does not own the database)
   fails with `database runtime role refused: <reason>` and applies nothing. In the last
   case, either make the owner role the database's owner (`ALTER DATABASE … OWNER TO
   shapebox_owner`) or have the administrator run `REVOKE TEMPORARY ON DATABASE …
   FROM PUBLIC` (and from the runtime role), then run it again.
5. Start the control plane. With the split it **does not migrate**. In one read-only
   transaction it checks that `database_url_file` logs in as `database_runtime_role`, that
   the role passes the checks of step 1, and that it holds exactly the privileges above:
   any extra privilege on an audit table, any `TRUNCATE`, `REFERENCES` or `TRIGGER`, or
   `CREATE` on the schema (held directly or through `PUBLIC`) refuses the start with
   `database runtime role refused: runtime role … holds …`, `TEMPORARY` on the database
   with `… may create temporary tables …`, and a missing one with
   `… lacks privileges (…); run shapebox db migrate`. The audit writer then fixes the schema
   that holds the audit tables to the one the connection selects at start, and names
   `audit_events` and `audit_chain_head` qualified by it in every statement, with or
   without the split, so neither a later `search_path` nor a temporary table in a pooled
   session can redirect its writes. It then requires the schema to be at
   this release (`database schema is not current for this release; run shapebox db migrate`).
   With the split, `shapebox bootstrap` checks the migration ledger first,
   then verifies the runtime login and grants before preparing a token file.
   The same checks apply to `--renew-expired`. Correct the configured login or
   reconcile its privileges before retrying. Bootstrap never migrates in this mode.

Without the split, nothing changes: the control plane and `shapebox bootstrap` migrate at start
as before, and every control-plane start logs one line beginning `audit_role_split: off:`.

`shapebox audit verify --config` uses `database_url_file`. The runtime role can append, so the
verifier refuses it without `--allow-writer`; use the read-only role of
[verifying the chain](#verifying-the-chain). Backups (`control-plane-recovery backup` and the
scheduled job) read through `database_url_file`, which the runtime role can do. A restore
logs in as the owner role; see
[disaster recovery](../runbooks/disaster-recovery.md#managed-postgresql-role).

### Moving an existing installation to the split

Plan a short stop of the control plane. Take a backup first.

1. Stop the control plane.
2. As an administrator, create `shapebox_owner` as above and hand it everything the
   current role owns in the control plane's database, including the database itself:

   ```sql
   -- connected to the control plane's database
   REASSIGN OWNED BY <current_role> TO shapebox_owner;
   ```

   If `<current_role>` is the server's bootstrap superuser (for example `postgres` in
   development Compose), do not reassign: create a new database as in step 1 of
   [set up](#set-up) and move the data with a backup and restore
   ([disaster recovery](../runbooks/disaster-recovery.md)) instead.
3. If the current role is to become the runtime role, take away what it must not have:
   `ALTER ROLE <current_role> NOSUPERUSER NOCREATEDB NOCREATEROLE;` and revoke any membership
   listed in step 1. Otherwise create `shapebox_cp` and write its URL into
   `database_url_file`.
4. Write `migration_database_url_file` and the two configuration keys, run
   `shapebox db migrate --config …` as its owner, and start the control plane. The run revokes
   `TEMPORARY` on the database from `PUBLIC` (step 4 of [set up](#set-up)); if the owner role
   does not own the database it refuses instead, and step 2's `REASSIGN OWNED` is what makes
   it the owner.

An installation already on the split before
[SEC-91](../security/findings-register.md#sec-91) needs nothing extra: the upgrade's
`shapebox db migrate` revokes `TEMPORARY`, and a control plane started before that run is
refused with `… may create temporary tables …; run shapebox db migrate as the database
owner`.

An older release refuses the two configuration keys (unknown fields). To roll back, remove
them, point `database_url_file` at the owner role, and start the older control plane.

## Configuration

`audit_head_lock_timeout_ms` is optional, from 100 to 60,000, and has no default. It bounds
how long an audited action waits for the chain head. On timeout the action fails with a
retryable `503 temporarily_unavailable` and changes nothing. When it is unset, the wait is
bounded only by the request deadline. The design proposes 2,000 ms, but the value is part of
the open fail-closed question (design Q11).

## Checking a saved receipt offline

A reviewer can compare the original one-line output of `shapebox audit verify`
with a separately retained `receipt_sha256` without receiving a database
URL or event rows. Use the digest saved at verification time. Taking it
from the same file under review cannot detect a replacement of both the
receipt and its digest.

```sh
shapebox audit verify-receipt --receipt /absolute/path/audit.json \
  --sha256 "$EXPECTED_RECEIPT_SHA256"
```

Supply the original JSON line in a regular file owned by the reviewer,
with a single link, no group or other write permission and at most
8,192 bytes. Leave the field order and spacing unchanged. The final
newline is optional. The digest covers the nested receipt, so hashing
the entire file produces a different value.

| Exit | Reviewer action |
| --- | --- |
| 0 | Read the matching `pass_unanchored_tail` receipt. Check the range, event count, writer role and limitations. Zero events means no rows were checked. |
| 4 | Preserve the matching failure receipt and follow the [failed verification procedure](#verifying-the-chain). |
| 1 | No receipt was printed. Check the supplied digest, file permissions and original format before relying on the evidence. |

This compares a saved summary. The digest cannot identify the database,
its contents or the person who ran the command. Different chains can
produce identical summary fields. For current chain verification, run
[`audit verify`](#verifying-the-chain) against the database. The
[existing limits](#what-it-cannot-detect-yet) still apply.

## Checking event age without pruning

Use the [audit reader](#verifying-the-chain) against the database being
reviewed, including after a restore. Check the PostgreSQL clock against a
trusted time source first. A writer role, a partial range and a caller
supplied cutoff are refused.

```sh
shapebox audit check-retention --database-url-file /etc/shapebox/audit-reader.url --timeout 10m
```

The command verifies the full chain and counts events in the same read-only
snapshot. It takes one PostgreSQL clock reading (`checked_at`) and subtracts
400 elapsed days of 24 hours each. Events at or before `cutoff_inclusive`
count toward `at_or_beyond_400_days`. An account deletion or restore never
restarts the clock. The report counts every event, including any subject
to a hold, without exposing row contents. It does not evaluate holds,
determine which accounts were deleted or authorize deletion.

The report splits `at_or_beyond_400_days` into two counts in chain order.
`expired_prefix` counts consecutive expired events from the first row.
The first event newer than the cutoff, including a future-dated event,
ends that prefix. `blocked_expired` counts expired events after that point.
For example, ages of 401, 399 and 402 days give one event in each count.
A prefix alone cannot cover all expired events in that case.

For advance notice, add `--warn-within 240h` to the command above. Choose a
positive duration in whole microseconds up to `9600h` (400 days). The extra
`due_within_window` count covers events whose deadlines fall after
`checked_at` and at or before `warning_through_inclusive`. The latter is the
snapshot clock reading plus the requested duration. The same verified scan
counts every matching event regardless of sequence order. It excludes
overdue and future-dated events from this count.

For example, a 390-day-old event falls within a ten-day warning window,
even if the account was removed today. An event exactly 400 days old
already counts as expired. A nonzero warning count returns exit 1 with
the complete report so monitoring can alert before expiry. The option
does not schedule future checks. Repeat the command often enough to allow
time for review. Omitting the option preserves the previous output and
exit behavior.

For a review of the prefix boundary, add `--checkpoint-candidate` to the
command above. The default JSON stays unchanged for strict readers.
When the prefix is nonempty, the additional `checkpoint_candidate` object
reports the last consecutive expired row's `seq` and hexadecimal SHA-256
`row_hash`. If another row follows, `first_retained_seq` gives its sequence.
That row's verified `prev_hash` matches the candidate digest. When the
entire snapshot is expired the candidate names the head and omits
`first_retained_seq`. An empty prefix yields no candidate, even if later
rows have expired. A broken chain yields no report.

This is an unsigned, unanchored observation from the same snapshot.
Keep it private. The command creates no checkpoint and exports nothing.
An operator still needs independent evidence before relying on any
boundary for [retention](../design/audit-log.md#43-storage-and-retention).

These counts describe age only. The report always returns `hold_status`
as `unknown` and `deletion_authorized` as `false`. Review holds separately
even when every event belongs to the prefix.

| Exit | Operator action |
| --- | --- |
| 0 | No events are expired, future-dated or within a requested warning window. Check `events` for the number examined. An empty chain gives no event evidence. |
| 1 with a complete JSON report | Review upcoming deadlines, expired events and `future_dated` events with the deployment owner. Check clock corrections and restore history. Respect any holds and preserve the chain. |
| 1 without a complete report | Resolve the usage, role, database or output error and repeat the check. |
| 4 | Chain verification failed. Follow the [failed verification procedure](#verifying-the-chain) before relying on timestamps. |

The result describes one snapshot. The [hash-only limits](#what-it-cannot-detect-yet)
apply to `chain`. Automatic expiry and account erasure remain unimplemented.
The [400-day policy](../design/audit-log.md#44-personal-data-and-gdpr-style-deletion)
covers pseudonymous audit events after account deletion. Review other stored
data separately. Never disable database guards or edit rows to clear an alert.

## Compare detached checkpoints

Use this comparison only if you already have a complete, current set of
independently retained signed checkpoints for the initial unpruned epoch.
Shapebox does not yet issue these in production. Without that evidence,
use the hash-only check above and record the missing proof.

Obtain the installation ID, initial Ed25519 public key and SHA-256 digest
of the **entire current file** from trusted custody outside the database.
Compare the SHA-256 fingerprint of the raw public key with the independently
retained initial fingerprint before use. Supply the raw public key, not
its fingerprint. Each of these three values uses 64 lowercase hexadecimal digits.
Never compute the expected digest from the copy under examination. An
older matching file and digest can conceal a missing final checkpoint.

```sh
shapebox audit verify-checkpoints \
  --database-url-file /protected/audit-reader.url \
  --installation-id "${installation_id:?}" --public-key "${initial_public_key:?}" \
  --checkpoints /protected/checkpoints.ndjson --sha256 "${current_set_sha256:?}"
```

Use a read-only role and an absolute path to a caller-owned regular file
with a single link, protected against group and other writes. The command
reads at most 80 MiB and 131,072 records. Each line contains one JSON object
of at most 4,096 bytes. Use LF or CRLF and an optional final newline.
The digest covers every byte, including line endings. A compact file with
115,200 records passed the 400-day five-minute cadence test. Additional
event-triggered checkpoints may exceed capacity. Allow memory for the
file and two decoded copies of the records. If the set exceeds either
limit, stop and retain it intact. Do not truncate or split it.

- Supply positive integer `seq` and `created_micros` (Unix microseconds).
  Sequence numbers must increase.
- Supply nonzero lowercase hex `installation_id`, `row_hash`, `key_id`,
  `mac_key_id` and `signature`. Each encodes 32 bytes except the 64-byte
  signature. The [signing format](../design/audit-log.md#detached-checkpoint-verification-on-15-december-2026)
  binds the installation to each checkpoint.
- Include `next_key_id` and `next_public_key` together for a signing key
  change. Include `next_mac_key_id` for a MAC key change. Omit unused fields.

| Output | Exit | Operator action |
| --- | --- | --- |
| `pass` | 0 | Record the signed sequence and the independently checked file digest. |
| `pass_unanchored_tail` | 0 | Investigate the unsigned event count. A rewritten or shortened tail may pass. |
| `fail` | 4 | Preserve evidence and investigate the reported sequence and failure kind. Coverage is unknown. |
| Input, role, database or output error | 1 | Correct the error and repeat. Discard incomplete output. |

This report is separate from the hash-only receipt. All comparisons leave
`mac_checked` false. No result authorizes pruning or proves freshness.

### Compare the retention boundary

Add `--retention-boundary` to the command above to inspect event ages and
signed coverage in one read-only database snapshot. With neither retention
option the JSON stays unchanged. A failed verification omits the retention report.

Read `retention.expired_prefix` as the count of consecutive events starting
at sequence 1 that are at least 400 days old. Events past the cutoff after a
younger event appear in `retention.blocked_expired`. If the prefix is empty,
there is no `retention.checkpoint_candidate` and `retention.exact_boundary`
is false. Otherwise, compare the candidate sequence and digest with the
independently retained record. Only a verified checkpoint at that exact
sequence sets `exact_boundary` to true. A later signature can yield a
top-level `pass` while the boundary remains unsigned.

The nested `chain` field describes the hash-only scan. Use the top-level
result and unsigned event count for signature coverage. Hold status remains
unknown and `deletion_authorized` stays false in every case.

### Test a proposed retention cut

Use `--proposed-cut SEQ` on `audit verify-checkpoints` to model removing
events through sequence SEQ, inclusive. Supply a decimal sequence without
signs or leading zeros. Use `0` to keep every event. Choose one review
mode per invocation. The command refuses to combine a proposed cut with
`--retention-boundary`.

The database snapshot must have a signed head. A nonzero cut also needs
a signature at the exact proposed sequence. An unsigned tail or missing
signature fails verification and omits the proposed cut report. Use the
complete independently retained history. Never shorten it to obtain a pass.

In the `proposed_cut` object, check both `would_remove_younger` and
`would_keep_expired`. For example, with event ages of 401, 390 and 402
days in sequence order, a cut through sequence 2 would remove one younger
event and leave one expired event. Both counts can be positive even when
the signatures pass. Escalate either count and any `future_dated` events.
The database clock determines ages at the snapshot. Hold status remains
unknown. This command never deletes events or authorizes deletion.

### Require an exact match to the event ages

For an automated rehearsal, add `--require-exact-age-cut` to
`audit verify-checkpoints` or `audit review-retained` with
`--proposed-cut`. After a successful signed replay, the command exits
with status 1 and withholds the report and any row pin if the cut would
remove a younger event, leave an expired event or if the snapshot
contains a future event. Omit the option for diagnostic counts. Existing
signature and chain failure handling still applies.

Require exit status 0 and top-level `exact_age_cut: true` together.
The check uses the snapshot clock or the offline `--checked-at` value.
An event exactly 400 elapsed days old is due. A cut that keeps every
supplied event can match when none are due. On a retained suffix, the
check covers only events after the supplied previous boundary.
A match cannot establish clock accuracy, export freshness or hold status.
It never authorizes removal.

The [paired command test](../../cmd/shapebox/audit_age_cut_integration_test.go)
uses a disposable signed history and a separately serialized copy of the
database rows. It compares both reports using the same head, checkpoint
digest, row digest and database observation time. For a conflicting cut
it obtains those pins from the diagnostic report and requires both strict
commands to withhold output. The database keeps every event.

To repeat all seven cases, set `SHAPEBOX_TEST_DATABASE_URL` to a disposable
PostgreSQL test server using its test superuser for fixture setup. Check
that each `age_cut_` subtest runs. A skipped fixture provides no evidence.

```sh
go test -race -tags integration -count=3 -v ./cmd/shapebox -run '^TestAuditCheckRetentionPostgreSQL$/^age_cut_'
```

### Rehearse a later cut in PostgreSQL

For an initial-epoch chain, add both `--previous-boundary N` and
`--proposed-cut M` to the database command above. Obtain N independently.
It identifies the last event excluded from this review. Use positive
decimal sequences without signs or leading zeros. N must be less than
`9223372036854775807` so the next sequence is representable. Choose M
from N through the signed database head, inclusive. Set M equal to N to
keep all remaining events. Supply the entire fresh checkpoint history,
including signatures at N, M and the database head.

If no rows follow N and the database head precedes that signed boundary,
verification fails with `head_mismatch` at the first missing sequence
(exit 4). Preserve the evidence and investigate the discrepancy. A head
at N can pass with zero remaining events if its hash matches the signed
checkpoint.

The read-only transaction starts with the signed hash at N and checks
the next event against it. Counts cover only rows after N, even if the
database still contains earlier rows. For example, with signed boundaries
at 100 and 105 and a signed head at 112, the report covers 12 events and
models removing five. The top-level `last_signed_seq` is 112. A passing
result says nothing about the contents or erasure of the first 100 events.
It grants no deletion authority. For a local file instead, use the
[offline review](#review-a-retained-suffix-offline).

### Review the restored source

Keep the restored database fenced. Run this review before any new append
and only for the initial unpruned source epoch. Use the source installation
ID, initial public key and complete current checkpoint history from
[trusted custody](#compare-detached-checkpoints). Include signatures made
after the backup. Point the read-only connection at the restored database.

**Independently verify the backup manifest and establish which signed
checkpoint belongs to that backup.** If the association is uncertain, stop.
Never infer the checkpoint from the restored database. Supply exactly
that one record in a separate file (at most 4,096 bytes plus optional
LF or CRLF). Both checkpoint paths must be clean absolute paths to
caller-owned regular files with one link, no final symlink and no group
or other permissions. Obtain the backup checkpoint file's SHA-256 digest
from independent custody. `--backup-sha256` covers the checkpoint file bytes,
including line endings. The manifest digest cannot substitute for it.
Shapebox does not read the manifest or establish this association.

```sh
shapebox audit review-restored-source \
  --database-url-file /protected/restored-audit-reader.url \
  --installation-id "${installation_id:?}" --public-key "${initial_public_key:?}" \
  --checkpoints /protected/checkpoints.ndjson --sha256 "${current_set_sha256:?}" \
  --backup-checkpoint /protected/backup-checkpoint.ndjson \
  --backup-sha256 "${backup_checkpoint_sha256:?}"
```

The optional `--timeout` defaults to `10m` for signature and database
checks after reading the inputs. A `pass` (exit 0) means the restored
chain ends at `backup_seq` and the supplied signatures verified. Check
`checkpoints_sha256` and `backup_sha256` against your independent pins.
Review `lost_with_source` and `retention` even on success. For a backup
at sequence 3 with later signatures at 4 and 6, the count is **two
checkpoints**, with `first_seq` 4 and `last_seq` 6. All three fields are
zero when there are no later signatures. The review cannot establish how
many events were lost. Event ages cover only restored rows. Escalate
overdue or future-dated events. `mac_checked` stays false.

On verification failure (exit 4), preserve both files and investigate
the mismatch. For an input, role, database or I/O error (exit 1), correct
the problem and repeat. Discard incomplete output. Never shorten the
history to obtain a pass. The command neither starts a new epoch nor
authorizes expiry or deletion.

A valid chain can coexist with an outdated account lookup. If the backup
predates an account removal, follow the [account review](../runbooks/disaster-recovery.md#account-changes-after-the-backup)
before reopening access. Reusing an email never reassigns an event's actor ID.

### Review evidence before expiry

The [400-day approval](../design/audit-log.md#44-personal-data-and-gdpr-style-deletion)
covers pseudonymous events after account deletion. Count from each event.
Other personal data needs separate review. Automatic expiry remains open.

| Review question | Evidence available | Limit or action |
| --- | --- | --- |
| Does removing an account restart the clock? | [PostgreSQL test](../../internal/audit/retention_account_integration_test.go) kept the original ages of 401 and 390 days. | The fixture removes one account row. Full erasure still needs testing. |
| Can restore hide an overdue event? | [Restore test](../../internal/cprecovery/audit_retention_restore_integration_test.go) counted the 402-day event behind a 390-day event as blocked. | Escalate any blocked expiry. Removing an entire range could discard a younger event. |
| Is the exact boundary signed? | Check `exact_boundary` in the comparison above. | A signature on the head alone can leave this boundary unverified. |
| Would a proposed cut respect every event’s age? | The [offline rehearsal](../../internal/audit/expiry_test.go) checks the entire signed export and counts younger events in the proposed cut and overdue events left behind. | Any nonzero count or future event needs review. This library check cannot authorize deletion. |
| Would the retained events still verify? | [Offline tests](../../internal/audit/checkpoint_test.go) detected a rewritten chain at the next signed checkpoint and rejected loss of signed events. | This is a library test. An unsigned tail may change undetected. |
| Are later source checkpoints missing from a backup? | The [restore test](../../internal/cprecovery/audit_retention_restore_integration_test.go) checks sequences four and six separately after restoring through three. | Use the [restored source review](#review-the-restored-source) with an independently identified backup checkpoint. The [combined review](../reports/audit-restore-retention-2026-12-16.md) also counts event ages in the same snapshot. Never shorten the supplied checkpoint history to make ordinary verification pass. |
| Is deletion permitted? | Every current retention report returns `deletion_authorized: false`. | Do not remove rows. Independent export, hold review, restored epoch isolation and enforced expiry are still outstanding. |

### Rehearse a proposed expiry boundary offline

Run `go test ./internal/audit -run '^TestReviewExpiryBoundary' -count=1`
against synthetic events. This exercises the 400-day cutoff, a clock
correction and a future event. For example, cutting after the third
event in a sequence aged 401, 400, 399 and 402 days would remove one
younger event and leave one overdue. A signature on that boundary
does not resolve the age conflict.

A second rehearsal parses signed checkpoints at sequences 2, 4 and 6.
The first rotates the signing key and MAC key ID. The cut at 4 matches
the 400-day prefix. An unsigned cut at 3, a conflicting hash signed at
4 or reuse of either retired key identifier yields no report, even
with a matching signed head at 6.

The [mixed-age test](../../internal/audit/expiry_partition_test.go)
uses a small range by default. To model the [proposed million-row
partition](../design/audit-log.md#43-storage-and-retention), run

```sh
SHAPEBOX_TEST_AUDIT_MILLION=1 go test -count=1 -v -run '^TestReviewExpiryBoundaryMixedPartition$' ./internal/audit
```

In a local run with 1,000,002 synthetic events, the first 999,999
had expired. Event 1,000,000 was one microsecond short of 400 days.
After a simulated clock correction, event 1,000,001 met the cutoff
exactly. The signed boundary at 1,000,000 and the two remaining
events verified together. The age review still flagged one younger
event for removal and one expired event left behind. The test models
sequence ranges in memory and performs no database operations.

The [genesis review](../../internal/audit/expiry.go) needs the entire
initial epoch from genesis, an independently trusted observation time
and complete, fresh checkpoint history pinned to the installation and
initial public key. The export head and any nonzero proposed last removed
sequence must be signed. Boundary zero models keeping everything.
The verifier streams rows once, with the same checkpoint count limit
as the detached file reader. A successful replay can still report
age violations. The `chain` field covers hashes alone.

Use `--genesis` for the first cut. Supply every row from sequence 1
through the signed head. Use the [same file format and independent
pins](#review-a-retained-suffix-offline) as for a retained suffix.

```sh
shapebox audit review-retained \
  --installation-id "${installation_id:?}" --public-key "${initial_public_key:?}" \
  --checkpoints /protected/checkpoints.ndjson --sha256 "${current_set_sha256:?}" \
  --rows /protected/full.jsonl --rows-sha256 "${rows_sha256:?}" \
  --head-seq "${head_seq:?}" --head-hash "${head_hash:?}" \
  --genesis --proposed-cut "${proposed_cut:?}" --checked-at "${checked_at:?}"
```

Choose exactly one of `--genesis` and `--previous-boundary N`. Only
`--genesis` accepts `--proposed-cut 0`. It counts every supplied event
and omits `previous_boundary` from the report. Check `would_remove_younger`,
`would_keep_expired` and `future_dated` even when verification passes.

For acceptance, establish the export’s provenance and clock accuracy,
resolve holds separately, and test expiry across mixed-age partitions
and restores in an isolated environment. Verify the retained suffix and
account erasure independently. This rehearsal changes no data and gives
no evidence of scheduled expiry or production key custody.

### Review a retained suffix offline

Use `audit review-retained` to rehearse a second cut on a synthetic
initial-epoch export. The command reads two local files and writes a JSON
report to stdout. It has no database connection, export or deletion step.

```sh
shapebox audit review-retained \
  --installation-id "${installation_id:?}" --public-key "${initial_public_key:?}" \
  --checkpoints /protected/checkpoints.ndjson --sha256 "${current_set_sha256:?}" \
  --rows /protected/retained.jsonl --rows-sha256 "${rows_sha256:?}" \
  --head-seq "${head_seq:?}" --head-hash "${head_hash:?}" \
  --previous-boundary "${previous_boundary:?}" --proposed-cut "${proposed_cut:?}" \
  --checked-at "${checked_at:?}"
```

Obtain the installation, initial key, complete checkpoint history digest,
row file digest, current head sequence and row hash, and previous boundary
from independent custody. Never derive expected values from the files under
review. Each hex argument uses 64 lowercase hex digits and must contain
at least one nonzero digit. Each digest covers the exact file bytes. Establish
freshness separately, since stale files can match stale expectations.
Supply a trusted UTC observation time in Go RFC3339Nano format, for example
`2026-12-16T00:00:00Z`. The command cannot establish clock accuracy.

To record independent expectations before checking a separately authorized
export, add `--rows-pin` to the database `verify-checkpoints --proposed-cut`
review. Use the same previous boundary for both commands, omitting it on
the database side for genesis. A successful fully signed review returns
`rows_pin.sha256`, `rows_pin.bytes` and `rows_pin.head_hash` for use with
`--rows-sha256`, `--rows-bytes` and `--head-hash`. Use `last_signed_seq`
and `proposed_cut.checked_at` for the head sequence and observation time.
Retain the report independently. The digest covers every row after the
previous boundary through the signed head, including any rows proposed
for removal. It uses UTC timestamps, the original PostgreSQL `details::text`
bytes and one LF after **each** object, including the last. An empty suffix
uses the SHA-256 of zero bytes and omits the offline byte-count argument.

To rehearse the files that would remain after a proposed cut, pass
`--rows-pin --require-exact-age-cut --retained-rows-pin` together.
The additional `retained_rows_pin` covers only sequences strictly greater
than the proposed cut, with the same encoding and signed head. An age
conflict withholds both pins. A missing head signature also prevents
publication. Keep the original `rows_pin` for the pre-cut comparison.

To independently reproduce the prediction offline, add
`--require-exact-age-cut --retained-rows-pin` to the original
`review-retained` command for the **pre-cut** file. Keep the same
observation time, previous boundary, proposed cut and signed head.
Compare all three fields of `retained_rows_pin` with the database report.
The input digest covers the exact supplied bytes. The predicted suffix
uses one LF per retained row even if the input lacks its last newline.
An age conflict or a failed input check produces no offline report.

Use each retention option once. Supply boolean switches by name or
with `=true`. Omit a switch to leave it off. Repeating the database
path or timeout in `check-retention` or `verify-checkpoints` fails
before the command reads the database.

For a separate `review-retained` replay of the hypothetical suffix, use
the retained pin's byte count, digest and head hash. Supply the original
signed history, head sequence and observation time. Set both
`--previous-boundary` and `--proposed-cut` to the proposed cut sequence.
For zero, use `--genesis --proposed-cut 0` instead. Require
`--require-exact-age-cut` again. A successful replay says nothing about
the physical removal of omitted rows. The hold status remains unknown
and deletion remains disabled.

The database command emits no events. Its digest describes a serialization
computed in the same read-only snapshot. Checkpoint signatures cover chain
hashes, so protect the report separately. This check grants no authority
to export data, remove rows or override holds.

Use absolute, clean paths to caller-owned single-link regular files with
no group or other permissions (mode 0600). Keep the containing directories
private. The file check refuses a symlink at the final component only.
Use the checkpoint format and limits above, including the full
history before the previous cut. The checkpoints must fit in memory.

The CLI streams the rows, with a default file limit of 64 MiB. For larger
exports add `--rows-bytes N` to either command. Use the exact positive byte
count from the independent export record, in decimal without leading zeros,
up to 64 GiB. A supplied count must match even for smaller exports. Omit
it for an empty suffix. The SHA-256 pin is still required. No report is
written until the chain, byte count, digest and file metadata pass.

Each JSON object is limited to 64 KiB, excluding the LF separator.
Encode each [audit.Row](../../internal/audit/canonical.go) exactly as Go
`json.Marshal` emits it, in declaration order with all fields, including
zero values. Byte slices such as `Details`, `PrevHash` and `RowHash` use
standard base64 strings or `null` for nil. Use UTC `OccurredAt` with
microsecond precision or coarser. Separate objects with LF. A final LF
is optional. Unknown, duplicate or reordered fields fail the check.
See the [synthetic example](../../cmd/shapebox/audit_retained_test.go)
or run `go test ./cmd/shapebox -run '^TestAuditReviewRetained'`.

For a retained suffix, use positive decimal sequences without leading zeros.
The previous boundary, proposed boundary and head must all be signed,
in that order. Equal boundaries keep the entire suffix. Supply every row
after the previous boundary through the head in sequence, or a zero-byte
row file when that boundary equals the head. The previous boundary must
be less than 9223372036854775807 so the next sequence is representable.

A pass verifies the supplied suffix against the signed history. Inspect
`proposed_cut.would_remove_younger`, `would_keep_expired` and `future_dated`
even on success. Counts cover only the suffix and include events exactly
400 elapsed days old as expired. Any input or verification failure yields
no report. The command cannot verify omitted rows, MACs, holds or erasure.
It never authorizes pruning.
