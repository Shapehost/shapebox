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
| `qualification.accept` | node | the SHA-256 of the node's certificate |
| `authority.node_ca.stage`, `authority.node_ca.retire` | administrator | the rotation generation and public CA identities only (SHA-256 of the certificate DER and of its key); retire also records the phase it left ([nodes](nodes.md#node-ca-rotation)) |
| `publication.holder.grant`, `publication.holder.revoke`, `publication.holder.rotated` | administrator | the holder ID, node, public destination identity (ID, config SHA-256, scope) and role; never a credential, and never the node's reported role ([publications](publications.md#credential-holders)) |

An HTTP event also carries the request's `X-Agents-Cloud-Request` ID and, for the user's own
actions, the auth session that authorized it. Actions taken before migration 0078 are
pre-chain: they stay in their own tables, and no event is backfilled for them.

Not recorded yet: refused logins and other refusals, the host CLI's direct database writers
(bootstrap, OIDC bind, local recovery, user provisioning), node-receipt completions, user
cancels and aborts, and the checkpoint operator routes. Design §8 lists each with the
question or slice it waits on.

## Verifying the chain

```sh
vmctl audit verify --database-url-file /etc/agents-cloud/audit-reader.url
vmctl audit verify --config /etc/agents-cloud/control-plane.json --allow-writer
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

## What it cannot detect yet

The result is never plain `pass`. There is no per-row MAC, no signed checkpoint and no
off-host anchor yet (design questions Q1, Q2 and Q4), so the receipt reports
`mac: unchecked`, `signatures: none` and `anchor: none`. Until those exist:

- a database writer who edits a row and re-hashes every later row is not detected;
- deleting the newest rows and resetting `audit_chain_head` to match is not detected.

The triggers on the audit tables stop application bugs. They do not stop the database role
that owns the tables (design Q12).

## Configuration

`audit_head_lock_timeout_ms` is optional, from 100 to 60,000, and has no default. It bounds
how long an audited action waits for the chain head. On timeout the action fails with a
retryable `503 temporarily_unavailable` and changes nothing. When it is unset, the wait is
bounded only by the request deadline. The design proposes 2,000 ms, but the value is part of
the open fail-closed question (design Q11).
