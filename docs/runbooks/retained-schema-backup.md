# Retained d03d schema backup before recovery migrations

`retained_schema_backup.py` is a narrowly scoped lab operator, not a general
backup service. It accepts only loopback PostgreSQL port 5432, database
`agents_cloud_test`, and original search path `node_smoke_614ebe8acf34` from the
protected retained `server.json`/`database.url`. It never bootstraps, migrates or
writes that schema. The database role must already be able to dump the schema
and create/drop a separate validation database; missing rights are a refusal,
not authorization to change grants.

Before invoking it, prove the exact lab boot, inactive ordinary node/helper and
absence of the original control-plane listener. Preserve original configuration,
keys, units and journals. Do not start historical CP until the backup receipt is
validated: CP startup applies migrations before listening.

On the isolated guest, run the reviewed source as root using the installed
PostgreSQL binaries' real directory (no symlink wrapper directory):

```sh
python3 /REVIEWED-SOURCE/scripts/lab/retained_schema_backup.py \
  --server-config /opt/agents-cloud-lab/service-split-3577d3e36f91/server.json \
  --output /ROOT-OWNED-PROTECTED-PARENT/d03d-backup-UNIQUE-ATTEMPT \
  --postgres-bin /usr/lib/postgresql/INSTALLED-MAJOR/bin
```

Discover the installed major and tool paths first; do not install or guess a
version. All directory ancestors must be root-owned and not group/world writable;
private input files must be regular, single-link root0600 files. The output
attempt must not exist. Its parent needs at least 1 GiB free. Credentials are
passed only through the child environment; DSNs, database stderr, keys, row data,
session cookies and CSRF tokens are never printed. Restrict operator access to
process environments and the backup directory as usual.

## Proof and failure behavior

The helper keeps an exported repeatable-read, read-only snapshot alive while
collecting the original inventory and making the custom-format `pg_dump`.
It creates one random `ac_restore_<32 hex>` database from `template0`, records its
name and OID, and restores the dump with one transaction and exit-on-error.
The archive retains original ownership/ACL metadata; validation restoration uses
`--no-owner --no-privileges`, so it does not claim recreated role/privilege behavior.

Independent verification compares database encoding/collation, relation and
column definitions, constraints, indexes, functions, triggers, sequence parameters
and sequence state, plus each table's row count and SHA-256 of sorted canonical
row JSON. No row payload leaves PostgreSQL. This avoids dump-byte comparisons
whose archive OIDs or timestamps can differ. Only ordinary tables, indexes and
sequences are supported; unsupported relation kinds or excessive inventory refuse.
Sequence state is not MVCC, so keep writers closed; a changed sequence fails
comparison rather than being represented as a coherent snapshot.

Limits are 240 seconds for the main attempt, 60 seconds per tool, 30 seconds per
inventory SQL statement, 512 MiB for tool-created files, 64 MiB of row JSON per
table, 512 schema relations and 16 MiB of captured metadata. Cleanup gets a
separate 20-second budget. The tool rereads the validation database's recorded OID
before dropping only that name, then verifies absence. `validated: true` requires
both restore proof and verified removal. Do not run concurrent database-admin
namespace changes during this operation.

The new protected directory retains `schema.dump`, durable
`restore-intent.json`, `restore-created.json` when OID capture succeeded, and a
sanitized `receipt.json` with stage, hashes and removal disposition. A failed
restore retains the backup and stage receipt. An uncertain create or changed OID
never triggers a guessed drop or automatic retry; retain that attempt and inspect
its exact namespace through the operator procedure. A cleanup error prevents a
validated result. Do not reuse an attempt directory or delete its evidence.

## Separate authentication prerequisite

Fresh root QGA collection `recovery-node-cert-inputs-20261117-1` reported the
retained node certificate expired at 2026-11-17 10:01:09 UTC. The same node is
`3b9ec0b588b958292a344dc3a44491f6`; installed server/node CA bytes match their
originals. The earlier CP-input collection reported matching operator origin,
session expiry 20:17:45.109143 UTC and server certificate validity through
2026-11-18 08:15:44 UTC. These are timestamped observations, not perpetual validity.

After the schema backup and reviewed historical CP startup, use the existing
[certificate-recovery prepare, administrator ticket and redemption flow](../node-certificate-recovery.md#explicit-cli-sequence)
through the [stopped-unit certificate selectors](ordinary-recovery-delivery.md#expired-node-certificate-through-the-stopped-unit) in the installed node UID/credential/bind context. Preserve node identity and
journals; do not edit keys or database sessions, enroll a new node, start ordinary
polling or claim qualification. Node certificate recovery is separate from backup
validation and typed resource cleanup.

## Local validation

The isolated, network-disabled PostgreSQL 17 fixture exercises real dump/restore,
shared-snapshot consistency under a synthetic concurrent table insert, a real
missing-dependency restore failure, and target removal. Additional tests cover
wrong-OID cleanup refusal, unsafe parent directories and strict connection parsing.
The OID substitution test injects the wrong observation; it is not an actual
concurrent administrator database replacement. The fixture container is removed.
No retained lab schema backup, migration or certificate recovery is credited here.

Final fixture command: `AGENTS_SCHEMA_BACKUP_FIXTURE=isolated-container
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3.12 -m unittest
test_retained_schema_backup -v` inside a new owned container: six passed in
1.176 seconds. Raw operator log
`retained-schema-backup-tests/fixture.log` SHA-256
`eb501fbe2cf838a86c313174fb29994c72e8def61462ed4af7da4f6452572e92`;
separate `fixture-cleanup.json` records removal. The test image combines cached
PostgreSQL 17 `748a18a54d38` with Python from cached Playwright `9bd26ad900bb`;
no network downloads or existing container changes. An initial fixture exposed
multiline PostgreSQL JSON catalog formatting; canonical JSONB output fixes it.
That earlier failed log remains `fixture-initial.log`.
