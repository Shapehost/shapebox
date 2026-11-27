# OPS-09 / OPS-18: which restore steps need a PostgreSQL superuser (2026-11-27)

Evidence for [OPS-09](../security/findings-register.md#ops-09) and
[OPS-18](../security/findings-register.md#ops-18). Measured on the lab host
(`labci-run.sh`, `LABCI_PG=1`): server `postgres:16.16-trixie`, client
`pg_restore (PostgreSQL) 16.16 (Debian 16.16-1.pgdg13+1)`, tree
`940dde02` (base `codex/network-retention-integration`) plus a throwaway
probe test that was not committed.

## Method

The probe migrated two sources with `migrations.Apply` as the server
superuser and took a real `cprecovery.Backup` of each: a named schema
(`backup_sched_<hex>`, the shape every existing DR test uses) and the
`public` schema of a separate database. For each archive it listed the
table of contents, rendered the full SQL script, and restored it into a
fresh `template0` database as five roles:

| Role | Attributes | Grant on the target |
| --- | --- | --- |
| `superuser` | the server superuser | — |
| `db-owner` | `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` | `CREATE DATABASE … OWNER` this role |
| `create-on-db-not-owner` | `NOSUPERUSER NOCREATEDB NOCREATEROLE` | `GRANT CREATE ON DATABASE` |
| `public-create-not-owner` | `NOSUPERUSER NOCREATEDB NOCREATEROLE` | `GRANT CREATE ON SCHEMA public` |
| `connect-only` | `NOSUPERUSER NOCREATEDB NOCREATEROLE` | none (PUBLIC's default `CONNECT`, `TEMP`) |

with three argument sets: the exact `pgRestoreArgs` invocation
(`--exit-on-error --single-transaction --no-owner --no-privileges`), the
same without `--exit-on-error`/`--single-transaction` (so every failing
statement is reported), and with ownership and privileges restored (no
`--no-owner`, no `--no-privileges`). It then ran `VerifyRestore` (the
scheduled restore check) as a `CREATEDB` non-superuser and as a role
without `CREATEDB`.

## What the archive contains

The table of contents of both archives holds only these entry types
(every entry matched; no other type appeared):

| Entry type | named | public |
| --- | --- | --- |
| `SCHEMA` | 1 | 1 (`CREATE SCHEMA public`) |
| `COMMENT` | 0 | 1 (`COMMENT ON SCHEMA public IS 'standard public schema'`) |
| `TABLE` / `TABLE DATA` | 111 / 111 | 111 / 111 |
| `FUNCTION` (all `LANGUAGE plpgsql`) | 42 | 42 |
| `TRIGGER` (ordinary table triggers) | 102 | 102 |
| `CONSTRAINT` / `FK CONSTRAINT` | 202 / 297 | 202 / 297 |
| `INDEX` / `VIEW` | 72 / 2 | 72 / 2 |

`pg_dump --schema=…` therefore writes **no** `EXTENSION`, `EVENT TRIGGER`,
`BLOB` (large object), `ACL`, `DEFAULT ACL`, `PUBLICATION`, `CAST`,
`COLLATION`, `ROLE` or tablespace entry: none exists in the migrations
(no `CREATE EXTENSION`, `EVENT TRIGGER`, `GRANT`, `OWNER TO`, `SECURITY
DEFINER`, RLS policy or untrusted language in `migrations/*.sql`), and
schema-scoped dumps never include database-level objects. The only session
settings in the rendered script are `SET statement_timeout`,
`lock_timeout`, `idle_in_transaction_session_timeout`, `client_encoding`,
`standard_conforming_strings`, `check_function_bodies`, `xmloption`,
`client_min_messages`, `row_security = off`, `default_tablespace`,
`default_table_access_method` and `set_config('search_path','',false)`;
all are user-settable. There is no `SET session_replication_role`
(`pg_dump` writes it only with `--disable-triggers`, which is not used):
triggers and foreign keys are post-data entries created after `COPY`, so
they never fire on restored rows. The only statements that name another
role are the `ALTER … OWNER TO` lines (to the source role, and to
`pg_database_owner` for `public`), which `--no-owner` removes.

## Results

Every failing statement, deduplicated (`N×` is the count):

| Archive | Role | Exact invocation | All errors (no `--exit-on-error`) | With owner and privileges |
| --- | --- | --- | --- | --- |
| named | superuser | **passes** | passes | passes |
| named | db-owner | **passes** | passes | 156× `must be able to SET ROLE "postgres"` |
| named | create-on-db-not-owner | **passes** | passes | 156× `must be able to SET ROLE "postgres"` |
| named | public-create-not-owner | `permission denied for database` | same, then 937× `schema … does not exist` | same plus the owner errors |
| named | connect-only | `permission denied for database` | same, then 937× `schema … does not exist` | same plus the owner errors |
| public | superuser | **`schema "public" already exists`** | that one only | that one only |
| public | db-owner | **`schema "public" already exists`** | that one only | plus 155× `SET ROLE` |
| public | create-on-db-not-owner | `schema "public" already exists` | plus `must be owner of schema public`, `permission denied for schema public`, then 111× missing relation | plus 155× `SET ROLE` |
| public | public-create-not-owner | `permission denied for database` | plus `must be owner of schema public` | plus 155× `SET ROLE` |
| public | connect-only | `permission denied for database` | plus `must be owner of schema public`, `permission denied for schema public`, then 111× missing relation | plus 155× `SET ROLE` |

| Restore check (`VerifyRestore`) | named | public |
| --- | --- | --- |
| non-superuser with `CREATEDB` | **passes**: 111 tables, 82 rows, scratch dropped | `pg_restore into the scratch database failed` (`schema "public" already exists`), scratch dropped |
| non-superuser without `CREATEDB` | refused at `CREATE DATABASE` with the misleading text "refused to create a database with the backup's encoding and collation" | same |

## Which steps need superuser

None. Per step:

- **Triggers** (102, ordinary table triggers): created by the table owner,
  which with `--no-owner` is the restoring role. No event trigger exists.
- **Extensions**: none in the archive.
- **`ALTER … OWNER TO`**: needs membership in the source role
  (`must be able to SET ROLE`), not superuser; `--no-owner` skips it and
  every object is owned by the restoring role. It is required for a
  non-superuser and is what a superuser restore already does.
- **`SET session_replication_role`**: not emitted.
- **Large objects**: none (schema-scoped dumps exclude them).
- **Grants to other roles**: none in the archive (`--no-privileges` is a
  no-op on it today and keeps any future ACL entry from naming source roles).
- **`CREATE SCHEMA <name>`**: needs `CREATE` on the target database (owner
  has it).
- **`public` schema**: `COMMENT ON SCHEMA public` needs ownership of
  `public` (in PostgreSQL 15+ `pg_database_owner`, i.e. the database owner).
  `CREATE SCHEMA public` fails for **every** role, including the superuser,
  because a fresh database already has `public`: a `public`-schema backup
  could not be restored or pass the restore check at all. That is a
  separate defect found here (registered as OPS-38), not a privilege
  problem.
- **plpgsql functions** (42): need `USAGE` on language `plpgsql`, which
  `PUBLIC` holds by default.
- **Restore check**: `CREATE DATABASE … TEMPLATE template0` with the
  backup's locale needs `CREATEDB` only; the creating role owns the scratch
  database and drops it `WITH (FORCE)` without superuser.
- **pg_restore flags**: `--single-transaction` and `--exit-on-error` need no
  privilege.

The managed-role model, its pre-flight checks and its tests are in the
[disaster-recovery runbook](../runbooks/disaster-recovery.md#managed-postgresql-role)
and the [backup-schedule runbook](../runbooks/control-plane-backup-schedule.md#1-scratch-server-role).

## Independent review (2026-11-27)

Lab host, `postgres:16.16-trixie` server, `pg_restore (PostgreSQL) 16.16`
client, PR head `6a40711b` and the review commits on top of it.

- **Only `SCHEMA public` is skipped.** `TestManagedRolePublicSchemaVariants`
  backs up a `public` source with a non-default schema owner, a custom
  comment, `REVOKE ALL ON SCHEMA public FROM PUBLIC` plus a grant (an
  `ACL - SCHEMA public` entry) and a table whose name contains a newline and
  imitates the `SCHEMA - public` line. pg_restore prints that name on one
  sanitized line, so the filter changes exactly one line. Restored as the
  superuser and as the managed role, the catalog, sequences and every row
  digest equal the source, and the custom comment is restored. The ACL entry
  is skipped by `--no-privileges` and the owner by `--no-owner`, as for a
  named schema.
- **Pre-flight.** It runs on the restore's own connection, after the
  read-only `targetPreflight` and before the first write. Each refusal's
  printed statement was run as printed by the superuser and the retried
  restore then succeeded: `ALTER DATABASE … OWNER TO` (named schema, no
  `CREATE`; `public` as a `NOINHERIT` member of the owner), `ALTER SCHEMA
  public OWNER TO` (`public` owned by a third role), `CREATE EXTENSION
  plpgsql` (dropped) and `GRANT USAGE ON LANGUAGE plpgsql` (revoked). No
  check is weaker than the restore: removing any one of them makes the
  restore fail inside `pg_restore` (after fencing) instead.
- **Unchanged paths.** A named-schema restore (superuser or not) passes
  exactly the old argv and never runs `pg_restore --list`; the only added
  step is the read-only privilege query.
- **Found and fixed (OPS-39, low).** The table of contents was read through
  `runTool`'s stdout, which is silently cut at 1 MiB. It is now written by
  `pg_restore --list --file` into the private 0700 temp directory;
  `TestRestoreListIsPrivateCompleteAndRemoved` covers completeness over
  1 MiB, 0600/0700 modes, cleanup, and no listing for a named schema.
- **OPS-38 severity raised to high.** Every default installation (no
  `search_path`) had no restorable backup. Since #682 the scheduled job
  reported it every day (`verify_restore` refused, so `AgentsCloudBackupFailed`
  and then `AgentsCloudBackupStale` fired); manual backups taken before that
  failed only at restore time.
- **Restore check with a `CREATEDB`-only role.** The scratch database is
  created by and owned by that role, and dropped by name and recorded OID
  (`dropScratch`, unchanged from #682); `TestManagedRoleRestore` and the
  scheduled job leave no `ac_backup_verify_*` database behind.
- **Mutants.** 17 of 18 killed. The survivor removes the restore check's
  privilege query on its own scratch database, which the checking role
  created from `template0` and therefore always owns, `public` and plpgsql
  included; it is equivalent today.
