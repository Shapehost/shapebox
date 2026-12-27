# Scheduled control-plane backups: configure, verify, restore (OPS-03)

This runbook covers the scheduled job that backs up the control-plane
metadata database: `control-plane-recovery scheduled-backup`, run daily by
`shapebox-control-plane-backup.timer`. It builds on the
[disaster-recovery runbook](disaster-recovery.md), which stays authoritative
for the backup format, key export and the fenced restore.

**Status.** The [R8 installation](../reports/r8-fresh-install-drill-2026-12-10.md#4-scheduled-backup-pass)
verified a manually started, sealed backup with a local test hook.
An automatic timer firing, delivery to independent storage and an
[installed DR drill](control-plane-dr-drill.md) using retained scheduled
entries still need evidence.
The off-site destination (D-05) and the retention policy (D-06) are
operator decisions this product does not make: the job ships with **no**
retention defaults and **no** off-site destination.

## What is and is not backed up

| State | Where it lives | Backed up by | Notes |
|---|---|---|---|
| Control-plane metadata (users, projects, nodes, machines, operations, publications) | PostgreSQL, the schema the database URL selects | This scheduled job (`backup` + restore check), or a manual `control-plane-recovery backup` | Consistent `REPEATABLE READ` snapshot (`internal/cprecovery/backup.go`) |
| Node enrollment CA certificate and key, execution signing key | Files named by `node_ca_*_file`, `execution_signing_key_file` | `control-plane-recovery export-keys`, by the key custodian, once per custody rotation | **Not scheduled on purpose**: the bundle is useless without the wrapping key, and keeping the wrapping key on the host would defeat separate custody (D-04). Every scheduled backup records the keys' public identity, so a takeover restore refuses a bundle that does not match, and a fenced restore (which never opens the bundle, OPS-05 K1) refuses to start with these keys |
| Remote publications (snapshot artifacts) | The publication object store | Referenced by `artifacts.json`, not copied | Durability of the store itself is D-05 |
| Dashboard and preview TLS keys, OIDC client secret, database credentials | Installation secret files | Not backed up | Reissued for a restored installation ([what a complete backup consists of](disaster-recovery.md#what-a-complete-backup-consists-of)) |
| Publication backend file and its credentials | Custody | Not backed up by the product | Kept with the wrapping key; needed to verify and restore artifacts |
| Node state: identity and key (`DATA/service-agent/identity.json`), sequence and command journals, `revoked.json`, install journal, helper records | Each node host | Not backed up | A lost or replaced node is **re-enrolled** with a new identity ([nodes](../operator/nodes.md#re-using-a-revoked-host)). Copying a node's private key would let two hosts present one identity. A fenced restore revokes every node anyway |
| Local disk snapshots and locally suspended checkpoints | Node data directory | Not backed up | Bound to their host and helper records; checkpoints hold guest RAM (tenant secrets). The durable path is a remote publication. Lost with the host |
| Running machines (RAM) | Node | Never | |

## How one run works

1. Takes the root's lock (`.lock`, `flock`); a second run refuses.
2. Runs `backup` into a new entry `BACKUP_ROOT/cp-YYYYMMDDTHHMMSSZ`.
3. `verify_files`: re-hashes every file against `manifest.json` and checks
   the migration identities (`verify-backup` without artifacts). No stage
   reads the remote publications the backup references: run `verify-backup
   --publication-backend` yourself, and use its duration to size the restore
   `--timeout` ([DR runbook](disaster-recovery.md#artifact-verification-time-and---timeout)).
4. `verify_restore`: creates a database named `ac_backup_verify_<32 hex>`
   on the scratch server with the backup's encoding and collation, runs the
   same `pg_restore --single-transaction --exit-on-error --no-owner
   --no-privileges` as a real restore, re-checks the migration rows and
   compares the catalog, per-table row counts and SHA-256 digests, publication
   references and excluded counts with the backup. [Cleanup](#scratch-cleanup)
   checks the recorded name and OID, drops the matching database by name
   and verifies that both identifiers are absent.
5. `seal` (only with `encryption_key_file`): writes `backup.sealed`, re-reads
   it, checks each member against the manifest, then removes the plaintext
   files.
6. `record`: writes `verification.json` last. Only an entry with a valid
   record counts as verified.
7. Runs the off-site hook, if configured (sealed entries only).
8. Applies retention, writes `status.json` (`0600`) in the root and the
   metrics textfile (`0644`) if configured.

The command exits non-zero when the run did not produce a verified entry or
the status could not be written. All output is fixed text and digests:
no credentials, URLs, key material or row data.

## Offline format 4 lab review

For G-DR1, the [planner](../../scripts/lab/release_n_backup_plan.py) at
`3ebe3a2da` checks a proposed schedule for a fresh lab installation.
Use an absolute physical path to a private, reviewer-owned `0700` directory
without concurrent writers. Include exactly two single-link regular files
owned by the reviewer, each mode `0400` or `0600`.

- `installer.json` (up to 1 MiB) holds the exact successful
  [installer review](../../scripts/lab/release_n_lab02_install_v4.py) stdout.
  Retain its `review_sha256` field independently.
- `budget.json` (up to 4 KiB) holds the approved `rev`, `record_sha256`,
  all five [retention fields](#3-schedule-configuration) under `retention`
  and four positive integer byte counts below. Retain the SHA-256 of
  this file independently. See the [synthetic budget](../../scripts/lab/test_release_n_backup_plan.py).

Set `entry_bytes` high enough for the larger of one plaintext entry and
its sealed copy, including metadata and filesystem overhead. Allow at
least twice that bound in `staging_bytes`. Both copies coexist before
pruning. On the empty backup filesystem,
`free_bytes` must cover `max_total_bytes + staging_bytes + reserve_bytes`.
Account separately for scratch databases, failed attempts and other users.

Require `daily >= 2` and a cap of at least 1 GiB and twice `entry_bytes`.
Confirm **two retained verified entries with distinct UTC dates** from the
database `snapshot_at` values. Two same-day runs compete for one daily
slot even when directory names or scheduler dates differ. The byte cap
can still evict the older date. The [retention tests](../../internal/cprecovery/schedule_plan_test.go)
cover both cases.

```sh
python3.12 -IB scripts/lab/release_n_backup_plan.py --fixture "$DIR" \
  --review-sha256 "$REVIEW_SHA256" --budget-sha256 "$BUDGET_SHA256"
python3.12 -IB scripts/lab/test_release_n_backup_plan.py
go test -count=1 -run '^TestLabScheduleSnapshotDates$' ./internal/cprecovery
```

Only the nested [schedule](../../scripts/lab/testdata/release_n_backup_schedule.json)
uses the product configuration schema. It specifies sealing and metrics,
omitting the off-site hook and custody identity. The result remains
`applicable: false`. It relies on the earlier release verification,
measures no host capacity and installs nothing. G-DR1 still requires
reviewed installation and rollback steps, independent pins and live evidence.

## Configure

### 1. Scratch server role

The restore check needs a PostgreSQL role that may create databases, and
nothing else. Do not use the application role and do not use a superuser:

```sql
-- On the scratch server (the control-plane server itself is acceptable).
-- Keep other administrators from renaming or replacing scratch databases.
CREATE ROLE shapebox_backup_verify LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '<generated>';
```

That is enough on a managed PostgreSQL service too (OPS-09, OPS-18). The role
owns each scratch database it creates, which gives it everything the restore
needs there. After the restore clients close, the owner issues a plain
`DROP DATABASE`. PostgreSQL can wait for departing clients without asking
the verifier to signal privileged sessions. If a connection persists,
cleanup can fail. The job reports success only after verifying that both
the scratch name and the original OID are absent. Investigate remaining
connections and verify the identity before any manual cleanup. Keep the
verifier unprivileged. The check
runs the same privilege pre-flight as a real restore (see
[managed PostgreSQL role](disaster-recovery.md#managed-postgresql-role)), so
a passing check also proves the restore's statements apply as a
non-superuser owner. A role without `CREATEDB` is refused before anything is
created, with a typed `PrivilegeError`:
`role "<role>" lacks CREATEDB on role, …; as an administrator run: ALTER
ROLE "<role>" CREATEDB`. Before OPS-09 this failed at `CREATE DATABASE` with
a misleading encoding-and-collation message.

Scratch databases are created from `template0`, whose default `USAGE` on
`plpgsql` for `PUBLIC` a service cannot remove. Tested with PostgreSQL 16.16 on
the lab host only
(`TestManagedRoleRestore`).

The server needs the locale of the backed-up database (for example
`en_US.utf8`); the check refuses otherwise. Write the URL of a maintenance
database on that server into a protected file owned by the job's user:

```sh
install -o shapebox-cp -g shapebox-cp -m 0600 /dev/null /etc/shapebox/backup-verify.url
# contents: postgres://shapebox_backup_verify:<password>@db.internal:5432/postgres?sslmode=verify-full&sslrootcert=/etc/shapebox/db-ca.pem
```

### 2. Optional encryption key

Sealing protects entries at rest and is **required** for the off-site hook.
Generate a separate key (not the key-bundle wrapping key) and keep a copy in
custody: without it no sealed entry can be restored.

```sh
/opt/shapebox/bin/control-plane-recovery generate-wrapping-key --output /etc/shapebox/backup.key
chown shapebox-cp:shapebox-cp /etc/shapebox/backup.key   # the job must own it
```

Sealing covers the entry once the run finishes. During a run the plaintext
dump exists on the backup filesystem for minutes, and the removed plaintext
blocks are not overwritten: put the backup root on an encrypted filesystem
if that window matters.

### 3. Schedule configuration

`/etc/shapebox/backup.json`, owned by root, mode `0644` (it holds paths
and bounds only). Unknown fields are refused.

```json
{
  "version": 1,
  "server_config": "/etc/shapebox/control-plane.json",
  "backup_root": "/var/lib/shapebox-backup",
  "postgres_bin": "/usr/lib/postgresql/16/bin",
  "verify_database_url_file": "/etc/shapebox/backup-verify.url",
  "encryption_key_file": "/etc/shapebox/backup.key",
  "metrics_textfile": "/var/lib/shapebox-backup-metrics/shapebox_backup.prom",
  "custody_identity_file": "/etc/shapebox/custody-identity.json",
  "timeout": "1h",
  "retention": {
    "daily": 7,
    "weekly": 4,
    "max_total_bytes": 53687091200,
    "max_deletions_per_run": 16,
    "keep_failed_attempts": 2
  }
}
```

| Field | Required | Meaning |
|---|---|---|
| `server_config` | yes | The installed control-plane configuration; its database URL and authority key files are read as the control plane reads them |
| `backup_root` | yes | Existing `0700` directory owned by the job's user, outside any Git work tree. The shipped unit creates `/var/lib/shapebox-backup` |
| `postgres_bin` | yes | Real, root-owned directory with `pg_dump` and `pg_restore`, the same major version as the source server and the scratch server. The job refuses before writing anything if `pg_dump` is older than the source server, and its restore check refuses if `pg_restore` differs from the scratch server's major or is older than the backup's `pg_dump` (a PG 17 dump fails to restore into PG 16; [#710](https://github.com/Shapehost/shapebox/pull/710) review). Rule and measurements: [disaster-recovery.md](disaster-recovery.md#backup-procedure), [`pgversion.go`](../../internal/cprecovery/pgversion.go) |
| `verify_database_url_file` | yes | Scratch server URL file (above) |
| `encryption_key_file` | no | Seal every verified entry |
| `metrics_textfile` | no | `.prom` file for a node_exporter textfile collector; its directory must not be group/world writable |
| `custody_identity_file` | no | The public `custody-identity.json` that `export-keys --identity-output` wrote for the newest key bundle, copied here by the custodian (owned by root or the job user, not group/world writable). See [key bundle check](#key-bundle-check) |
| `timeout` | no | Whole-run limit, 1m–24h, default 1h |
| `retention.daily`, `retention.weekly` | yes | See [retention](#retention); `daily` 1–366, `weekly` 0–520 |
| `retention.max_total_bytes` | yes | Bound on the bytes of all entries, at least 1 GiB |
| `retention.max_deletions_per_run` | no | Default 16, at most 1,024 |
| `retention.keep_failed_attempts` | no | Default 2, at most 32 |
| `offsite.command`, `offsite.timeout` | no | See [off-site hook](#off-site-hook) |

The values above are an example, not a recommendation: the retention
policy is decision D-06.

### Key bundle check

The key bundle is not scheduled (see the table above), so nothing tells
the operator when it stops matching. That happens after any change of the
authority keys: a fenced restore, which makes fresh keys (OPS-05 K1), or a
CA or execution-key rotation. From then on a takeover restore of every new
backup refuses the newest bundle, and nobody finds out until a takeover is
needed (OPS-05 K6, [design §4.4](../design/authority-key-rotation.md#44-takeover-and-backups-across-rotations)).

```sh
# By the custodian, with every key export:
control-plane-recovery export-keys --config /etc/shapebox/server.json \
  --wrapping-key /CUSTODY/wrapping.key --output /CUSTODY/keys-YYYYMMDD.bundle \
  --identity-output /CUSTODY/custody-identity-YYYYMMDD.json
# Copy the public identity (not the bundle) to the control-plane host:
install -o root -g root -m 0644 custody-identity-YYYYMMDD.json /etc/shapebox/custody-identity.json
```

The identity file holds no private keys. It holds the bundle's public
header (key fingerprints, source origin, wrapping-key ID, creation time) and
the bundle file's SHA-256. With `custody_identity_file` set, every run that
produces a verified entry compares the key identity recorded in that
entry's manifest with the file. It uses the same comparison a takeover
makes when it opens the bundle. Re-export on each change to the active CA,
execution signer, verification CA or retired execution keys. The v2 bundle
and custody identity record any overlap, including public keys retained
through a restore receipt. Excluded signers also require v2. Keep the public CA certificate separately for
takeover. A change in the order of retired keys alone needs no new export.
The result goes into `status.json` as
`key_identity.result`:

| Result | Meaning | Run exit |
|---|---|---|
| `exported` | The bundle holds this entry's keys | 0 |
| `unexported` | It does not (`key_identity_unexported`): export the keys again and replace the file | non-zero; the verified entry is kept and counted |
| `unavailable` | The file could not be read or is malformed (`custody_identity_unavailable: …`) | non-zero; the verified entry is kept |
| `skipped` | The run produced no verified entry, so nothing was compared | non-zero (the run itself failed) |

An `unexported` or `unavailable` run keeps all verified backups, including
the last recovery point compatible with the previous bundle. Incomplete
attempts still rotate. The backup root may exceed its byte limit while
verified pruning is paused. Monitor free space and export the new bundle
promptly. Normal pruning resumes on the next verified run whose keys match
the configured custody identity. Without this optional file the scheduler
cannot detect key rotation and applies ordinary retention.

The textfile carries `shapebox_backup_key_identity_check_configured`
and `shapebox_backup_key_identity_unexported`, and
[`ShapeboxBackupKeyIdentityUnexported`](alerts.md#shapeboxbackupkeyidentityunexported)
fires on the second. Without the setting, `status.json` has no
`key_identity` and both gauges read 0. A release without this setting refuses a schedule
configuration that names it, because unknown fields are refused: that run
takes no backup at all, writes no status or textfile, and
`ShapeboxBackupNotRunning` and `ShapeboxBackupStale` fire after 26 hours. Update
the release before you add the field, and remove the field before you roll
the control-plane host back to a release without it.

### 4. Install the units

Both files ship in the signed release archive under `share/systemd/`.

```sh
install -m 0644 share/systemd/shapebox-control-plane-backup.service /etc/systemd/system/
install -m 0644 share/systemd/shapebox-control-plane-backup.timer /etc/systemd/system/
install -d -o shapebox-cp -g shapebox-cp -m 0755 /var/lib/shapebox-backup-metrics
systemctl daemon-reload
systemctl enable --now shapebox-control-plane-backup.timer
```

The service runs as `shapebox-cp` with the control plane's sandbox
(including a read-only `/run`,
[INS-45](../security/findings-register.md#ins-45)),
writes only its state directory and the metrics directory, and runs at low
CPU and I/O priority. The timer fires daily at 02:30 UTC with up to 30
minutes of random delay, and catches up after downtime (`Persistent=true`).

### 5. Alerts

Point a node_exporter textfile collector at the metrics directory and load
`packaging/prometheus/backup-alerts.yml` ([alerts runbook](alerts.md#backups)).

## Run once and check

```sh
systemctl start shapebox-control-plane-backup.service
journalctl -u shapebox-control-plane-backup.service -n 50
sudo -u shapebox-cp cat /var/lib/shapebox-backup/status.json
```

`status.json` has `"success": true`, the entry name, the snapshot time, the
manifest SHA-256, the restore check (`scratch_database_dropped: true`, table
and row counts), the stage durations and the retention result. Record the
first successful run's values in the installation record.

## Retention

Retention only looks at directories named `cp-YYYYMMDDTHHMMSSZ` in the root.

- **Verified entries** (valid `verification.json` whose listed files are
  present at their sealed sizes): sorted by database snapshot time. The job
  keeps the newest entry of each of the newest `daily` UTC days that have
  one, and the newest entry of each of the newest `weekly` ISO weeks. It then
  deletes the other verified entries, oldest first. If the remaining bytes
  still exceed `max_total_bytes`, it deletes the oldest kept entries until
  they fit.
- **The newest verified entry is never deleted**, whatever the policy or the
  size bound. If it alone exceeds the bound, the job keeps it and reports
  `over_bound`. **The entry the run just verified is never deleted either**,
  even when a skewed database clock gave it an older snapshot time than an
  earlier entry.
- **Changes during retention** — The job records the current entry's
  identity before invoking the off-site hook. If that entry disappears
  or changes by the retention scan, the job reports a refusal and keeps
  every verified backup. Before each planned deletion of a verified
  backup it checks the newest ranked entry and the current entry again.
  It checks both protected entries again at the end, even if the plan
  deleted only incomplete entries or had nothing to delete. A change
  stops the plan and triggers a new inventory for status only. The
  refreshed totals retain completed deletions and any deferred work.
  The job also rechecks each deletion target, including failed attempts.
  A refused or interrupted deletion also stops the plan. The job reports
  previous completed deletions, defers remaining actions and refreshes the
  inventory for status and metrics. A leftover payload without its record
  counts as incomplete. Check free space and the refusal log before the next
  run. A successful new backup can coexist with a retention alert.
  The job compares directory and file identities, names, modes, sizes,
  modification times and the decoded verification record. Never change
  files in the backup root while the job runs. These checks cannot
  detect every concurrent write or replace a restore test.
- **Future-dated entries**: a verified entry whose snapshot time is more than
  15 minutes after the job's clock (a database or host clock that was ahead)
  is not ranked, so it cannot hold the newest place and mask the staleness
  alert. It is never deleted, is counted as `future_dated` in `status.json`,
  is logged as `retention_future_snapshot` and raises
  `ShapeboxBackupRetentionIncomplete`. Fix the clock, then move the entry
  out of the backup root once newer backups exist.
- **Incomplete entries** include attempts without a record and backups
  whose files no longer match the recorded list or sizes. The job deletes
  those older than the newest verified entry. Newer ones, the failures
  since the last success, are kept up to `keep_failed_attempts` for
  diagnosis; older failures beyond that are deleted.
- **A failed run deletes no verified entry.** It only applies the
  incomplete-entry rules.
- **Root permissions** must remain exactly `0700` throughout the job.
  The scheduler checks the root before scanning, before each entry
  deletion and before writing status. If the root no longer qualifies,
  check the job log before relying on an older `status.json`. Keep other
  writers out of the root between checks.
- **Foreign entries** are never touched: a `cp-…` path that is a symlink,
  not `0700`, owned by another user, holds any file other than the
  backup's own, or holds a file that fails the restore reader's protection
  checks. Every file, including `backup.sealed` and `verification.json`,
  must be readable by the job, owned by its user, private, regular and
  single-link. Copy files to off-site staging instead of hard-linking
  them. Retention checks these properties before ranking entries and
  checks again before deleting an entry. A failed check during ranking
  keeps the affected entry from displacing the newest usable recovery
  point. A failed check before deletion preserves the entry for review.
  During removal the job keeps the original files and directory open.
  After each unlink it checks the directory identity and the remaining
  files before continuing. A replacement stops the deletion plan. Inspect
  the remaining entry before retrying. These checks still require exclusive
  use of the backup root.
  An unreadable or
  [inconsistent verification record](../reports/s32-retention-records-2026-12-14.md)
  also makes the entry foreign. Check that the scratch database was dropped,
  the restored row and table counts match the inventory, and the record
  describes the expected sealed or plaintext files. Retention checks digest
  format and file sizes. Use the restore procedure to verify the bytes.
  Foreign entries raise `ShapeboxBackupRetentionIncomplete`.
- **Bounded and logged.** At most `max_deletions_per_run` entries are
  deleted per run; the rest are reported as `deferred` and deleted by later
  runs. Each deletion removes `verification.json` first (so a half-deleted
  entry is never taken for verified), then only the known backup files,
  then the directory. Every deletion, refusal and deferral is one JSON line
  on stderr (the unit journal), for example
  `{"bytes":1048576,"event":"backup_deleted","name":"cp-20261120T023112Z","reason":"retention"}`.
  The reasons are `retention`, `size_bound`, `superseded_incomplete` and
  `failed_attempt_cap`.

## Off-site hook

There is no built-in off-site copy and no default destination. Choosing a
provider, bucket, region and its own retention (versioning, object lock) is
decision D-05/D-06. To copy entries somewhere, configure an executable:

```json
"offsite": {"command": "/usr/local/libexec/shapebox-backup-offsite", "timeout": "30m"}
```

- It runs only after a verified, **sealed** entry is recorded
  (`encryption_key_file` is required).
- The executable and its directory must be owned by root or the job's user
  and not group/world writable.
- It receives the entry directory as its only argument and in
  `SHAPEBOX_BACKUP_ENTRY`, plus `SHAPEBOX_BACKUP_NAME`,
  `SHAPEBOX_BACKUP_SEALED` (the `backup.sealed` path) and
  `SHAPEBOX_BACKUP_RECORD` (`verification.json`). The environment is
  otherwise empty except `PATH`, `LANG` and `LC_ALL`; the hook reads its own
  destination configuration and credentials. It runs in the backup unit's
  sandbox, where `/run` (with `/run/lock` and `/var/lock`) is read-only: take
  any lock in the backup state directory, not with `flock /var/lock/…`.
- Exit status 0 is success. Its stdout and stderr are discarded so a
  destination or credential cannot reach the journal; log from the hook
  itself (for example with `logger`).
- A hook failure or timeout alone leaves local backup success intact.
  The job records the hook result in `status.json` and uses it for
  `ShapeboxBackupOffsiteStale`. A failed or skipped copy can carry forward
  an earlier success from a valid status file. Duplicate fields, incorrect
  field casing or invalid UTF-8 invalidate that history. The previous
  hook result must also agree with its configuration and exit status.
  A reported success must fall within that run. A disabled hook can
  retain a valid earlier timestamp. Without another
  successful copy the reported last success timestamp is then zero.
  Check the hook logs and the destination before relying on an older copy.
  The destination manages its own retention.
- Before starting the hook the scheduler writes and syncs a private
  `.cp-<timestamp>.copy-pending` file beside the entry in the backup
  root. The hook still receives the two-file entry. Leave the marker
  alone. It records the expected sealed file digest. The scheduler
  clears its own marker only after rechecking the local seal and file
  identities. This also applies when the hook reports a failed copy.
- If the scheduler exits before that check, later retention scans treat
  the corresponding entry as foreign. They neither rank nor delete it.
  Stop the timer and confirm no copy or backup process is running.
  Preserve the entry, marker and independent original pins together
  for review. Check both copies against those pins and rehearse a
  restore in isolated storage before relying on either. Keep unresolved
  entries outside the active backup root before a downgrade. Older
  schedulers ignore the sibling marker. Never clear a marker to make
  an entry count as verified.
- Allow time for one more sequential read of the current sealed file
  after the hook exits. The job checks the seal against the original
  digest before pruning, even when the hook failed. If the local check
  fails or cannot finish within the job deadline, the job reports a
  local `record` failure and keeps earlier verified entries. A successful
  hook exit can coexist with this failure.
- When the original files remain in place and the seal digest differs,
  the job writes a private `seal-mismatch` marker. Later scans classify
  the directory as foreign and leave it alone. Preserve the files and
  investigate both copies. If the marker could not be confirmed or
  the entry changed identity, stop the timer before another run and
  review the affected entry separately. Normal inventory scans check
  metadata and sizes without rehashing historical payloads.
- The shipped unit allows network access through `RestrictAddressFamilies`;
  any other sandbox change the hook needs is a reviewed drop-in.

## Restore from a scheduled backup

1. Pick the entry: the newest verified one unless the incident says
   otherwise (`status.json` → `retention.newest_verified`). Keep the
   successful run’s `backup` name and `manifest_sha256` together in an
   independent record before the next run replaces the status file.
   Set `manifest_sha256` from the record for the **selected name**.
   A later run’s digest may refer to another entry. Stop if the record
   is missing or ambiguous. A digest read from the recovery copy cannot
   independently identify it.
2. For a sealed entry, decrypt it into a new private directory on the
   recovery host. This authenticates every frame and checks every member
   against the sealed manifest:

   ```sh
   control-plane-recovery decrypt-backup --sealed /COPY/cp-…/backup.sealed \
     --backup-manifest-sha256 "${manifest_sha256:?missing independent digest}" \
     --encryption-key /CUSTODY/backup.key --output /PROTECTED/restore/cp-…
   ```

   Decryption writes `manifest.json` only after authenticating the final
   frame and checking the archive and member digests. A failed or interrupted
   attempt can leave sensitive plaintext in the private output directory.
   Require a successful exit before using it. Keep failed output protected,
   dispose of it under your recovery policy and retry in a new directory.
   Never copy a manifest into a failed extraction.

   A plaintext entry is used directly.
3. Optionally prove it restores before touching the target:

   ```sh
   control-plane-recovery verify-restore --backup /PROTECTED/restore/cp-… \
     --backup-manifest-sha256 "${manifest_sha256:?missing independent digest}" \
     --scratch-database-url /PROTECTED/scratch.url --postgres-bin /usr/lib/postgresql/16/bin
   ```

4. Pass the same digest to `restore` with `--backup-manifest-sha256`.
   Continue with the fenced restore in the
   [disaster-recovery runbook](disaster-recovery.md#restore-procedure). It
   generates fresh keys and takes no key bundle or wrapping key; check the
   bundle in custody with `verify-key-bundle --backup-manifest-sha256` using
   that same digest. Only a takeover takes the bundle and wrapping key.

## Remaining gates

- **Off-site copy (D-05):** no destination is chosen and none is built in.
- **Retention policy (D-06):** the job enforces whatever the operator
  configures; the product commits to no RPO or retention.
- **Installed DR drill:** the [drill procedure](control-plane-dr-drill.md)
  has not been run on an installed host with this job's backups.
- **Node state:** not backed up by design (re-enrollment). That choice is a
  proposal for human confirmation, as is losing local checkpoints and local
  snapshots with their host.

## Scratch cleanup

Prevent concurrent database renames and replacements during verification
and manual cleanup. PostgreSQL checks the name and OID and executes
`DROP DATABASE` in separate statements.

If a scratch database was created, check `restore_check.scratch_database`
and `restore_check.scratch_database_dropped` in `status.json`. A false
flag means cleanup is unverified. Once the verifier has recorded the
OID, a cleanup refusal names the scratch database and OID first so both
fit in the scheduled status reason even if restore also failed. The
direct `verify-restore` error preserves both failures. Scheduled output can truncate the second failure. The cleanup stage can report
a recognized SQLSTATE without the server message. For example, 55006
means the object is in use. Inspect remaining connections and let them
drain before considering manual cleanup. A missing code gives no evidence
about the cause.

On the authenticated scratch server, inspect `pg_database` from the
maintenance database. With the recorded values in the psql variables
`scratch_name` and `scratch_oid`, run

```sql
SELECT datname, oid, pg_get_userbyid(datdba) AS owner
FROM pg_database
WHERE datname = :'scratch_name' OR oid = :'scratch_oid'::oid;
```

If neither identifier exists, no database needs removal. If the OID is
unknown, the owner differs or the identifiers disagree, investigate with
the database administrator. Never follow a rename automatically or drop a
database by name alone. Only remove the confirmed scratch database, then
repeat the query to verify both identifiers are absent.

## Backups of a restored installation

The job checks the receipt against the schema and migration prefix within
the exported database snapshot. These checks cannot distinguish copies
with identical schema names and migration history. Independently confirm
the database selection. Keep the receipt and authority files stable
throughout the backup. The job compares them again before publishing the
manifest. For legacy receipts without an installed pin, the job uses a
digest for that attempt only. It cannot certify the initial file.

If the final check fails, keep the previous verified recovery point.
Verify the installation and repeat the backup in a new directory.
