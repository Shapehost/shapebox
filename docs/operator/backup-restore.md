# Backup and restore

The procedure is the M7-01 runbook:
**[Control-plane disaster recovery](../runbooks/disaster-recovery.md)**. It is
authoritative. This page lists only the constraints an operator must plan for.
Status: source implementation with a local measured drill. No installed lab or
production restore is credited.

- **Tool.** `control-plane-recovery` (`cmd/control-plane-recovery`), with the
  subcommands `generate-wrapping-key`, `export-keys`, `backup`, `verify-backup`,
  `verify-restore`, `verify-key-bundle`, `decrypt-backup`, `scheduled-backup` and `restore`, plus
  the read-only `upgrade-check` ([upgrade](upgrade.md#control-plane)). It ships
  in the signed release archive as `bin/control-plane-recovery`; use the one
  from the same release as the installed control plane (for `upgrade-check`,
  the newer release).
- **Version match.** `backup` requires the database's `schema_migrations` to
  match the tool's embedded versions, names and checksums. Take and verify
  the backup before running `shapebox db migrate` or starting a newer
  control plane. Keep the matching recovery tool for each backup.
  `verify-backup` and `restore` compare the backup's migration list with
  their own. A tool built for schema 103 refuses a schema 102 backup and
  vice versa. Restore with the matching release into a fresh installation.
- **Backup identity.** Retain the SHA-256 of the completed `manifest.json`
  with its backup name under independent custody. With the current tool,
  pass that digest once as `--backup-manifest-sha256` to each applicable
  command (`decrypt-backup`, `verify-backup`, `verify-key-bundle`,
  `verify-restore` and `restore`). The flag is optional. Omitting it leaves
  the recovery point unbound to your [independent record](../runbooks/disaster-recovery.md#backup-procedure).
  Keep the manifest digest separate from the startup receipt digest below.
- **[Customer preview reservations](upgrade.md#customer-preview-reservations-0104).**
  Schema 104 preserves customer registrations, origins and prior binding
  generations. Protect the backup as customer metadata. A restored claim
  cannot establish current domain control. Keep customer previews off
  until independent records of later reservations and withdrawals agree
  with the restored history. Recheck ownership, installation identity,
  suffix policy and all gateways before serving a domain.
- **[Customer proof history](upgrade.md#customer-preview-proofs-0105).**
  Schema 105 also retains challenge commitments, validity windows and
  verification receipts. Compare all generations and later revocations
  against independent evidence. A restored pending challenge can have
  been spent after the backup. Require a fresh binding generation and
  new proof before any activation.
- **[Publication key ID reports](upgrade.md#publication-key-id-reports-0103).**
  From schema 103 the metadata dump can include SHA-256 digests of access
  key IDs. Treat these as sensitive identifiers. A restored report records
  the last observation at backup time. It cannot establish current provider
  access or replace the bucket credentials needed for artifact verification.
- **Schedule.** `shapebox-control-plane-backup.timer` runs
  `scheduled-backup` daily: backup, restore check into a scratch database,
  optional sealing, bounded retention and alert metrics
  ([scheduled backups](../runbooks/control-plane-backup-schedule.md)). It has no
  retention defaults (D-06) and no off-site destination (D-05). Source only;
  no installed host has run it.
- **Three parts, stored separately.** The metadata backup directory, the
  encrypted key bundle (node CA and execution signing key), and the wrapping key.
  None of them belongs in Git, tickets or logs.
- **Restore goes into a separate, fresh installation.** There is no in-place
  restore. `--mode` has no default. `fenced` revokes every node identity and session, and
  requires a new `external_origin` and `--source-execution-key retained|compromised`
  (no default: `compromised` when the source execution key may be compromised;
  [disaster recovery](../runbooks/disaster-recovery.md)). Hosts are then re-enrolled with new
  identities. `takeover` keeps node identities and needs a protected attestation
  that the original is fenced and accepted no writes after the backup.
- **Startup gate.** Keep `recovery_receipt_file` in the restored configuration
  for the life of the installation. Never remove it. To detect a stale
  substitute, [pin the exact receipt](../runbooks/disaster-recovery.md#pin-the-restore-receipt)
  with `recovery_receipt_sha256` after restore and before first startup.
- **Release security floor.** The backup restores the database floor at
  snapshot time. Later increases may be missing. A control plane below the
  restored floor logs `below_security_floor` and continues if other startup
  checks pass. Check the [release policy](../supported-versions.md#release-verification-and-installation)
  separately and supply the independently reviewed `--min-security-epoch`
  when verifying or extracting the release. A recovery receipt cannot
  establish release freshness.
- **What is not recovered.** RAM state of running machines, locally suspended
  checkpoints, and local disk snapshots. Only verified remote publications that
  the backup references are restorable.
- **Node-side state is not backed up by any tool.** That covers
  `DATA/service-agent`, the install journal and runtime directories. A lost node
  is re-enrolled, not restored ([why](../runbooks/control-plane-backup-schedule.md#what-is-and-is-not-backed-up)).

Retained-schema backups for lab recovery use a separate runbook
([retained-schema backup](../runbooks/retained-schema-backup.md)).

## Deleted tenant payloads remain in WAL and backups

The private inputs and outputs of `exec` commands and file transfers are
deleted from the live database by bounded background purges after their
retrieval window (command expiry plus 15 minutes)
([BRW-30](../security/findings-register.md#brw-30), accepted for the beta on
2026-12-05). A purge is a SQL deletion, so the bytes stay in:

- PostgreSQL's data files until the space is reused or vacuumed and rewritten,
  and in WAL segments until they are recycled, including any WAL archive;
- every control-plane backup taken while the payload was live, for as long as
  that backup is kept;
- a node, helper or guest that was offline at purge time, until it comes back
  and runs its own cleanup.

So the backup retention you choose (the backup job has no default, D-06) is
also how long deleted tenant payloads can be recovered from backups. Treat
backups and WAL archives with the same confidentiality as the live database,
and do not restore one to answer a tenant's request to see deleted data.
Tenants are told this in [limitations for tenants](../tenant-limitations.md).
