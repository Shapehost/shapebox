# Backup and restore

The procedure is the M7-01 runbook:
**[Control-plane disaster recovery](../runbooks/disaster-recovery.md)**. It is
authoritative. This page lists only the constraints an operator must plan for.
Status: source implementation with a local measured drill. No installed lab or
production restore is credited.

- **Tool.** `control-plane-recovery` (`cmd/control-plane-recovery`), with the
  subcommands `generate-wrapping-key`, `export-keys`, `backup`, `verify-backup`,
  `verify-restore`, `decrypt-backup`, `scheduled-backup` and `restore`, plus
  the read-only `upgrade-check` ([upgrade](upgrade.md#control-plane)). It ships
  in the signed release archive as `bin/control-plane-recovery`; use the one
  from the same release as the installed control plane (for `upgrade-check`,
  the newer release).
- **Version match.** `backup` refuses when the release's embedded migrations
  differ from the database's `schema_migrations`. Take the backup *before* you
  start a newer control plane ([upgrade](upgrade.md#control-plane)).
- **Schedule.** `agents-cloud-control-plane-backup.timer` runs
  `scheduled-backup` daily: backup, restore check into a scratch database,
  optional sealing, bounded retention and alert metrics
  ([scheduled backups](../runbooks/control-plane-backup-schedule.md)). It has no
  retention defaults (D-06) and no off-site destination (D-05). Source only;
  no installed host has run it.
- **Three parts, stored separately.** The metadata backup directory, the
  encrypted key bundle (node CA and execution signing key), and the wrapping key.
  None of them belongs in Git, tickets or logs.
- **Restore goes into a separate, fresh installation.** There is no in-place
  restore. The default `fenced` mode revokes every node identity and session, and
  requires a new `external_origin`. Hosts are then re-enrolled with new
  identities. `takeover` keeps node identities and needs a protected attestation
  that the original is fenced and accepted no writes after the backup.
- **Startup gate.** Keep `recovery_receipt_file` in the restored configuration
  for the life of the installation. Never remove it.
- **What is not recovered.** RAM state of running machines, locally suspended
  checkpoints, and local disk snapshots. Only verified remote publications that
  the backup references are restorable.
- **Node-side state is not backed up by any tool.** That covers
  `DATA/service-agent`, the install journal and runtime directories. A lost node
  is re-enrolled, not restored ([why](../runbooks/control-plane-backup-schedule.md#what-is-and-is-not-backed-up)).

Retained-schema backups for lab recovery use a separate runbook
([retained-schema backup](../runbooks/retained-schema-backup.md)).
