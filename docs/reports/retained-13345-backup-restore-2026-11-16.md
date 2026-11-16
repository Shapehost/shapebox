# Retained 13345 backup and isolated restore verification

This records a recovery prerequisite for failed run `service-split-13345ca8d8d1`.
The original failed report and retained runtime remain unchanged. Only sanitized
observations are copied into this report's evidence directory; database contents,
configuration archives, credentials, certificates and state journals are not.

## Successful backup

The coordinator observed 872,775,680 free bytes on the system filesystem and
71,424,339,968 on the data filesystem. Backup output was placed on the data
volume at `/var/lib/agents-cloud/recovery-backup-13345-88cv3v8k`, preserving the
system-volume free-space gate rather than weakening it.

The original schema is `node_smoke_642d7318df07`; the node ID is
`0b38d2d218d95f0aa2280c13c2e2f7a3`. The protected backup includes the database dump
and original installation configuration/state-journal/unit archive.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `database.dump` | 425938 | `015c889e05525bc81ba59489002777f8d1cf53d7381a083ca1763cb312dd370d` |
| `database-toc.txt` | 54837 | `07ba1034fbe3b52ff1bf9c888307eb997815f6945f26bea90ce083d6d6dbac47` |
| `installation.tar` | 491520 | `38633862683498cf0aebfd2b2e53e30912fc206fed43b827e8a03724663eeafb` |

[Sanitized backup observation](evidence/retained-13345-backup-restore/backup-sanitized.txt)
was copied byte-for-byte from local receipt
`retained-13345-backup-data-ofh1gtu6/sanitized-observation.txt` under the
coordinator's protected tools directory.

## Isolated restore check

The dump restored successfully into the separate verification database
`ac_recovery_verify_758e019db86e`. The check found exactly one original-node row
and two selected-machine rows. Only the verification database was then dropped;
the receipt explicitly records `original_database_mutated: false`.
[Sanitized restore observation](evidence/retained-13345-backup-restore/restore-sanitized.txt)
is copied unchanged from `retained-13345-restore-check-5l3pgph6/sanitized-observation.txt`.
This proves this dump's bounded restore/readability check, not complete metadata,
artifact, key or cross-host disaster recovery.

## Earlier failed attempt

QGA process 71068 failed before backup creation because the original root-volume
location did not satisfy the 5 GiB free-space gate. The original local attempt
`retained-13345-backup-x8w08ixn` remains preserved; its sanitized observation file
is empty. The [separate failure record](evidence/retained-13345-backup-restore/failed-root-backup-attempt.json)
is explicitly coordinator-reported, not a fabricated tool-output transcript.
The subsequent successful data-volume backup does not replace this failure.

## Source delivery and remaining gates

GitHub merge status was read directly while preparing this report:

- [PR #218](https://github.com/ccycv/agents-cloud/pull/218), exact one-shot historical
  recovery delivery, merged into network integration as
  `381cfbfd5b2763fea64a0621fa1d763246429175`.
- [PR #219](https://github.com/ccycv/agents-cloud/pull/219), expanded Android product
  acceptance receipts, merged into the **separate Android integration branch** as
  `7953f350981d6823b6e703aaf0faa1ef1ee74296`. Reviewed source `74f6a91` passed nine
  focused receipt tests. This does not claim Android runtime acceptance or that
  the Android changes are composed into network integration.

At this observation, recovery service startup, migrations and certificate recovery
have **not** run. Control-plane startup includes automatic purge/idle maintenance;
its effect on retained schema authority/state must pass the ongoing startup gate
review before starting it. No disposal, reservation release, retained-copy deletion,
complete lane cleanup or fresh network reliability acceptance is established by
these backups. No full disaster-recovery claim is made.
