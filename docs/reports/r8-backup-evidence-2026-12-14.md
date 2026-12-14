# R8 scheduled backup evidence, 14 December 2026

At `653547d67`, [scheduled backup](../../internal/cprecovery/schedule.go)
reports the local backup and offsite hook independently. A failed hook
can leave a successful local verification and the previous list of
variable names. The [step 4 procedure](../runbooks/r8-fresh-install-drill.md#check-the-backup-evidence-before-cleanup)
now includes a [private offline check](../../scripts/lab/r8_backup_evidence.py).

## Local observation

A temporary Go test overlay used the existing
[scheduled backup fixture](../../internal/cprecovery/schedule_integration_test.go)
on macOS ARM64, Go 1.27.3 and PostgreSQL 16.16. The disposable cluster
accepted local Unix socket connections only. Each run used the same
source, wrapping key, backup root and metrics directory. The first hook
wrote environment names like the R8 example. The second exited 12 without
writing the names file. Each check used a private copy of that run's
status, verification record, metrics and available names.

| Hook | Local success | Restored tables | Restored rows | Scratch dropped | Offline result |
| --- | --- | ---: | ---: | --- | --- |
| Succeeded | true | 127 | 110 | yes | Accepted |
| Failed with earlier names still present | true | 127 | 110 | yes | Refused |

No additional non-template database remained. The cluster was stopped
and removed. The temporary overlay and copies were removed.

## Repeatable fixture checks

```sh
python3 -B -m unittest discover -s scripts/lab -p 'test_r8_backup_evidence.py'
```

Six synthetic tests exercise a matching set, failed and stale hooks,
mismatched entries, stale and duplicate gauges, wrong variable names
and malformed or unexpected files. The check compares the backup name,
manifest digest, snapshot, sealed-file metadata, restore counts, scratch
cleanup and successful hook time. It compares six gauges to the status.
It reads no sealed data and cannot authenticate a complete set, establish
independent storage or prove service activation. No installed drill ran.
