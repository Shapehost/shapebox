# Interrupted control-plane restore, 14 December 2026

At `efd1a501f` a takeover whose final receipt path became occupied returned
an error together with `Completed=true`, an empty failure stage and zero
revoked nodes and retired certificates. The takeover transaction had kept
the source node identities. The final write error bypassed the cleanup
used by other post-restore failures.

[Restore](../../internal/cprecovery/restore.go) now routes the publication
error through the same cleanup. The returned receipt identifies the
`receipt` stage and reports completion as false. It reports failure fencing
only if that transaction commits. Creation remains exclusive.

## Local verification

The [integration test](../../internal/machines/recovery_integration_test.go)
used two disposable PostgreSQL 16.16 clusters on private Unix sockets,
Go 1.27.3 and an in-memory object backend. The synthetic backup contained
182 rows and one publication. The target owner had `CREATEDB` without
superuser, role creation, replication or row security bypass privileges.

A wrapper ran the real `pg_restore` to completion for each takeover.
In one case the wrapper terminated before returning success. In the other,
it occupied the receipt path before returning success. The test confirmed
that both attempts revoked node access, retired certificates, left zero
active sessions, failed startup receipt validation and refused an in-place
retry. The first wrote an incomplete receipt and installed no keys. The
second preserved the existing file. A fresh fenced target restored the
same manifest, passed configuration and database receipt checks and
retained the publication.

The interruption cases passed under the race detector. The target catalog
had zero remaining non-template databases besides `postgres`. All six
subtests applicable to the non-superuser owner passed. A separate local
administrator run passed all seven, including the event-trigger drift
fixture. The recovery library and CLI unit tests passed.

To reproduce the focused test, use the [two-cluster setup](s32-two-cluster-recovery-2026-12-14.md#setup-and-cleanup)
with a disposable target owner that can create databases.

```sh
go test -count=1 -race -v -tags integration ./internal/machines \
  -run '^TestControlPlaneDisasterRecovery$/^interrupted_restore_requires_a_fresh_target$'
```

This tests a lost tool result and a reported file creation error while
the coordinator can still run cleanup. A host crash, failed storage sync,
managed database service, installed recovery drill and guest recovery
remain outside this evidence. Follow the [failure procedure](../runbooks/disaster-recovery.md)
for any uncertain outcome.

## Receipt publication

At `4b918a371`, a late storage error could leave complete receipt bytes at
the configured path. The failure handler could not replace them, and
startup could accept them. The [publication helper](../../internal/cprecovery/receipt_publish.go)
now writes under a private staging name and syncs the file and directory
before creating the configured name as a second hard link. Both names
must identify the original inode after another directory sync. Removing
the staging link commits the receipt. The existing startup check requires
exactly one link. Receipt formats and startup reads are unchanged.

[Publication tests](../../internal/cprecovery/receipt_publish_test.go) use
real files and links with injected errors. They exercise a reported error
after all staged bytes are visible, directory sync failure with both names
present, unlink failure, an occupied final path, a replaced staging path
and a successful commit. A final cleanup sync error after commit produces
a warning. The test models a reboot restoring the second link and confirms
startup refuses it. This models filesystem outcomes without power cycling
a host. The procedure requires exclusive operator control of a local
directory with durable sync and hard-link support.

The six applicable non-superuser restore cases passed again under the race
detector with this writer. The local administrator run passed all seven.
The [runbook](../runbooks/disaster-recovery.md#interrupted-restore) covers
retention of failed staging files and the post-commit warning.
