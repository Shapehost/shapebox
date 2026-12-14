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

## Late storage errors

By inspection, [the private file writer](../../internal/cprecovery/protect.go)
creates the final path before writing and syncing it. A file sync, close
or parent directory sync error can leave complete bytes there. Exclusive
creation prevents the failure handler from replacing that file with an
incomplete receipt. [Startup validation](../../internal/cprecovery/receipt.go)
can accept those bytes when the configuration, keys, schema and migration
prefix match. It has no record of the write error or subsequent cleanup
transaction. The occupied-path test exercises failure before creation.
It does not establish startup refusal after a late storage error.
