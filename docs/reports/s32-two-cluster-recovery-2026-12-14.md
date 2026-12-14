# Two-cluster control-plane recovery, 14 December 2026

At `b380ca497`, [TestControlPlaneDisasterRecovery](../../internal/machines/recovery_integration_test.go)
passed in 11.44 seconds. All five subtests ran. The earlier single-cluster
suite could skip this test when it lacked a separate restore URL or the
PostgreSQL client tools.

## Setup and cleanup

The run used a clean Git archive, Go 1.27.3 on macOS ARM64, and PostgreSQL
16.16 for both servers and the `pg_dump` and `pg_restore` clients. Two
separate `initdb` invocations produced distinct system identifiers, checked
with `pg_control_system()`. Both servers had an empty `listen_addresses`
setting and separate Unix socket directories. The publication used the
in-memory artifact backend. The test exported a wrapped key bundle and
checked it against the backup.

To reproduce, set `SHAPEBOX_TEST_DATABASE_URL` to a disposable source
database and `SHAPEBOX_TEST_RESTORE_DATABASE_URL` to a disposable database
on a second server with permission to create fresh databases. Set
`SHAPEBOX_TEST_POSTGRES_BIN` to the absolute client binary directory and
leave `SHAPEBOX_TEST_S3_ENDPOINT` unset.

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=10m \
  -run '^TestControlPlaneDisasterRecovery$' ./internal/machines
```

Check for all five subtest passes in the verbose output. A package can
succeed even when the parent test skips. After this run, the restore
server catalog contained zero databases matching `ac_dr_%`. Both servers
stopped and the temporary directory containing the clusters, archive and
test files was removed.

## Results

| Scenario | Observed outcome |
| --- | --- |
| Refused restore | Preflight failures left the target schema and installation files untouched. |
| Fenced restore | The target used fresh keys, revoked node access and sessions, and retained verification of earlier grants. |
| Catalog mismatch | Verification failed, node access was revoked, and the incomplete receipt prevented startup. |
| Fenced restore after key compromise | The target excluded the compromised execution key and rejected earlier grants signed with it. |
| Takeover | Matching evidence and keys preserved node identities. The restored publication and compacted node qualification anchor passed their checks. |

The elapsed time covers the whole test, including setup and intentional
failures. [L12](../plans/completion/delegation.md#l12) still requires an
independent installation with restored artifacts and keys, a working guest,
and measurements of data age and recovery time. This run used no lab
host or off-site storage.
