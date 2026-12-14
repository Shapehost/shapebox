# Publication restore admission and interrupted failure reports, 14 December 2026

## Missing boot prerequisite

A verified publication from a snapshot captured without a pinned initramfs
offered a restore that could never start. The recovery view still offered
it after the source export was released and the local snapshot deleted.
Both attempts returned only a generic capacity error.

At `9e1472cb2`, [publication admission](../../internal/machines/publication_restore.go)
returns the same `ErrSnapshotInitramfsRequired` as a local fork when the
matching artifact policy also has no initramfs. The existing HTTP 409
response retains `no_capacity` and adds the `snapshot_initramfs_required`
reason. The [recovery view](../../internal/machines/snapshot_recovery.go)
disables restore and explains that a new snapshot from a profile with a
pinned immutable initramfs is required.

The [PostgreSQL regression](../../internal/machines/publication_restore_prerequisite_integration_test.go)
checked both verified and released states. Neither attempt created a
machine, operation, machine reservation or import reference. The remote
charge remained 256 MiB. A viewer was refused. A disabled backend kept
the generic capacity classification.

## Lost commit acknowledgements

The [failure reporting regression](../../internal/machines/publication_restore_report_commit_integration_test.go)
reproduced a provisional terminal result from a transaction that rolled
back. The fifth missing-object report returned a terminal count of five
alongside a commit error. The database held four reports and no abort.
A user abort request also returned an uncommitted abort identity.

At `430184af0`, [failure reports](../../internal/machines/publication_restore_failure.go)
and [abort transitions](../../internal/machines/publication_restore_abort.go)
withhold provisional results on commit errors. For each of five distinct
missing-object attempts, the driver first rolled back before returning an
error, then committed before returning an error, then lost the reply to
an exact replay. A confirmed retry with the same attempt ID returned the
recorded count. The fifth committed attempt created one abort. All holds
survived until the ordinary cleanup receipt.

The user abort test also checked intent lookup, drain, cleanup authorization
and completion under uncertain commits. No unconfirmed state, replay flag
or grant was returned. Replaying a committed cleanup receipt confirmed the
release. This tests immediate retries of the most recent attempt. The
database stores only the last attempt ID.

## Verification and limits

A clean archive of `430184af0` passed 29 selected top-level machines
and HTTP tests under the race detector with the integration tag and
no skips. Coverage included both terminal classes, the user abort race,
placement under contention and the [independent capture queue](../../internal/machines/snapshot_integration_test.go).
Skipping a busy source selected the other capture. The next unfiltered poll
returned the original operation and both charges remained held.

Machines vet with the integration tag, the node client's failure
classification test under the race detector and all ten [recovery UI
tests](../../internal/httpapi/recovery_ui_test.mjs) also passed. Go 1.27.3
ran on macOS ARM64. The disposable PostgreSQL 16 cluster used a private
Unix socket and was removed.

These are control-plane tests with synthetic node evidence. They add no
installed source, helper or independent object-store results. SNP-56 keeps
the five-attempt policy and existing release authority. SNP-59 and SNP-60
still need installed verification. M4-02 still requires a second host
and independent storage with the original host unavailable.

## Data disk failure after the root disk arrived

The [node-client regression](../../internal/nodeclient/publication_restore_failure_test.go)
used an in-memory object store and a simulated helper. For each of
publication formats 1 and 2, the test removed the stored data object or
changed one byte without changing its size. The node reported the
corresponding missing-object or integrity error. Only root bytes reached
scratch. Neither case produced a prepared journal or seal, and the node
refused a start request.

One import is allowed per reconciliation pass. An independent pair
completed on the next pass during the failed operation's backoff. Restoring
the original object bytes left the first pair unprepared one nanosecond
before the retry deadline. At the deadline the retry sealed the expected
root and data bytes together. Another pass left both seal counts at one
and the failure map empty.

All four cases passed three times with Go 1.27.3 and the race detector
on Linux ARM64. The macOS run could not open the Linux journal. This
fixture does not exercise a live helper, provider or second host.
M4-02 remains open.

## Local restore prerequisite through TLS

At `cdd0977e8` the [HTTP integration test](../../internal/httpapi/snapshot_recovery_integration_test.go)
used a ready paired snapshot with a matching kernel and disk policy, available
capacity and no immutable initramfs. The authenticated viewer received 403
without a placement reason. Both authorized attempts with the same request
key returned 409 with `no_capacity` and `snapshot_initramfs_required`.
Every response prohibited caching. After each request PostgreSQL showed
zero restore operations, zero references to the pair and one active 256 MiB
snapshot reservation.

The following test passed three times with race detection on macOS ARM64
against a temporary PostgreSQL 16 cluster. Set `SHAPEBOX_TEST_DATABASE_URL`
to a disposable database before running it.

```sh
go test -race -count=3 -v -tags integration -run '^TestSnapshotRecoveryHTTPProjectIsolation$' ./internal/httpapi
```

The test seeds database records and uses a loopback TLS server. SNP-60
still requires the installed L02 check.
