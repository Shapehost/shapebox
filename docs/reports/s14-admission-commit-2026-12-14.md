# Machine admission after a missing commit acknowledgement, 14 December 2026

At `065f254f5` the machine store returned a populated assignment alongside
a commit error in all four admission paths. A failed replay also returned
`replayed=true`. These results could mislead a store caller about the
outcome. The [machine](../../internal/httpapi/machines.go),
[snapshot](../../internal/httpapi/snapshots.go) and
[publication](../../internal/httpapi/publications.go) handlers already
discarded the results on error. The test found no double placement.

At `c63af53d2` the [create](../../internal/machines/admission.go),
[restart](../../internal/machines/restart.go),
[snapshot restore](../../internal/machines/snapshot_restore.go) and
[publication restore](../../internal/machines/publication_restore.go)
paths return an empty machine, a false replay flag and the original commit
error. **Retry the same request key** to recover the durable outcome.
A commit error alone does not establish that the transaction rolled back.

## Database evidence

The [admission test](../../internal/machines/admission_commit_integration_test.go)
uses a [driver fixture](../../internal/machines/release_commit_integration_test.go)
on a second pool connected to the same disposable PostgreSQL schema. The
driver performs the real rollback or commit before returning an injected
error. All four paths failed the first three result checks before the fix.

| Window | Verified outcome |
| --- | --- |
| Rollback at commit | Counts for operations, machines, incarnations, reservations, active compute, restore holds, transitions, commands, receipts and audit events stay unchanged. |
| Commit succeeds and acknowledgement is lost | One new operation, incarnation, command, audit event and compute claim. Restart reuses its reservation and reaches generation two. Each restore adds its own source reference and destination reservation. |
| Replay commit fails | The caller receives no assignment or confirmation. No duplicate claim is created. |
| Same key succeeds | The reply matches the current operation, node, generation, assignment, reservation and outbox command. Replaying leaves the counts unchanged. |

After the create retry recovered A's assignment, the test made A's heartbeat
stale. Twelve requests raced across two projects using two simulated nodes.
Four original-key retries kept A's assignment, four replacement requests hit
the one-machine quota and the peer's four requests admitted once on B.
The original event history and outbox ID stayed unchanged. Both placements
retained the expected compute and disk charges within capacity.

## Reproduction and limits

Go 1.27.3 on macOS arm64 ran ten tests three times under race detection with
PostgreSQL 16.16 and schema 102. All 30 top-level runs passed in 37.590
seconds with no skips. Both disposable clusters stopped. Integration vet
passed natively and for Linux amd64. The untagged machine suite passed in
a clean source export. Scanning the shared checkout also included duplicate
source copies under local worktrees and generated output, which failed the
repository-wide source guards there.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database and run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m ./internal/machines \
  -run '^Test(AdmissionCommitUncertain|CreateRetryAfterCommitBeforeAck|AdmissionInterruptedTwoNodePlacement|ColdRestartIncarnationsComputeAndHistoricalIsolation|ConcurrentRestartKeysAndHeadIdentity|SnapshotRestoreFreshIdentityReferenceAndColdStart|PublicationRestoreSourceUnavailableTargetIdentityAndLifecycle|PublicationRestoreRacesCreateForLastSlot|SnapshotBackingRequired|AuditActorlessAdministrationAndLifecycle)$'
```

This extends [interrupted placement evidence](lnx17-interrupted-placement-2026-12-14.md)
on the control plane. The driver simulated acknowledgement loss. Real
pre-launch capacity checks, two installed compute hosts and the interrupted
host drill remain open under [LNX-04](../security/findings-register.md#lnx-04),
[LNX-05](../security/findings-register.md#lnx-05) and
[LNX-17](../security/findings-register.md#lnx-17).
