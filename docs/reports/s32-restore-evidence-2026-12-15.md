# Conflicting restore evidence, 15 December 2026

At `bef7909c4`, the takeover check accepted a protected attestation
containing both a denial and a later assertion that no writes occurred
after backup. The startup receipt reader also accepted a failed completion
followed by a successful completion in the same document. The previous
decoder rejected unknown fields but merged repeated names and treated
different letter cases as the same field.

The [takeover reader](../../internal/cprecovery/restore.go) and
[startup reader](../../internal/cprecovery/receipt.go) now require unique
member names at every depth and the documented spelling of each JSON tag.
The encoders and receipt formats are unchanged. Operators preparing takeover
attestations by hand must use the exact field names in the
[disaster recovery runbook](../runbooks/disaster-recovery.md).

## Local verification

All eight [conflicting fixtures](../../internal/cprecovery/cprecovery_test.go)
were accepted before the fix and refused after it. They cover the takeover
write assertion and source origin, startup completion, nested artifact
verification and migration identity, including case and escape variants.

Two additional cases changed only the spelling of one field in each
otherwise valid document. Each key appeared once. A temporary Go test
overlay enabled case-insensitive matching while retaining duplicate-name
rejection. Both new cases caught that change. They passed under the race
detector with the normal reader.

The [scheduled takeover test](../../internal/cprecovery/schedule_takeover_integration_test.go)
used two disposable PostgreSQL 16.16 clusters on private Unix sockets on
one Mac. It exported the source keys before and after signing key rotation,
made an encrypted backup and removed the source database and files. A
missing attestation, a contradictory attestation with the correct keys,
and a stale key bundle with a valid attestation each left the target
untouched. Startup refused the absent receipt. The valid takeover then
verified the installed keys, receipt, database and project marker.

| Measurement | Result |
| --- | --- |
| Scratch verification | 127 tables, 110 synthetic rows |
| Snapshot age at confirmed source removal | 1.250318 s |
| Source removal through takeover checks, including refusals | 0.952828084 s |
| Extra non-template databases after test cleanup | 0 on each cluster |

Both servers stopped and their temporary directories were removed. To
repeat, follow the [two-cluster setup](s32-two-cluster-recovery-2026-12-14.md#setup-and-cleanup)
with separate disposable administrator URLs for fixture and role creation.
Verify all three tests run without skips.

```sh
go test -race -v -count=1 \
  -run '^Test(ScheduledTakeoverAcrossClusters|ReceiptGatesStartup|TakeoverRequiresMatchingAttestation)$' \
  ./internal/cprecovery
```

These checks do not authenticate an operator's statement or independently
bind an otherwise valid receipt to a particular restore. The timings
describe the local fixture. [L12](../plans/completion/delegation.md#l12)
still needs independent installation, artifact and key recovery, a working
guest and deployment recovery measurements.

## Rechecking a shared external chunk

The [repeated artifact check](../../internal/cprecovery/artifacts_verify_test.go)
at `dfc4eac2d` kept the sealed backup unchanged while two publications
shared a chunk in a synthetic object store. The first verification passed.
A same-length content change produced two digest failures and removing
the chunk produced two missing-object failures. Restoring the original
bytes allowed both references to verify again. Each run opened the object
and independently checked the same backup manifest digest.

The regression passed with race detection in three macOS ARM64 runs and
again at `de0d584ef`. No database or object store was restored by this test.
For an independently pinned takeover receipt, see the [separate startup
check](s32-pinned-recovery-2026-12-15.md). Installed recovery stays open.

## Checking fencing counts before startup

Before the fix, the [startup test](../../internal/cprecovery/cprecovery_test.go)
accepted six impossible or incomplete receipts. Three had a missing, null
or negative count. Two claimed successful takeover with revoked nodes or
retired certificates. One included a takeover attestation digest on a
fenced restore. All six now fail the receipt check. A takeover that
revokes sessions and discards OIDC flows still passes. The original v1
writer at `bb759be56` predates the bootstrap count added in `658ee0f9e`.
The reader accepts that omission only for v1.

The [scheduled takeover test](../../internal/cprecovery/schedule_takeover_integration_test.go)
also checked a contradictory copy of an actual completed receipt with a
matching SHA-256 pin. Startup verification refused the copy and accepted
the unchanged original. The takeover, startup and managed-role restore
tests passed three shuffled runs with race detection on two disposable
PostgreSQL 16.16 clusters on the same Mac. Each scheduled backup checked
127 tables and 110 synthetic rows. Both temporary servers stopped after
the tests.

```sh
go test -race -v -shuffle=on -count=3 ./internal/cprecovery \
  -run '^Test(ScheduledTakeoverAcrossClusters|ReceiptGatesStartup|ManagedRolePublicSchemaVariants)$'
```

These checks establish internal consistency only. Independent fencing
evidence and the installed recovery drill remain required.
