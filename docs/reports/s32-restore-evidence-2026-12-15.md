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
