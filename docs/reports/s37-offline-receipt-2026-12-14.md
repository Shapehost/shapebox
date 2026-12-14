# Offline audit receipt review, 14 December 2026

A reviewer can now check a saved audit summary against a separately
retained digest using [`shapebox audit verify-receipt`](../operator/audit.md#checking-a-saved-receipt-offline).
The reviewer needs no database login or raw event export. The
[checker](../../internal/audit/receipt.go) accepts the existing CLI
format and preserves the original result. It rejects unsupported claims
and unexpected fields before printing anything.

## Review matrix

| Evidence presented | Observed outcome | Decision for the reviewer |
| --- | --- | --- |
| Three-event PostgreSQL receipt and matching digest | Exit 0, same JSON line, writer status retained | Read the range and the unanchored result. A writer role ran this fixture. |
| Database verifier found a mismatch at sequence 2 | Matching saved failure returned exit 4 with the same failure | Preserve the failure and investigate the source database. |
| Failure file supplied with the earlier success digest | Exit 1 and empty output | Resolve the disagreement before using the file. |
| Different writer status and recomputed embedded digest | Earlier independent digest refused | Keep the digest separate from the file being reviewed. |
| Added private field, duplicate key, missing field, unsupported anchor or plain pass | Refused by the format checks | Use the original unmodified output from a supported verifier. |
| Empty or partial range | Original range and limitations preserved | Do not infer that the full event history was read. |

Two chains with identical summary fields have the same receipt digest.
The command neither verifies the original rows nor establishes an
independent signed checkpoint. It cannot prove who produced the evidence,
its age or which installation it describes. Permission to share evidence,
retention duration, deletion, legal holds and external custody remain
owner decisions. This change exports no event rows and deletes no records.

## Verification

A clean archive at `37941c69b` passed both full package suites under the
race detector and both ordinary and integration-tagged vet. The
[CLI test](../../cmd/shapebox/audit_integration_test.go) used disposable
PostgreSQL 16.16 on loopback with SCRAM authentication. All eight selected
checks passed three times without skips on macOS ARM64 with Go 1.27.3.
No audit fixture schemas remained before the cluster was stopped and
removed.

For the integration run, set `SHAPEBOX_TEST_DATABASE_URL` to an isolated
loopback database named `shapebox_test` whose test administrator can
create the disposable roles and schema. Run

```sh
tests='^Test(AuditVerifyCommandPostgreSQL|AuditVerifyUsage|AuditReceiptOffline|Filed.*|VerifyReadOnlyRole|VerifyDetectsDatabaseTampering|VerifyDocumentedLimits)$'
go test -p 1 -race -v -count=3 -tags integration -timeout=6m \
  -run "$tests" ./cmd/shapebox ./internal/audit
```
