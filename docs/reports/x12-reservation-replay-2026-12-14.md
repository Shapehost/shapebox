# X12 reservation evidence across two suspensions · 14 December 2026

**The current reservation row loses the preceding compute release time on
resume.** The [store fixture](../../internal/machines/usage_evidence_integration_test.go)
checks each state as it happens. A consumer reading only the final row
cannot reconstruct how long compute was held during the two cycles.
The [interval design](../design/usage-execution-evidence.md) remains provisional.

## Observations

One machine reserved 256 MiB of guest memory and 512 MiB of overhead.
Its 768 MiB disk reservation includes a 512 MiB snapshot budget. Each
suspension added a separate 1,728 MiB checkpoint reservation. The fixture
kept both checkpoints. Project, node and fleet totals agreed in the same
read-only repeatable-read transaction at each step. Each counted one
machine throughout.

| Committed state | vCPU | RAM MiB | Disk MiB |
| --- | ---: | ---: | ---: |
| Initially running | 1 | 768 | 768 |
| First suspension requested | 1 | 768 | 2,496 |
| First source exit confirmed | 0 | 0 | 2,496 |
| First resume admitted and completed | 1 | 768 | 2,496 |
| Second suspension requested | 1 | 768 | 4,224 |
| Second source exit confirmed | 0 | 0 | 4,224 |
| Second resume admitted and completed | 1 | 768 | 4,224 |

The fixture recreated the store against the same database and signing key
before retrying each admission and receipt. Each admission returned the
same identity. Replaying a previous resume while suspended preserved the
compute release timestamp. Replaying an older exit after resuming left
compute reserved. A temporary Go overlay counted released memory in the
aggregate. The test rejected 768 MiB in all three scopes at the first
source exit.

## Verification

Go 1.27.3 on macOS ARM64 ran against a disposable PostgreSQL 16.16 cluster
on a private Unix socket. All nine race-enabled executions and integration
vet passed. No fixture schemas remained before shutdown. Set
`SHAPEBOX_TEST_DATABASE_URL` to an isolated test database to reproduce.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(UsageEvidenceAcrossCheckpointReplays|UsageEvidenceReservationUnits|ExecutionEvidenceVisibilityAndReplay)$' \
  ./internal/machines ./internal/httpapi
go vet -p 1 -tags integration ./internal/machines ./internal/httpapi
```

The [HTTP tests](../../internal/httpapi/usage_execution_evidence_integration_test.go)
still expect no project usage route. These checks use synthetic node reports
and exercise store reconstruction within a process. Installed execution,
process crash recovery, interval delivery and physical disk use remain
unverified by this fixture.
