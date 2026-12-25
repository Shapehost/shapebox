# Publication admission across projects, 14 December 2026

[SNP-08](../security/findings-register.md#snp-08) remains open for sustained
contention and installed qualification. The [admission check](../../internal/machines/publication_admission.go)
allows one active staging reservation per node. A second project gets
a capacity refusal. Its caller must retry.

At `964d470de` the [cross-project regression](../../internal/machines/publication_bounds_integration_test.go)
retained the actual denied request in each race. Previously the test
always submitted the first project's snapshot with a new key after
cancellation. That project could itself have won.

## Observations

In nine races, each project won at least once. The denied project
retried its original snapshot and key. Before release it still received
`ErrNoCapacity`, with no publication operation, active charge or source
reference for that request.

| Winner outcome | Retry result |
| --- | --- |
| Canceled before dispatch | One new admission after cancellation. Both previous charges and the source reference were released. |
| Verified | Still refused until the source release receipt. Admission then succeeded. The prior remote charge remained while the staging charge and source reference were released. |
| Canceled at the lifetime limit | The 1,024 retained identities still prevented admission after cancellation. |

Both successful retries acquired the expected charges and source
reference. Repeating the request returned the same publication and
operation. The next dispatch selected that publication.

## Reproduction and limits

Go 1.27.3 on macOS ARM64 passed five top-level integration checks three
times with race detection and no skips. A private loopback PostgreSQL
16.16 cluster was stopped and removed. Use a disposable database with
`SHAPEBOX_TEST_DATABASE_URL` set for the integration fixtures.

```sh
go test -p 1 -race -v -count=3 -tags integration \
  -run '^TestPublication(NodeBoundsAcrossProjects|AdmissionReplayChargesAndUndispatchedCancellation|PendingSlotSerializedAndQuotaCannotShrink|DispatchVerifiedReleaseRetainsRemoteCharge|CancellationDrainReleaseRetainsDebt)$' \
  ./internal/machines
```

The [worker backoff tests](../../internal/nodeclient/publication_publish_backoff_test.go)
require Linux `openat2` for journal operations. On macOS only the
arithmetic test passed. In a network-disabled Linux ARM64 container with
[private tmpfs](../testing/nodeclient-test-environment.md) all six checks
passed three times, with no skips. That run used a cross-compiled binary
with CGO disabled and no race instrumentation.

```sh
go test -v -count=3 \
  -run '^TestPublication(PublishBackoffIsCapped|ByteRetryBacksOffPerPublication|ByteBackoff.*|WorkerStorageFullRedactionAndRetry)$' \
  ./internal/nodeclient
```

The storage backend and helper receipts were synthetic. The worker
tests cover retry delays, cancellation, receipt recovery and storage
refusals separately. No production logic changed. The results establish
neither a guaranteed wait bound nor progress when competing projects
continually submit new work.

## Repeated competition

At `33b6e7f8f`, two projects competed for 64 consecutive admissions
per run. The winner canceled before dispatch and submitted a new key.
The other project kept its original key until admitted. Each round had
one admission and one capacity refusal.

| Run | Project wins | Foreign project wins | Longest consecutive refusals |
| --- | ---: | ---: | ---: |
| 1 | 35 | 29 | 5 |
| 2 | 34 | 30 | 8 |
| 3 | 31 | 33 | 5 |

After competition stopped, the last denied request was admitted and
dispatched in each run. Each database had 65 reservation rows, one
outstanding reservation and one active source reference. The test
asserts these invariants and logs the distribution. It sets no
scheduler-dependent threshold on the number of wins.

The same disposable PostgreSQL environment passed six top-level tests
in 11.467 seconds without skips. The cluster stopped and was removed.

```sh
go test -p 1 -race -v -count=3 -tags integration \
  -run '^TestPublication(RepeatedContention|NodeBoundsAcrossProjects)$' \
  ./internal/machines
```

This experiment measures competition for admission. It does not cover
installed transfers, long-running exports or a bound on starvation.

## Ownership after repeated retries

Following review, `7f8fa78fc` also checked that the final publication
owned both active charges and the only active reference, matching the
waiting project and its snapshot. The same command passed all six
top-level tests in 10.014 seconds with no skips. The additional 192
races split 33/31, 33/31 and 31/33 between the project and the foreign
project. Consecutive refusals peaked at five, seven and seven respectively.
The private PostgreSQL server stopped after the run. Both Go vet modes
passed for the machines package.

## Release replay after another project acquires the slot

On 23 December 2026 at `c329d13c7`, the [lost reply fixture](../../internal/machines/publication_bounds_integration_test.go)
ran three rounds in each of three runs. In all nine handoffs, verification
alone left the winning project in control of the slot. The waiting
project received a capacity refusal until the winner released staging.

The fixture discarded the successful release response and created a new
store against the same database. The waiting project retried its original
key and snapshot and acquired the slot. Replaying the previous winner's
release then returned the recorded completion. The new staging hold and
source reference remained intact. The waiting project dispatched, verified
and released its publication. Each run ended with six remote charges of
256 MiB each, no active staging hold and no active source reference.

The same run repeated the 64-round cancellation case three times, adding
192 admission races to the previous 384. All nine top-level tests
passed on disposable PostgreSQL 16.16 in 13.643
seconds. The database stopped after the run.

```sh
go test -race -tags integration -shuffle=on -count=3 -timeout 4m -v \
  -run '^TestPublication(ContentionAfterLostReleaseReply|RepeatedContention|NodeBoundsAcrossProjects)$' \
  ./internal/machines
```

This models a lost reply after commit. It leaves network interruption,
database restart, installed transfers and a bound on starvation open.
