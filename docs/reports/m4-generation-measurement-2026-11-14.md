# Fresh generation validation measurement — 14 November 2026

The corrected installed-helper run **`service-split-cb29bf827c02` passed** in
1889.454839 seconds, including 65 guest commands and verified cleanup. Runtime
source was `f3e12bc76f3eadf7beacb0a545168a0ef506cc8e`; Go product code and binaries
were unchanged from `f08c0fd47e6f4ce75e61651a6565ed41f75063da`. All 631 delivered
source hashes matched before and after. This is a v1 local-publication baseline,
not managed compression, independent storage, or full M0–M7 qualification.

## Measurement contract

The helper exposes bounded process-lifetime aggregates through its existing
peer-credential-checked Unix socket at `GET /v1/linux-smoke/generation-metrics`.
No new TCP listener, credentials, execution authority or configurable labels are
introduced. Operations, roles and outcomes have fixed-size arrays. Paths, IDs,
digests, URLs and error messages are not metric labels.

Every existing measured generation invocation still performs fresh sequential
full-artifact validation. There is no cache, singleflight, parallel hashing or
metadata shortcut. Grant checks, cancellation, lease/drain ordering and original
validation results remain authoritative. See the [measurement contract](../generation-measurement.md).

## Completed validation

At `f08c0fd`, actual Linux root race suites passed for hostruntime (26.140s) and
localhelper (6.917s), including allowed/denied Unix peer credentials, same-size
artifact corruption with restored mtime, concurrent cancellation and fixed bounded
readout. Relevant vet and Linux control-plane/node-agent/CLI/guest-agent/publication
utility builds passed; Darwin CLI cross-build passed. The guest-agent binary was
unchanged. [Race output](evidence/m4-generation-measurement/linux-race-tests.log)
and [build output](evidence/m4-generation-measurement/build.log) retain these results.

The corrected three-file Python harness change at `f3e12bc` passed all seven
[capture regression tests on Linux](evidence/m4-generation-measurement/corrected/capture-regression-tests.log).
Tests prove callback ordering after the intentional helper restart, missing/duplicate
capture rejection, identity drift rejection, strict schemas, selective initial socket
retry and bounded timeout. Original cleanup tests passed separately before the hook
correction; their source was unchanged.

## Retained initial failure and correction

Initial run `service-split-4a246294929b` at `f08c0fd` completed the 65-command runtime
trace and cleanup but **failed overall** after 1892.321311 seconds. Its initial metrics
sample preceded a deliberate setup restart in `linux_product_fixture.run`: PID 6948
became 7024. The final identity guard correctly rejected cross-process aggregation.
No completed metric delta is claimed for that run. Its [result](evidence/m4-generation-measurement/initial-capture-failure/result.json),
[error log](evidence/m4-generation-measurement/initial-capture-failure/actual.log)
and [preservation receipt](evidence/m4-generation-measurement/initial-capture-failure/preservation.json)
remain separate from the corrected pass.

The baseline now runs exactly once immediately after that intentional restart and
before node start/qualification. Initial socket connection retries only ENOENT or
ECONNREFUSED for at most 10 seconds, within a 25-second child-process deadline.
Final capture has no connection retry and a 15-second child bound. Permissions,
HTTP status, schema, identity and monotonicity failures remain hard failures.

Two oversized SSH delivery attempts failed before replacing any of the three files.
Strict read-only checks confirmed the host and VM were available, and source hashes
confirmed no partial replacement. Existing chunked delivery then succeeded. The
[delivery failure logs](evidence/m4-generation-measurement/corrected/oversized-transfer-failure-1.log)
and [second attempt](evidence/m4-generation-measurement/corrected/oversized-transfer-failure-2.log)
are retained; neither receives test-pass credit.

## Corrected runtime acceptance

The [final result](evidence/m4-generation-measurement/corrected/result.json) records
publication `68ddff776085d7748ef4421f43225f1b` and import operation
`4fe09a60ea95af9ec1bb31812df30fc0`. The source machine, local snapshot and prior fork
were deleted before managed import. The restored guest received fresh identity,
retained the captured disks, and cold-restarted with stable identity without reimport.
Peer preservation, final deletion and local reservation release passed. Remote charge
remained held during restore; subsequent explicit disposable-fixture reconstruction
and exact object removal released it. This is not product retention/GC.

[Current preservation checks](evidence/m4-generation-measurement/corrected/preservation.json)
confirm equal parent container/service lists, normalized firewall and VM networking.
[Source before](evidence/m4-generation-measurement/corrected/source-before.json) and
[source after](evidence/m4-generation-measurement/corrected/source-after.json) contain
631 matching unchanged hashes. No parent application configuration was modified.
Historical baseline differences in raw parent snapshots are separate from this interval.

## Observed counter deltas

The [before/after evidence](evidence/m4-generation-measurement/corrected/result.json)
and [derived deltas](evidence/m4-generation-measurement/corrected/metric-deltas.json)
bind both captures to helper PID 10737, start ticks 655921, executable SHA-256
`7036edbdc42140647e2a70513306ae744ccefb79abc910be08e026a02d2fa156`, the same
mount namespace and guest boot. UID 61002 read both samples. Their observation
interval was 1882.920541743 seconds. Active callbacks were zero at both boundaries;
process peak concurrency was two. All 901 completed callbacks succeeded; no error,
cancellation or deadline outcome was recorded in this workload.

| Operation | Completed calls | Summed callback wall seconds | Logical GiB read | Non-success outcomes |
| --- | ---: | ---: | ---: | ---: |
| observation | 56 | 77.269360 | 171.889996 | 0 |
| export | 385 | 522.724272 | 1181.743722 | 0 |
| import | 386 | 522.824487 | 1184.813187 | 0 |
| other | 74 | 103.673752 | 227.140352 | 0 |

Total measured logical validation reads were **2.700768806 TiB**. Callback durations
sum concurrent work and must not be treated as CPU time or an exact fraction of
elapsed runtime. Per-role logical reads and validation durations were:

| Artifact role | Completed validations | Logical bytes | Summed validation seconds |
| --- | ---: | ---: | ---: |
| firecracker | 901 | 3177920704 | 1.483547 |
| jailer | 901 | 1965311656 | 0.920964 |
| kernel | 901 | 39895897976 | 17.380842 |
| rootfs | 901 | 1934882766848 | 795.169712 |
| data | 901 | 967441383424 | 382.778338 |
| initrd | 901 | 5829138432 | 2.792463 |
| helper | 901 | 16334286664 | 14.006000 |

Logical reads include page-cache hits; they are not physical disk I/O. Role time
includes open/stat/read/hash and comparison, not isolated hashing CPU time. Operations
also include installer policy and host checks. Cancellation timing starts when its
context callback observes cancellation, not the exact client-disconnect instant;
no cancellation timing samples occurred in this successful workload.

The counters do not cover all helper I/O. Manager cache misses validate profiles
through the fleet service context outside this instrumentation; managers are cached,
so do not infer a full extra scan per chunk. Export Begin verifies the snapshot pair
separately, and import Seal verifies the destination pair separately. Startup,
start/restart, copied-artifact checks and some cleanup validation are also outside
these counters. Export chunk acquisition itself reads bound journals and payload
without constructing a manager. Policy I/O is not counted as artifact bytes.

For other runs, active operations at capture boundaries can cause artifact and
completed-operation deltas to straddle work; a coherent snapshot is not proof of
quiescence. This run recorded zero active callbacks at both boundaries. No speedup
or performance target is claimed from an instrumentation-only change.

## Remaining gates

M4-01 and full M0–M7 remain in progress. Subsequent merged compression source/storage
work is separate from this frozen v1 runtime baseline. Managed compressed enablement
still requires process-memory enforcement, host allocation and current-generation
compatibility, followed by actual managed runtime acceptance. Independent storage,
source-unavailable second-host restore, physical power-loss persistence and product
retention/GC remain open.

## Final source integration

After the frozen runtime completed, merged PR #78 and PR #79 were integrated at
`2460948ff261d5c5df4f3195de38744fac55aade`. Final native race checks passed for
hostruntime (8.861s), localhelper (1.681s) and nodeclient (23.937s); all seven capture
regressions passed again. Relevant vet and a fresh Linux/AMD64 node-agent build
passed. [Race output](evidence/m4-generation-measurement/integrated/native-race.log),
[capture tests](evidence/m4-generation-measurement/integrated/capture-tests.log), and
[combined source/build hashes](evidence/m4-generation-measurement/integrated/source-and-build.json)
record this separate integration check. The integrated binary was not deployed by
this increment: the live counter measurements remain attributed to `f3e12bc`,
not retroactively to the later compressed-dispatch source. Fresh managed v2 work
remains hard-denied pending memory and compatibility qualification.
