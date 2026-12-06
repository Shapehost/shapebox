# Old OOM and flaky-test rows: lab reproduction (5 December 2026)

Item 10 of the [register triage of 4 December](https://github.com/ccycv/agents-cloud/pull/928)
asked for one labci sweep over five old test-infrastructure rows:
[TST-003](../security/findings-register.md#tst-003),
[TST-012](../security/findings-register.md#tst-012),
[TST-015](../security/findings-register.md#tst-015),
[TST-025](../security/findings-register.md#tst-025) and
[TST-030](../security/findings-register.md#tst-030). None of the five reproduces on the current
base. Two (TST-015, TST-025) have a fixing commit already in the base. TST-012 matches the
mechanism of a fix in the base, but its original log is not in the repository, so the match is
by mechanism, not by log line. The other two (TST-003, TST-030) do not reproduce in a 4 GiB
container; the cause of TST-030 is not confirmed. The sweep found one new flaky test, registered as
[TST-136](../security/findings-register.md#tst-136) and fixed in the review of this PR.

## Environment

- Source: `codex/network-retention-integration` at `9da9d1c6` (4 December 2026), from a detached
  worktree with one untracked helper script added (a cgroup memory sampler, not committed).
- Runner: the guarded labci runner on the lab host (32 cores, amd64). Each run used a fresh
  `golang:1.27.3` container capped at 4 CPUs and 4 GiB, so `GOMAXPROCS` was 4. Postgres runs
  added a tmpfs `postgres:16.16-trixie`. No run used lab01 or lab02. At most three runs were
  alive at once, alongside other agents' runs.
- Memory: a sampler read the container's cgroup v2 `memory.current` and `memory.stat`
  (anonymous plus shared memory) every 0.5 s. At the end of each command it also read
  `memory.peak` and `memory.events`. "Peak" below is the container's `memory.peak`, which
  includes page cache. The `oom_kill` counter of `memory.events` was 0 for every command.
- Durations are wall-clock times inside the container.

## Results

| Row | Lab run | What ran | Result | Memory (peak / anon+shmem max) |
|---|---|---|---|---|
| TST-003 | `tstrep-ckpt` | `go test -race ./internal/checkpoint`, then the same `-race` binary 4 more times (the 98 top-level tests each time) | 5 of 5 passes OK, 914–1018 s each | 2441 MiB / 1591 MiB; no OOM kill |
| TST-025 | `tstrep-mach` | PostgreSQL, `-race -tags integration`, the 4 `TestOrdinaryResumeCleanup*` tests `-count=15` | 60 of 60 pass, 38.1–39.9 s each, against an 80 s budget | 1898 MiB (build) / 1385 MiB |
| TST-015 | `tstrep-mach` | same run: `TestOrdinaryResumeRecoveryDeliveryRetainsHistoryAndRequiresIssuedGrant` `-count=15` | 15 of 15 pass, 36.0–36.2 s | as above |
| TST-015, TST-025 | `tstrep-sib` | PostgreSQL, the whole `./internal/machines` package, `-race -tags integration`, once (the full-package run under which the rows' failures were seen) | 509 pass, 0 fail, 2 skip, 1229 s | 530 MiB / 310 MiB |
| TST-015 | `tstrep-node` | `-race` `TestOrdinaryCleanupExplicitRepairPreservesPriorIntents` `-count=20` | 20 of 20 pass, 12.4–14.1 s each (102 s alone in November) | 1607 MiB (build) / 1404 MiB |
| TST-015 | `tstrep-node` | the full `./internal/nodeclient` package, `-race`, once (in November it did not finish in 40 minutes) | completes in 2157 s; one unrelated failure, see [TST-136](#new-flaky-test-tst-136-fixed-in-this-pr) | 755 MiB / 533 MiB at run time |
| TST-015, TST-012 | `tstrep-http` | PostgreSQL, the whole `./internal/httpapi` package, `-race -tags integration`, twice | 2 of 2 PASS | not recorded (sampler output went to the test log) |
| TST-030 | `tstrep-http` | `TestAuthorizationMatrixEveryBrowserAndNodeRoute` and `TestOversizedBodiesNeverReadPastBound` in one `-race` run, `-count=30` | 30 + 30 pass, 0 fail, 386 s | 1056 MiB / 817 MiB |
| TST-012 | `tstrep-http` | `TestTerminalGatewayNaturalEndDrainsOutputBeforeClosingMetadata` and `TestHTTPTestSchemaDropTerminatesStragglingPoolTransactions`, `-race`, `-count=50` | 50 + 50 pass, no `deadlock` in the output | 441 MiB / 235 MiB |
| TST-136 (new) | `tstrep-sib`, `tstrep-sibwin` | `-race` `TestSiblingFamiliesSettleLostResponseByOneLookup` `-count=20`; then its `transition_collect` subtests `-count=100` with the fixture's 300 ms window and with 2 s | 17 of 20 pass; 300 ms: 90 of 100 pass; 2 s: 100 of 100 pass | 2068 MiB (build) / 79 MiB |

The checkpoint run had ten binary passes planned. One `-race` pass of the package takes about
1000 s, so the run was stopped after the fifth pass, to stay inside the runner's two-hour limit.
That is why its wrapper exit code is 137: it comes from `docker rm -f` of the run's own
container, not from an OOM kill.

## Per row

**TST-003** (checkpoint `-race` OOM in a 3.8 GB Docker VM). It does not reproduce. Five
consecutive `-race` passes of `./internal/checkpoint` peak at 2.4 GiB of container memory,
1.6 GiB of it anonymous, within the 4 GiB cap and with no OOM event. The November failures came
from a shared Colima VM with 3.8–4 GiB in total and other workloads beside it (the
`docs/reports/m7-disaster-recovery-local-drill-2026-11-17.md` environment section records
0.5–1.3 GB free). No code change was needed: labci is the larger test VM the row asked for.
Caveat: these containers ran with 4 CPUs. More parallel test goroutines (more CPUs) can raise
the peak.

**TST-025** (`TestOrdinaryResumeCleanup*` 45 s fixture deadline). Fixed by
[#346](https://github.com/ccycv/agents-cloud/pull/346) (merge `e20b6016`, 17 November). It
removed the repeated nested validation that made each cleanup result cost about 4,800 command
validations. It also gave these tests `ordinaryDrainContext`
(`internal/machines/checkpoint_ordinary_recovery_integration_test.go:36`): the fixed 35 s
`OrdinaryResumeRecoveryGrantDrain` plus 45 s, where before the drain took 35 s of a shared 45 s
budget. Every run now takes 38–40 s against the 80 s budget: 60 named runs and the full-package
run all pass.

**TST-015** (three load-sensitive failures):

- `TestOrdinaryResumeRecoveryDeliveryRetainsHistoryAndRequiresIssuedGrant` (context deadline
  under load) uses the same `ordinaryDrainContext` since #346. It passes 15 of 15 and in the
  full package.
- `TestOrdinaryCleanupExplicitRepairPreservesPriorIntents` ("invalid ordinary cleanup execution
  receipt" at 715 s on an overloaded host) passes 20 of 20 under `-race`, in 12–14 s instead of
  the 102 s it took alone in November. #346's validation fix is the likely cause of the speed-up.
  The failure fits a receipt checked after its execution window, the same shape as TST-136 below,
  but the November log is not in the repository, so this is not confirmed.
- The `httpapi` `DROP SCHEMA` cleanup deadlock is fixed by
  [#349](https://github.com/ccycv/agents-cloud/pull/349) (`121652ff`, 17 November). Test
  schemas are now dropped only after the pool's leftover backends are terminated
  (`internal/httpapi/server_integration_test.go:86`), and `40P01` is retried. Two full
  `httpapi` `-race` runs pass.

**TST-012** (drained-output test: fixture bug and an unexplained cleanup deadlock). The fixture
half was fixed in November. The deadlock half has the same mechanism as #349: the terminal attach
handler's deferred release can still hold row locks when the test drops its schema. #349 named
this test, `TestTerminalGatewayNaturalEndDrainsOutputBeforeClosingMetadata`
(`internal/httpapi/terminal_relay_integration_test.go:494`), as the flake. Its regression test
`TestHTTPTestSchemaDropTerminatesStragglingPoolTransactions` (`server_integration_test.go:107`)
reproduces the mechanism. Both pass 50 of 50 under `-race` with no deadlock. The original
`drained-test-initial-failure.log` is not in the repository, so the match is by mechanism and
test, not by log line.

**TST-030** (a combined `httpapi` race run reported `FAIL` with no failure line). It does not
reproduce: 30 combined runs of the same two tests and two full-package runs pass. The cause is
not confirmed. The same report records that the VM's OOM killer stopped a race-enabled `httpapi`
integration run at 50 s. A test binary killed by a signal prints `FAIL` with no test failure
line, and the filtered output would have hidden the `signal: killed` line. The largest peak of
that pair here is 1.0 GiB.

## New flaky test (TST-136, fixed in this PR)

`TestSiblingFamiliesSettleLostResponseByOneLookup` (CKP-100,
`internal/nodeclient/lost_response_ckp100_test.go`) failed once in the full nodeclient `-race`
run. Rerun alone with `-race -count=20` (`tstrep-sib`), it failed 3 of 20 times, always in the
subtest `transition_collect/lost_after_receipt`:

```
lost_response_ckp100_test.go:191: durable receipt not adopted after lost response transport lost after receipt
    helper receipt lookup differs from the execution sent 0
```

Cause, read from the code: the fixture CP gives every execution an authority window of 300 ms
(`lost_response_ckp100_test.go:142` at `9da9d1c6`, `n.grantUntil = now.Add(300 * time.Millisecond)`; line 154 after the fix). In the
`lost_after_receipt` mode the fake helper stamps its receipt with `time.Now()` when the node calls
execute, and the response is lost. The node then looks up the receipt and accepts it only through
`TransitionCollectExecution.AcceptsResult`, which requires `CompletedAt` before `ExpiresAt`
(`internal/hostruntime/checkpoint_transition_collect_execution.go:25`;
`internal/nodeclient/checkpoint_transition_collect.go:111`). Before it executes, the node
validates the authority and saves its journal. Under `-race` on 4 CPUs that can take more than
300 ms, so the fake receipt is stamped after expiry and the node rightly refuses it. This is a
test-fixture timing margin, not a product defect: refusing a receipt from outside the execution
window is the CKP-18 rule. The other 59 subtests (12 families, 5 modes each) did not fail in these runs.

A comparison run confirms the cause. `tstrep-sibwin` ran the `transition_collect` subtests
`-race -count=100` in one container: first with the fixture as it is (300 ms), then with only
that line changed to 2 s. With 300 ms, `lost_after_receipt` failed 10 of 100 times, every time
with the same "helper receipt lookup differs" error, and the other four modes passed. With 2 s,
all 500 subtests passed. Peak memory was 2068 MiB (during the build).

### Fix (review of #938)

The independent review of [#938](https://github.com/ccycv/agents-cloud/pull/938) fixed it in the
test (`25a5fb5c`). The fixture CP records when it issued the execution grant (`n.grantFrom`), and in
`lost_after_receipt` the fake helper stamps its receipt at that instant instead of at `time.Now()`.
The window stays 300 ms and no sleep changed. The subtest still proves the lost-response case: the
helper made a durable receipt inside its grant, the execute response was lost, and the node must
adopt exactly that receipt with one lookup, journal it and acknowledge it once. A real helper
refuses an expired grant, so a receipt completed after expiry is not this mode. The window's end
stays covered by `deadline_between_receipt_and_response` (stamped 1 ns before expiry, response
after it), and a receipt that is not this execution's by `foreign_receipt`.

Checks on labci (`rv938-ckp`, `rv938-ckp2`, `-race`, 4 CPUs):

- The whole test, `-count=20` with the fix: 1200 of 1200 subtests pass (811 s).
- `transition_collect/lost_after_receipt` alone, `-count=100`: 100 of 100 pass;
  `transition_cleanup/lost_after_receipt` alone, `-count=100`: 100 of 100 pass; all five
  `transition_collect` modes, `-count=100` (the comparison run's selection): 500 of 500 pass.
- Deterministic check: a 400 ms sleep added before the fake execute in `lost_after_receipt` (longer
  than the window). With the fix, `lost_after_receipt` of all 12 families passes 36 of 36
  (`-count=3`). With the old fixture it fails 6 of 36 with the TST-136 error ("helper receipt
  lookup differs from the execution sent"). Six matches the two execution-window families
  (`transition_collect`, `transition_cleanup`) times three; the per-subtest log was not kept.
- Mutation: with the node's lookup acceptance replaced by "accept nothing" in
  `checkpoint_transition_collect.go`, the fixed subtest fails ("durable receipt not adopted"), so
  the fix did not make it pass vacuously.
- The unmodified old fixture passed 100 of 100 alone and 500 of 500 across the five modes in these
  runs: the natural failure rate depends on host load, which is why the delay check above is the
  evidence.
- These runs are at the PR head `25a5fb5c` (base `947787a8`). gofmt and `go vet ./internal/nodeclient` are clean.

## Not done

- The November `drained-test-initial-failure.log` and the TST-030 filtered output are not in the
  repository, so TST-012 and TST-030 are matched by mechanism, not by log.
- The checkpoint run stopped after 5 of the planned 11 passes (time limit, above).
- All runs are bound to `9da9d1c6`. This branch later merged the base at `947787a8`
  (#929, #931, #933, #934). That merge changed none of the test files or the code lines cited
  here. It changed other files in `internal/machines`, `internal/nodeclient` and
  `internal/httpapi` (audit producers, publication restore, lifecycle lookups); the runs were not
  repeated on it.
- No run reproduced the November host overload. These runs ran on a 32-core host shared with
  other agents' runs; inside the containers, CPU pressure was low.
