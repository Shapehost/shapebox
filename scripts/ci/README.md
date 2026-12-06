# scripts/ci

## hostruntime-chunks.sh

A whole-package `go test ./internal/hostruntime/` run takes about 7.3 hours on the lab-host runner (8 CPUs), far more than a 60-minute lane. Two matrices dominate it, and each is longer than a lane by itself: `TestHostruntimeTransferProcessDeathAtEveryDurableOperation` (about 62 min) and `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` (about 4.6 hours; `transition-repair` alone takes 32 min). `hostruntime-chunks.sh` splits the package into a fixed table of `-run`/`-skip` groups and splits those two matrices by subtest. Each group is meant to fit a 60-minute lane. The last column is each group's run time on the lab host (8 CPUs, `-count=1`); `qhist` and `qhist-renewals` ran as one 2740 s group, and their split times come from the per-test durations of that run and of an earlier one.

| Group | Selects | Lab host, 2026-11-28 |
| --- | --- | --- |
| `death-a`, `death-b`, `death-c` | the process-death matrix (22 kinds): the 10 kinds starting with `transition-`, `resume-` or `ordinary-`; `chain2-cleanup` and `chain2-cleanup-direct`; then every other kind (10 today) | 1430 s, 1140 s, 1298 s |
| `io-a` … `io-h` | the named sequences of the I/O-error matrix (`IO_A` … `IO_H` in the script) | 2469, 2626, 2618, 1497, 1488, 1996, 1698, 1944 s |
| `io-rest` | every other I/O-error sequence, including any new one | 236 s |
| `transfer` | the other `TestHostruntimeTransfer*` tests, such as the power-loss matrix | 37 s |
| `checkpoint` | `TestCheckpoint*` and `TestCold*` | 145 s |
| `reboot` | `TestReboot*` and `TestTransition*` | 857 s |
| `qhist` | the other `TestQualificationHistory*` tests, such as the prune I/O-error matrix | about 1410 s |
| `qhist-renewals` | `TestQualificationHistoryRetentionLongRunRenewals` (1250 renewals) | 1064 to 1332 s |
| `qhist-pool` | `TestQualificationHistoryRetentionLongRunPool` (2000 qualification runs) | 1652 s |
| `rest` | every other test and fuzz seed corpus (`-run . -skip` the families above) | 431 s |

Run it from the repository root, in the environment that [docs/testing/hostruntime-test-environment.md](../../docs/testing/hostruntime-test-environment.md) describes:

```sh
scripts/ci/hostruntime-chunks.sh check          # partition check, from go test -list
for g in $(scripts/ci/hostruntime-chunks.sh groups); do
  TMPDIR=/tmp/w scripts/ci/hostruntime-chunks.sh run "$g" -count=1 -timeout 60m
done
```

On the lab-host runner (`labci-run.sh`), run one group per container, after `chmod 755 /tmp && mkdir -m 700 /tmp/w`.

`check` lists the package with `go test -list .` and fails unless every top-level test and fuzz target falls into exactly one group. The groups that split one matrix by subtest count as one group. The last group of each split (`death-c`, `io-rest`) skips the named subtests, so it is their complement, and `rest` is the complement of the named families. So a new test or matrix subtest always runs in some group. Subtest names cannot be listed without running the matrix, so `check` cannot verify that a named sequence still exists; a renamed sequence moves to `io-rest` (a renamed death kind to `death-c`). Rebalance when a group no longer fits its lane: move subtest names between the variables at the top of the script and run `check`.

Each group selects tests with `-run`, so `TestMain` reports a missing environment precondition as a warning and continues, where a whole-package run would exit 2. Read the warnings at the top of each group's output.

## nodeclient

`./internal/nodeclient` needs no split: on a tmpfs `TMPDIR` the whole package runs with `-race` in under 10 minutes. On a disk `TMPDIR` its fsyncs make it take 24 to 34 minutes, so there it needs `-timeout 60m`. On `labci-run.sh` use `TMPDIR=/tmp/w` (tmpfs), not `/root/tmp`. See [docs/testing/nodeclient-test-environment.md](../../docs/testing/nodeclient-test-environment.md) ([TST-137](../../docs/security/findings-register.md#tst-137)).
