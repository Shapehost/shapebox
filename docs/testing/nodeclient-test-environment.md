# nodeclient test environment

`./internal/nodeclient` tests run the node client against real files in `t.TempDir()`. The client's journals (state, commands, publications, execs, qualification history, checkpoints) write each durable record with a file `fsync` and usually a directory `fsync`. The fixtures make tens of thousands of these writes. So the package's run time is set by the fsync latency of the file system that holds `TMPDIR`, not by the CPU or by sleeps ([TST-137](../security/findings-register.md#tst-137)).

## Use a tmpfs `TMPDIR`

On tmpfs, `fsync` returns at once. The tests make the same system calls and check the same things, so nothing is skipped or stubbed. No test relies on the disk to make data durable: the power-loss cases model the loss in the test (`powerLossModel` in `qualification_history_crash_test.go` and the `power-loss` mode in `publication_journal_retention_crash_test.go` undo every change since the last fsync or directory sync), and `TestPublicationJournalRetirementProcessDeath` SIGKILLs a child process, after which the page cache keeps every write on any file system. Which syscalls and fsyncs happen, and in which order, is checked through the client's fault and op hooks, not through the disk. In a container:

```sh
docker run --rm --tmpfs /tmp:exec,size=4g -v "$PWD":/src -w /src golang:1.27.3 sh -c '
  mkdir -m 700 /tmp/w
  TMPDIR=/tmp/w go test -race -count=1 ./internal/nodeclient/'
```

On the lab-host runner (`labci-run.sh`, which mounts a 4 GiB tmpfs at `/tmp`), use `mkdir -m 700 -p /tmp/w && TMPDIR=/tmp/w`. Do not reuse the hostruntime `TMPDIR=/root/tmp` there: `/root` is on the container's overlay disk.

A run whose `TMPDIR` is on a disk still passes, but it is slow. Give it `-timeout 60m`; go test's default of 30 minutes is too short with `-race` and too close without (a timeout panics in whichever test happens to be running, which then looks like the failure).

On Linux, the package's `TestMain` (`internal/nodeclient/testenv_linux_test.go`) prints one note when `os.TempDir()` is not tmpfs or ramfs. It does not change the run. go test shows it with `-v`, or when the package fails or times out.

## Measured run times

Lab host, `golang:1.27.3`, 4 CPUs, `-count=1`, whole package, base `4b79667b`:

| `TMPDIR` | `-race` | Run time |
| --- | --- | --- |
| overlay disk (`/root/tmp`) | no | 1,437 s |
| overlay disk (`/root/tmp`) | yes | 2,008 s |
| tmpfs (`/tmp/w`) | yes | 535 s |

At the #976 head (`5bd0e01f`, same setup, `-v`, runs side by side on the shared lab host):

| `TMPDIR` | `-race` | Run time |
| --- | --- | --- |
| overlay disk (`/root/tmp`) | yes | 2,080 s (past the 30-minute default) |
| tmpfs (`/tmp/w`) | yes | 545 s, 544 s, 544 s (3 of 3 pass, 381 tests each) |

In those runs `TestPublicationJournalRetirementProcessDeath` took 302 s on disk and 55 s on tmpfs; `TestExecRetentionReceiptGateAndMonotonicFloor` 74 s and 1 s.

Two tests alone show the effect: `TestExecRetentionReceiptGateAndMonotonicFloor` 64 s on disk and 0 s on tmpfs; `TestPublicationJournalRetirementProcessDeath` 228 s and 4 s. A CPU profile of the disk runs shows the test process on the CPU for 1 to 4 % of the wall time.

On tmpfs, the slowest tests under `-race` are `TestPublicationJournalRetirementProcessDeath` (10 child processes, 59 s), `TestSiblingFamiliesSettleLostResponseByOneLookup` (60 subtests, each with a fixed 300 ms grant window, 43 s) and `TestQualificationHistoryLongRun` (1,150 renewals, 29 s). None needs a split.
