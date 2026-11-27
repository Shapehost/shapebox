# scripts/ci

## hostruntime-chunks.sh

A whole-package `go test ./internal/hostruntime/` run takes longer than a 60-minute lane on the lab-host runner (8 CPUs). `TestHostruntimeTransferProcessDeathAtEveryDurableOperation` alone took 3768 s there (see [the test environment doc](../../docs/testing/hostruntime-test-environment.md#lab-host-runner-root-not-privileged---tmpfs-tmp)). `hostruntime-chunks.sh` splits the package into a fixed list of `-run`/`-skip` groups. Each group fits a 60-minute lane:

| Group | Selects |
| --- | --- |
| `death-a` | the process-death matrix subtests whose kind starts with `transition-`, `resume-` or `ordinary-` |
| `death-b` | every other process-death matrix kind, including any new one |
| `transfer` | the other `TestHostruntimeTransfer*` tests (the power-loss and I/O-error matrices) |
| `checkpoint` | `TestCheckpoint*` and `TestCold*` |
| `reboot` | `TestReboot*` and `TestTransition*` |
| `rest` | every other test and fuzz seed corpus (`-run . -skip` the families above) |

Run it from the repository root, in the environment that [docs/testing/hostruntime-test-environment.md](../../docs/testing/hostruntime-test-environment.md) describes:

```sh
scripts/ci/hostruntime-chunks.sh check          # partition check, from go test -list
for g in $(scripts/ci/hostruntime-chunks.sh groups); do
  TMPDIR=/tmp/w scripts/ci/hostruntime-chunks.sh run "$g" -count=1 -timeout 60m
done
```

On the lab-host runner (`labci-run.sh`), run one group per container, after `chmod 755 /tmp && mkdir -m 700 /tmp/w`.

`check` lists the package with `go test -list .` and fails unless every top-level test and fuzz target falls into exactly one group, counting `death-a` and `death-b` as one group: they split the death matrix by subtest name, and `death-b` is the complement of `death-a`. `rest` is the complement of the named families, so a new test always runs in some group. Only rebalance when a group no longer fits its lane: change the regular expressions at the top of the script and run `check`.

Each group selects tests with `-run`, so `TestMain` reports a missing environment precondition as a warning and continues, where a whole-package run would exit 2. Read the warnings at the top of each group's output.
