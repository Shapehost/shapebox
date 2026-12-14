# Checking steady soak observations, 14 December 2026

A [synthetic 72-hour recording](../../internal/soak/steady_coverage_test.go)
had one successful control-plane scrape at the start of the steady phase.
A peer had two, separated by 70 hours and one nanosecond with one failed
scrape between them. The original reports could pass without identifying
either interval.

The [coverage calculation](../../internal/soak/steady_coverage.go)
reports the largest gap for each target in each run, including the edges
of the steady phase. The combined report kept the 72-hour gap separate
from the peer's 70-hour gap. The text report retained the extra nanosecond.
Additional cases covered leading and trailing gaps, empty samples,
concurrent scrapes of different targets and a missing target. The tests
use synthetic timestamps and establish no elapsed soak time.

Six changes to a recording previously passed the single and combined
`recorded_run` checks. These included an unknown target or phase, a
success with an error, a steady scrape before the phase, a scrape after
finish and a late baseline. All six now fail both reports. Per-target
timestamps and phases must progress in order. Duplicate configured
targets are refused.

The [runbook](../runbooks/soak.md) describes the coverage fields and
manual review. No tolerance changed. A long gap alone does not determine
the verdict. [OPS-01](../security/findings-register.md#ops-01) still
requires an installed multi-day exercise and review of the observations.

The following checks passed on macOS ARM64 with Go 1.27.3.

```sh
go test -p 1 -race -count=1 ./internal/soak ./cmd/soak-harness ./scripts/lab/capacity-latency
go vet -p 1 ./internal/soak ./cmd/soak-harness
```
