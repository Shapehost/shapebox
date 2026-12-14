# Linux transfer matrix scheduling, 14 December 2026

**Keep the current groups for now.** All twelve measured groups fit the
[60-minute lane](../../scripts/ci/README.md#hostruntime-chunkssh). The
longest measured parent test, `io-c`, took 2,964.44 seconds, leaving
635.56 seconds before the test timeout. One Linux ARM64 sample per
sequence cannot establish how these timings will vary across runners.

## Observations

The [retained CSV](evidence/s39-linux-timing-2026-12-14.csv) covers the 31
I/O sequences and 26 process-death cases at `f6ca55a9e` with Go 1.27.3.
It uses only subtest PASS durations. The first log lists all 31 names in
the power-loss matrix, which uses the same sequence selector as the I/O
matrix. Its power-loss times and injection counts cannot substitute for I/O
durations. A separate complete `io-a` run supplied the four missing times. All four
summaries matched the retained fault counts. The separate `io-e` selection
supplies that group's times once. The later repeated start is excluded.

| Group | Timed / known | Parent elapsed (s) | Remaining (s) |
| --- | ---: | ---: | ---: |
| death-a | 10 / 10 | 1538.12 | 2061.88 |
| death-b | 2 / 2 | 1242.10 | 2357.90 |
| death-c | 14 / 14 | 695.41 | 2904.59 |
| io-a | 4 / 4 | 2547.43 | 1052.57 |
| io-b | 5 / 5 | 2875.42 | 724.58 |
| io-c | 5 / 5 | 2964.44 | 635.56 |
| io-d | 3 / 3 | 1634.35 | 1965.65 |
| io-e | 2 / 2 | 1158.46 | 2441.54 |
| io-f | 2 / 2 | 1179.04 | 2420.96 |
| io-g | 1 / 1 | 1856.40 | 1743.60 |
| io-h | 1 / 1 | 2039.09 | 1560.91 |
| io-rest | 8 / 8 | 235.66 | 3364.34 |

The parent values exclude builds and container setup. Summing rounded
subtest times differs from these parent values by at most 0.01 seconds.
These logs come from separate builds of one revision. They do not measure
the wall time of a simultaneously scheduled workflow.

## Scheduling option

If repeated runner measurements justify a change, moving
`transition-launch-retained` (263.51 s) from `io-b` to `io-e` and
`ordinary-disposal` (637.51 s) from `io-c` to `io-f` would give estimated
subtest totals of 2,611.91, 1,421.97, 2,326.92 and 1,816.55 seconds for
`io-b`, `io-e`, `io-c` and `io-f` respectively. This leaves both complement
groups intact. Repeat the heaviest groups on
the target runner before changing the schedule. No CI settings changed.

## Offline check

The [timing tool](../../scripts/ci/hostruntime_timing.py) reads current
`groups` and `args` output from the [chunk runner](../../scripts/ci/hostruntime-chunks.sh).
It applies the anchored parent and child selectors to every supplied row,
rejecting duplicate or ambiguously assigned records. It prints no headroom
for an empty group or one with an unknown duration. It cannot discover
omitted sequences. Keep an explicit row even when a time is unavailable.

```sh
python3 -IB scripts/ci/hostruntime_timing.py < docs/reports/evidence/s39-linux-timing-2026-12-14.csv
python3 -IB scripts/ci/test_hostruntime_timing.py
python3 -IB scripts/ci/test_hostruntime_chunks.py
```

All five timing checks and five existing group runner tests passed locally.
The rerun adds timings only. Each sequence counts once.
