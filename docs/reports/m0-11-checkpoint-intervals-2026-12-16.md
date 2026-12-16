# Linux checkpoint timing boundaries, 16 December 2026

In the [100 nested disk cycles](m0-baseline-2026-12-14.md#installed-checkpoint-baseline)
of `service-split-42deeea7e95b`, **33.34% of the time from cycle start
through verification elapsed after the fixture observed the machine
running**. The fixture spent 2,940.772 of 8,821.609 measured seconds in
that interval. It exceeded the suspended-to-running interval in 90 cycles.
These totals exclude collection, work between cycles, setup and teardown.

| Interval in seconds | n | Minimum | p50 | p95 | p99 | Maximum |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cycle start to observed running | 100 | 52.496 | 58.121 | 63.768 | 65.803 | 66.138 |
| Observed running through verification | 100 | 22.705 | 29.837 | 35.225 | 37.224 | 50.112 |

Cycle 99 took the longest through verification at 115.190 seconds.
It reached the running observation at 65.078 seconds, then spent
50.112 seconds on checks. Cycle 90 had the slowest running observation
at 66.138 seconds. To investigate cycle 99, the next run would need
individual probe timings. The record cannot attribute the delay to
the restore operation or to any particular check.

## Timer boundaries

The [archived harness review](m0-09-disk-review-2026-12-16.md#independent-comparison)
binds the scripts to `3e72b3cff`. Inspect the original timers with
`git show 3e72b3cff:scripts/lab/managed_checkpoint_fixture.py` and the
writer hook with `git show 3e72b3cff:scripts/lab/checkpoint_io_reliability_fixture.py`.

- The monotonic timer starts before progress persistence and the writer's
  pre-suspend observations. The first interval includes suspend, checks of
  the source, accounting and peer, resume and waiting for both checkpoint
  and machine to report running. It does not measure guest downtime.
- The second interval includes incarnation and command checks, an explicit
  two-second guest sleep, counter and disk marker reads, peer checks,
  receipt comparison and the writer continuity check. It ends before
  journal retrieval, memory and backing observations, and collection.
  It cannot measure time to first usable terminal or display.

These are two partitions of an existing measurement on the
[13 December installation](release-n-lw8-disk-2026-12-13.md#inputs).
No additional cycle, hardware qualification, capacity or service level
follows. M0-11 remains open for the [remaining measurements](m0-baseline-2026-12-14.md#still-needed).

## Reproduce from the published rows

Compute both intervals within each cycle before sorting. The nearest
ranks for 100 observations are 1, 50, 95, 99 and 100. I repeated the
calculation on the retained higher-precision redacted export. Both
sets agree to the displayed precision. From the repository root run

```sh
python3 -IB - <<'PY'
import csv
import hashlib
from decimal import Decimal as D
from pathlib import Path

raw = Path('docs/reports/evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv').read_bytes()
assert hashlib.sha256(raw).hexdigest() == 'a7c7ff9b1bc646d5f5864b87e1c870f4f3a2870b9c6d8e352efe4ce2bac57b21'
rows = list(csv.DictReader(raw.decode().splitlines()))
assert [int(r['cycle']) for r in rows] == list(range(1, 101))
running = [D(r['suspend']) + D(r['resume']) for r in rows]
total = [D(r['ready_and_verified']) for r in rows]
checks = [t - r for t, r in zip(total, running)]
for name, data in [('running', running), ('checks', checks), ('total', total)]:
    ordered = sorted(data)
    assert ordered[0] > 0
    print(name, *(f'{ordered[i]:.3f}' for i in (0, 49, 94, 98, 99)),
          'max cycle', data.index(ordered[-1]) + 1, 'sum', f'{sum(data):.3f}')
print('cycle 99', *(f'{data[98]:.3f}' for data in (running, checks, total)))
print('share', f'{sum(checks)/sum(total):.2%}')
print('checks longer than resume', sum(c > D(r['resume']) for c, r in zip(checks, rows)))
PY
```
