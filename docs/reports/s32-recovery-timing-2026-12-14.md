# LW12a recovery timing checks, 14 December 2026

The [offline evaluator](../../scripts/lab/lw12_dr/lw12_dr_record.py)
previously accepted 16 inconsistent synthetic records. Cases included
a reported outage shorter than the interval to serving, a different
snapshot in the receipt, missing stages and a stage longer than the whole
restore. A separately reproduced formatting error lost a second when
rounding a time just before the next second, day or year.

The [restore payload](../../scripts/lab/lw12_dr/lw12-dr-restore.sh)
now rounds the complete timestamp before separating seconds and
milliseconds. The evaluator compares the scheduled entry with the
receipt's source snapshot at nanosecond precision, including equivalent
UTC offsets. It requires the snapshot to precede the declared disaster
and the serving instant to follow it.

| Measurement | Independent check |
| --- | --- |
| Age of the recovered metadata | Disaster time minus snapshot time |
| Time to serving | Serving time minus disaster time |
| Stage breakdown | Sum of the non-overlapping measured steps fits inside the total |

The two endpoint comparisons allow one millisecond of independent
rounding. The stage check allows half a millisecond per rounded value,
including the total. There can be gaps between timed steps. Off-host
key verification has no measured local duration. Its separate custody
evidence remains required.

In the three-run fixture, a failed first timing record leaves the
second and third measurements visible. The drill fails and the
evaluator withholds the objective judgment. Tests also cover a valid
one-millisecond difference, an invalid two-millisecond difference,
and rejection of non-finite objectives. The [runbook](../runbooks/control-plane-dr-drill.md#pins-of-the-lw12a-payloads)
pins the updated files. No historical run records were changed.

## Local verification

All 52 tests passed on Python 3.9.6 in 161.790 seconds. The 22 evaluator,
payload text and digest tests also passed on Python 3.12.13 and 3.13.13
with warnings treated as errors.

```sh
python3 -B -m unittest discover -s scripts/lab -p 'test_lw12_dr_*.py'
```

The [fixture](../../scripts/lab/test_lw12_dr_payloads.py) uses a temporary
filesystem, simulated database and service commands and a loopback
control-plane stand-in. No installation or real backup was used.
[OPS-06](../security/findings-register.md#ops-06) remains open. The
[owner decision](../decisions-brief.md#storage-and-retention) requires
a proposal based on measurements and owner confirmation. These checks
establish neither a recovery objective nor a retention period.
