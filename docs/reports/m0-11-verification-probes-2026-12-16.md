# Measuring checks after checkpoint resume, 16 December 2026

The [December baseline](m0-baseline-2026-12-14.md#installed-checkpoint-baseline)
records a combined time through verification. For future cycles with
historical collection enabled, the [managed fixture](../../scripts/lab/managed_checkpoint_fixture.py)
adds `verification_seconds` to each completed verification in the private
managed checkpoint cycle rows. It reuses the start and end of the existing
verification interval and sends no extra requests.

## Reading the next run

Use the original, unrounded private result. Compare cycles within one
workload. Each value is the elapsed monotonic time since the preceding
boundary, including any scheduling delay and local validation.

| Field in event order | Work ending at this boundary |
| --- | --- |
| `incarnation` | From observed running through assignment, generation and command checks |
| `guest_sleep` | Authenticated guest execution of the two-second sleep, including transport |
| `counter` | RAM counter probe and continuity checks |
| `primary_markers` | Root and data marker comparison |
| `peer_boot` | Peer boot ID comparison |
| `peer_markers` | Peer root and data marker comparison |
| `receipt` | CLI status and resume receipt comparison |
| `bookkeeping` | Cycle recording, replay check and any acknowledgement-loss bookkeeping |
| `strategy_after_resume` | Complete workload hook, including writer verification for the disk strategy and additional checks for a joint run |

Before using a breakdown, require all nine finite nonnegative numbers.
Their sum should agree within a microsecond with `ready_and_verified`
minus `suspend` minus `resume` in the same row's `timing_seconds`.
Exclude the journal, runtime memory, backing and predecessor collection
observations that follow it. The two peer calls during suspension still
belong to `resume`. None of these intervals measures interactive readiness.

The [disk observer](../../scripts/lab/checkpoint_disk_progress.py) and
[joint network checks](../../scripts/lab/checkpoint_network_cycle_count.py)
validate the breakdown before accepting the report, including during
cleanup review. A single loop writes every row, so if one completed row
contains a breakdown, every completed row must have exactly the nine
fields above and satisfy the one-microsecond absolute tolerance.
The redacted summary is unchanged. Failed verification produces no
completed breakdown for that cycle. Reports with no breakdown remain
readable. These checks cannot distinguish removal of all breakdowns from
an older report. Rebuild the source inventory before a new run.

## Offline checks

From `scripts/lab` run

```sh
python3 -B -W error -m unittest test_checkpoint_historical_loop \
  test_managed_checkpoint_fixture test_checkpoint_disk_progress \
  test_checkpoint_disk_cycle_launcher test_managed_checkpoint_suspend_timing \
  test_checkpoint_joint_flow
```

On macOS ARM64, Python 3.11.15, 3.12.13 and 3.13.13 each passed 54 tests
and skipped five requiring a root-owned Linux bundle. A two-cycle fixture
used both the real monotonic clock and simulated per-call durations.
It checked the serialized breakdown, a second-cycle interruption, and
exclusion of a simulated 20-second journal read. A separate observer test
compared summaries with and without the optional measurements. No installed
guest ran. M0-11 remains open.

## Compatibility review

At `34f8ab6fe` the disk observer and network controller both accepted
a simulated report with 20 seconds added to one probe and no change to
the enclosing interval. The [joint test](../../scripts/lab/test_checkpoint_joint_flow.py)
now copies serialized timing fields from a two-cycle managed loop with
stubbed guest calls into both report types. Both accept the original
intervals, reject a two-microsecond discrepancy and reject a partial set
of rows. Both accept the older format after all breakdowns are removed.

Adding `test_checkpoint_network_cycle_count`, `test_checkpoint_network_witness_replay`,
`test_checkpoint_network_witness_controller` and `test_service_split_cleanup`
to the command above passed 103 tests on each of the same three Python
versions. Five tests per version required a root-owned Linux bundle and
were skipped. These checks establish report consistency only.
