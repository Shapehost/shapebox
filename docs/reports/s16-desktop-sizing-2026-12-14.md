# OPS-08 desktop sizing evidence · 14 December 2026

**One retained run passed both desktop phases and cleanup.** Its
[preflight](evidence/m3-desktop-integration/runtime-attempt12-result.json)
recorded 27,044,450,304 available bytes. The local fixture required
26,575,110,144 bytes, leaving 469,340,160 bytes (447.60 MiB) above that
requirement at admission. This reading predates the workload and belongs
to the November lab. It cannot establish peak disk consumption or current
free space.

## What the seven measurements mean

The [offline checks](../../scripts/lab/test_desktop_sizing_evidence.py)
read all 12 [desktop integration](m3-desktop-integration-2026-11-14.md)
attempt results. Seven retain disk preflight measurements. The table
uses available bytes minus required bytes, converted to MiB after
subtraction. The other five attempts supply no disk preflight sample.

| Attempt | Image build | Preflight surplus, MiB | Outcome |
| --- | --- | ---: | --- |
| 5 | Original | 2,873.24 | Desktop workflow incomplete |
| 6 | Original | 2,873.13 | Desktop workflow incomplete |
| 7 | R5 | 448.07 | Desktop workflow incomplete |
| 9 | R5 | 448.14 | Desktop workflow incomplete |
| 10 | R5 | 448.00 | Workflow completed, cleanup failed |
| 11 | R5 | 447.82 | Workflow completed, cleanup failed |
| 12 | R5 | 447.60 | Workflow and cleanup passed |

The two [original](evidence/m3-desktop-integration/image-build-manifest.json)
and [R5](evidence/m3-desktop-integration/image-r5-build-manifest.json)
build manifests specify 4 GiB root and 1 GiB data images. The tests
match their digests to provenance and compare each candidate's image
hashes and profile with its qualification receipt. The passing run's
[initial](evidence/m3-desktop-integration/runtime-attempt12-initial-receipt.json)
and [cold restart](evidence/m3-desktop-integration/runtime-attempt12-cold_restart-receipt.json)
receipts have distinct IDs, the same project and machine, and all
phase-specific browser checks.

## Reconcile the budgets

- The [template](../../examples/linux-onboarding/desktop-template.json)
  allocates 2 vCPUs, 2,048 MiB guest RAM and 512 MiB overhead. The
  qualification receipts record cgroup limits of 200,000 CPU microseconds
  per 100,000, 2,684,354,560 memory bytes and 256 tasks. These limits
  describe the qualification process. They supply no desktop utilization
  samples.
- The [node capacity](../../examples/linux-onboarding/node-capacity.json)
  and [project quota](../../examples/linux-onboarding/project-quota.json)
  each cover one desktop reservation. The 6,144 MiB disk component plus
  the separate 6,144 MiB snapshot budget make 12,288 MiB. The
  [fixture](../../scripts/lab/desktop_fixture.py) also reserves another
  12,288 MiB for qualification and adds a 768 MiB floor. That totals
  25,344 MiB for this fixture alone. Recalculate for the actual
  [installation and concurrent holds](release-n-capacity-2026-12-13.md).

## Outstanding measurement

During a future authorized desktop run, correlate each machine generation
with its runtime cgroup. Record CPU usage and throttling deltas, memory
current and peak, OOM counters, task peak and filesystem space over the
initial workflow, restart, concurrent load if admitted, and cleanup.
Keep browser executor and helper service peaks separate. Record the
workload, duration, concurrent sessions and response times together with
resource samples and failures. Missing counters or a replaced cgroup
leave the affected interval unmeasured. No production size or support
threshold follows from these historical receipts.

## Verification

The 18 sizing and fixture tests passed on Python 3.9, 3.11, 3.12 and
3.13 on macOS ARM64. A temporary substitution that removed the snapshot
budget from the qualification reserve failed the comparison. The CI
Python runner lists the new file as `run`. No host or guest was probed.

```sh
cd scripts/lab
python3 -B -W error -m unittest test_desktop_sizing_evidence test_desktop_fixture
```
