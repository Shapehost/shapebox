# G0 decision inputs, 16 December 2026

**Hold G0.** These recommendations update the [earlier gap review](g0-gap-review-2026-12-14.md)
against the record through `efc0fc74b`. All four [M0-12 decisions](../lab-qualification-report-template.md#gate-decision)
remain pending. A named reviewer and the owner must identify the exact
candidate, supported scope, blocking findings and report revision, then
record each disposition and date. No workload or rental is authorized here.

## What the two hosts established

The [Paris comparison](lw18-paris-inventory-2026-12-16.md) found two
distinct EPYC 7272 servers with disjoint disk serials. CPU features,
microcode, kernel image and KVM settings agreed. BIOS versions differed
and the boot argument hashes differed for an unknown reason. Each host
had three additional NVMe drives with no observed partitions, holders,
filesystems or mounts. Neither host received a data filesystem or
Shapebox installation. The manual inventory used first-connection SSH
trust. Both servers and keys are gone. The four-hour inventory approval
is spent.

**Pool admission remains open.** Obtain independent identity and power
target checks on the actual pair, review firmware and the boot template
before collection, and compare the installed compatibility fields on both
hosts. Record any differences and the human pool decision. Complete the
[P0-09 through P0-12 record](../lab-qualification-report-template.md)
with the exact dependency matrix, including guest inputs and browser,
isolated object storage, measured baselines and cleanup receipts. Neither
a repeated alias nor two nested guests prove physical independence.

## Recommendations for separate review

| Area | Recommendation | Evidence needed to proceed further |
| --- | --- | --- |
| Linux | Proceed with dedicated-host qualification only. The [nested disk review](m0-09-disk-review-2026-12-16.md) accounts for the failed attempt at 20 cycles and the separate clean 100-cycle run. | For tier 2, repeat 100 disk cycles on each host with verified process and writer continuity. Capture cold and cached boot, CPU, memory, terminal and display measurements. Complete installed socket isolation, network checks and teardown. |
| Android | Revise the schedule around an eligible host. The [replacement disks](android-builder-2026-12-16.md#replacement-disk-verification) and offline package checks establish inputs only. The single-node qualification scope excludes registration and lifecycle runs. | Verify the selected initrd and paired disks at install. Under a separate lifecycle scope, run cold readiness and two cycles on B, then a fresh 100 with display, ADB, Binder, app state and clock evidence. Investigate every failure and verify cleanup. |
| Storage | Proceed with local storage qualification only. The inventory gives no XFS performance result. The [restore races](m4-recovery-2026-12-16.md#target-staging-release-during-a-published-restore) exercised control-plane decisions. | On approved volumes measure independent writable clones, paired disk generations, sustained growth, full copies and reclamation. For remote disk recovery, take the source offline and verify both disks after boot on the independent target. |
| Checkpoints | Revise the sequence. The [network attempt](network-hundred-cycle-d03d-failure-2026-11-17.md#observed-boundary) completed 12 cycles and lacks a completion receipt for resume 13. The cause remains open. | Investigate before separate witnessed two-cycle and 100-cycle campaigns. Check reconnect, clock and session recovery, active-write drain, interrupted commit and backing retention. Power interruption requires separate consent. Keep remote suspend disabled and cross-host RAM restore unqualified. |

Preserve the [32 retained markers](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check)
and their archives. Keep lab01 off. The nested reference cannot substitute
for either dedicated host. Resolve the applicable [open findings](g0-gap-review-2026-12-14.md#findings-and-decisions-for-the-reviewer)
against the selected release and recheck all accepted risks in scope.

## Delivery estimate under the one-day limit

The [Paris inventory](lw18-paris-inventory-2026-12-16.md#evidence-and-cleanup)
took 17 minutes 22 seconds per host from watcher start to confirmed
absence. The two intervals overlapped. This observation covers the
inventory scope only and cannot predict setup or cleanup for installed
workloads.

The [installed disk campaign](release-n-lw8-disk-2026-12-13.md#terminal-verification)
took 10,011.563 seconds including fixture setup and cleanup, about 36
verified cycles per elapsed hour. The [8,821.609 seconds through verification](m0-11-checkpoint-intervals-2026-12-16.md)
are part of that total. At unchanged throughput, two serial campaigns
would consume about **5 hours 34 minutes** for disk cycles alone. This
scenario excludes provider provisioning, host installation, other profiles,
failure investigation, retries and final host removal. It uses one nested
run. No dedicated-host throughput or parallel speedup has been measured.

Apply the [24-hour ceiling](../runbooks/lw18-two-host-lab.md) from the
first allocation request through verified removal of both hosts and keys.
A shorter rental or cost limit takes precedence. Before each case,
subtract elapsed time and the reserved cleanup interval. Defer the case
if its complete duration cannot fit. Keep failed attempts and unrun cases
separate. The independent 72-hour soak cannot use this window.

**Delivery date remains unestimated.** Recalculate after timing admission,
the first representative disk run, witnessed network and Android pilots,
restore and cleanup. Use separate per-profile measurements and include
investigation and rerun time. A booking ceiling alone cannot establish
that the remaining [two-host cases](../runbooks/lw18-two-host-lab.md)
will fit or that the milestone will pass.

## Default observation windows reviewed on 17 December

The [disk launcher](../../scripts/lab/checkpoint_disk_cycle_launcher.py)
defaults to 39,600 seconds per 100-cycle run. The
[network controller](../../scripts/lab/checkpoint_network_witness_controller.py)
allows its sampler 120 seconds beyond the controller timeout. The
[default budgets](../../scripts/lab/checkpoint_network_cycle_count.py)
therefore give the two network samplers 5,040 and 40,320 seconds.

Reserving these full windows serially on the pair takes 124,560 seconds
(34 hours 36 minutes) for two disk runs and the two network runs.
Even hypothetical simultaneous disk runs followed by serial network
runs would reserve 23 hours 36 minutes. That leaves only 24 minutes
for provisioning, installation, Android, other checks and final cleanup.
These are observation limits. Actual runtimes may be shorter, and
a timeout can leave work running. Keep the 24-hour ceiling, reserve
cleanup first and defer cases without sufficient measured time.

## Pilot order review on 25 December

At `fb8b0c919`, two synthetic ledgers gave identical summaries. Both
included an early Android 100-cycle run, a completed two-cycle pilot
and a later successful long run. Only one early run used the selected
release. At `8f7b09fe4` the [ledger review](../../scripts/lab/lw18_campaigns.py)
reported one early attempt for that selection and zero for the other.
Both global counts remained one.

All 23 campaign tests and six window tests passed. A mixed fixture
retained five early attempts overall, including two for the chosen
Android configuration and one for the chosen network configuration.
Later successes left those counts intact. These tests cover reporting
only. Installed runs and the four independent decisions remain open.

## Selected attempts on 26 December

At `38350dc92` two synthetic ledgers produced identical summaries.
Both hosts had previously passed. Host A then recorded a diagnosed
failure after 99 passes with clean teardown. Only one ledger assigned
that failure to the chosen release.

The [campaign reader](../../scripts/lab/lw18_campaigns.py) now reports
one incomplete attempt and a failed latest result for A on that release.
The other ledger still reports 100 passes and zero incomplete attempts
for the selection. A subsequent successful rerun preserves the earlier
incomplete count. The unwrapped ledger format is unchanged.

All 62 LW18 fixture tests passed. The [report template](../lab-qualification-report-template.md#optional-offline-check-of-cycle-rows)
keeps the original pilot order, diagnosis and cleanup checks separate.
The result grants neither host admission nor qualification. No physical
pair or human disposition was available for this comparison.
