# G0 risk qualification review, 14 December 2026

**Recommendation — hold G0.** Two of the twelve [M0 tasks](../implementation-tracker.md#m0--prove-the-risky-primitives)
pass within their recorded scope. Ten lack required evidence or a decision.
The [November audit](m0-m2-m4-exit-gate-audit-2026-11-30.md) predates a
successful installed disk campaign, a separate physical host trial and
a [draft two-host procedure](../runbooks/lw18-two-host-lab.md).
None of the five exit assertions has full representative evidence.

This is a desk review of the record at `43808cddb`. The named reviewer,
final candidate and formal decision remain outstanding. The installed
[Linux disk run](release-n-lw8-disk-2026-12-13.md#terminal-verification)
used release `185d6fd5f0e49f94813b20533da592c8b0037548` with harness
`3e72b3cffd17be98806017b5fdeb8f321805fb88`. Its binary and guest pins
are in the [input table](release-n-lw8-disk-2026-12-13.md#inputs).
The [locally staged archive](format4-rebuild-2026-12-14.md#retirement-refusal-build)
at `2eade2ab7` has no installed credit from that run.

## Follow-up on 16 December

The [Paris comparison](lw18-paris-inventory-2026-12-16.md) fills the initial
hardware columns for M0-01. Two dedicated machines agreed on CPU features,
microcode, kernel image and KVM settings. BIOS versions and boot argument
digests differed. Both machines and keys were removed. The installed
class, workload measurements and human decision remain open. The tables
below preserve the 14 December assessment.

## Exit assertions and task evidence

| Exit assertion | Result | Missing evidence |
| --- | --- | --- |
| Reproducible two-host lab | Blocked | Paired dedicated host inventories, matched installs, redacted receipts and cleanup on both. |
| Exact dependency matrix | Blocked | Complete both host columns, including firmware, microcode and guest inputs. Record the browser used for acceptance. |
| Benchmark report | Blocked | Comparable measurements on both physical hosts with cache state and the workload recorded. |
| Linux 100 cycles | Blocked | Repeat on representative hardware, complete the independent network run and resolve unexplained failures. |
| Android 100 cycles | Blocked | Installed managed Android evidence on representative hardware for all 100 cycles. |

Use the [earlier clause map](m0-evidence-map-2026-11-30.md) for individual
boot, storage and recovery receipts. The table below assigns the remaining
checks under the [completion ledger](../plans/completion/milestones.csv).

| Task | Result and evidence | Owner and next proof |
| --- | --- | --- |
| M0-01 | Blocked. [One Xeon trial](hardware-admission-2026-12-13.md) used SATA. Both nested nodes share one physical parent. | S07 / L18 must compare two dedicated hosts including CPU features, microcode, kernel, KVM, cgroups, storage and network before proposing a pool. |
| M0-02 | Blocked. The disk fixture proved setup, execution, collection and cleanup on one installation. [32 retained markers](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check) still prevent reuse. | S39 / L01 must demonstrate a clean repeat with explicit changes, versions, hashes, sanitized logs and cleanup. Preserve the existing archives. Repeat on the L18 pair. |
| M0-03 | Pass for adapter selection. [Firecracker and jailer 1.16.0](../architecture/firecracker-adapter.md), the SDK comparison and omitted operations support the typed Unix socket client at `fd1d648`. | S07 should recheck the pins when freezing a candidate. No SDK benchmark claim. |
| M0-04 | Blocked. The physical trial showed three jailed boots, vsock and disk markers. On 15 December, the [isolated socket test](m0-api-socket-observation-2026-12-13.md#disposable-linux-sockets-on-15-december-2026) verified Linux metadata and peer denial on two scratch listeners with synthetic launch records. | S17 / L01 and L06 need the installed socket metadata and denied access from the other runtime UID, IPv6 and hostile guest checks, and clean teardown on the pinned build. |
| M0-05 | Blocked. [XFS kernel clones](../plans/completion/execution.md#lab-tooling-and-kernel-clone-verification) passed on synthetic images. L08D supplied free-space samples and 31 stable readings after exit. | S16 / L07 and L18 must measure sustained growth and time to reclaim space, and confirm paired generations, clone independence and full-copy behavior on the target volumes. |
| M0-06 | Pass for the [Android 14 boot](../architecture/android-kernel-candidate.md) with kernel 6.1.167. Run `android-7411828a221f` covered Binder, memory requirements, ReDroid, loopback ADB, decoded software display and cleanup. | S30 should bind the managed test to its own pinned profile. No lifecycle credit from this boot. |
| M0-07 | Blocked. L08D preserved the RAM process and verified both writer prefixes. The [clone observer](s26-clone-observer-2026-12-14.md) still needs a real retained disk. | S25 / L05 and L13 need active-write drain and commit interruption evidence, original exit and matching-generation restore. L13 requires separate power consent. |
| M0-08 | Blocked. Installed disk cycles show repeated process recovery and backing cleanup. [Network evidence checks](s29-network-cycle-evidence-2026-12-14.md) have local coverage. | S28 / L08N must correlate the network witness with reconnect, guest clock and session recovery. L13 must establish backing retention through interruption. |
| M0-09 | Blocked. The failed `service-split-369368dfb1a4` stopped after 20 verified cycles. Maintenance released the holds. A fresh `service-split-42deeea7e95b` passed 100/100 with cleanup, resolving CKP-30/31 for the disk profile. | S29 needs the separate L08N campaign and representative repeat. Retain the [earlier resume 13 failure](../plans/completion/execution.md#checkpoint-hardware-and-rehearsal-evidence) for investigation. |
| M0-10 | Blocked. The [100-cycle simulation](m0-10-checkpoint-identity-2026-12-14.md) validates receipt checks only. | S31 / L15 needs 100 installed cycles with display, ADB, Binder, app state and clock evidence per cycle, investigation of failures and teardown. |
| M0-11 | Blocked. The [December update](m0-baseline-2026-12-14.md) to the [baseline](m0-baseline-and-compatibility-2026-11-17.md) and [recovered pins](ins-15-compatibility-2026-12-14.md) leave the original M1 Chrome version unknown. Physical jailer readiness took 1.209–1.214 seconds with unknown cache state. | S34 / L07 and L18 need comparable cold and cached boot, CPU, RAM, disk growth, checkpoint and restore, Android frame, display and terminal measurements. |
| M0-12 | Blocked. The [qualification report](../lab-qualification-report-template.md) still needs the two-host results and the P0-09 through P0-12 evidence, including Android inputs and isolated object storage. | S07 should present the complete report to a named reviewer for the four decisions below and revise the estimate using measured throughput. |

## Timing evidence for the next booking

I recomputed the following seconds from the [installed run CSV](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv).
The rows cover cycles 1 through 100 in order with zero reported failed
events. Each column has 100 observations. The lower median and nearest-rank
p95 use sorted positions 50 and 95, counting from one.

| Fixture interval | Minimum | Lower median | p95 | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Suspend | 29.811 | 33.624 | 39.322 | 41.372 |
| Resume | 22.229 | 24.332 | 26.894 | 28.409 |
| Cycle start through readiness and verification | 76.142 | 87.959 | 99.000 | 115.190 |

The last row includes both earlier intervals. These elapsed times include
fixture work. They do not measure display latency or promise a service level.
The successful campaign took 10,011.563 seconds, about 2 hours 47 minutes
including fixture setup and cleanup. The failed attempt, maintenance and
diagnostics consumed additional time. The [window estimates](../lab-evidence-plan.md)
allow 1–2 days for the network campaign, 1–2 days **plus** the Android
cycle run for L15 and several days for L18. Reserve separate recovery
and cleanup time. A four-hour rental can test one host's admission.
It cannot cover this schedule. There is no defensible delivery date until
the pair, witness and Android capacity are booked and measured.

## Findings and decisions for the reviewer

The [G0 ledger](../plans/completion/findings.csv) assigns LAB-01 through
LAB-57. The [register](../security/findings-register.md#lab-01) records
35 fixed, 14 open, four needing lab proof and four accepted risks.

| Proposed severity and status | Owner | Disposition before review |
| --- | --- | --- |
| Medium open, LAB-01 to LAB-09 | S17 (01), S39 (02, 07, 08), S29 (03–06), S05 (09) | Resolve qualification and session recovery gaps, explain network cleanup and KVM stalls, verify capacity and parent changes, and repeat boot prerequisites. |
| Low open, LAB-13, 14, 16, 18, 20 | S06 (13, 18, 20), S39 (14, 16) | Verify staged file modes, object store restart and parent attribution during authorized runs. |
| Medium needing proof, LAB-21, 23–25 | S17, S20, S40 | Match the agent and image to the release, repeat relay restart and obtain separate retained recovery and certificate evidence. |
| Low accepted, LAB-26–29 | S43 | Recheck the bounded GID, helper provenance, lab certificate and witness session assumptions before reuse. |

**Provisional recommendations for M0-12.** The owner and named reviewer
must record proceed or revise separately for each area, identify the
approved candidate and scope, and sign the [review record](../implementation-tracker.md#milestone-sign-off-template).

- **Linux — proceed with qualification only.** Select the dedicated pair and exact Linux distribution and kernel combination. Require clean installation, baseline and cycle evidence before declaring support.
- **Android — revise the host allocation.** The [current lab](lab-feasibility-2026-12-13.md) falls short of 6 vCPU, 20.5 GiB available memory and 196.375 GiB free disk together. Confirm a named eligible target and window before L15.
- **Storage — proceed with local qualification only.** Obtain independent storage, recovery target and custody evidence for the wider scope. Retain explicit deletion and preserve the unresolved installation history.
- **Checkpoints — revise the qualification schedule.** Reserve a separate empty-host slot after L07 and S29, an independent witness for L08N and an isolated, explicitly authorized L13 window after L12. Keep remote suspend disabled pending deployment-controlled external key management and encryption before any real RAM upload. Same-host evidence gives no cross-host RAM restore credit.

## Evidence supplement, 16 December 2026

**G0 remains on hold.** This desk review at `0f57b47f1` adds evidence to
the 14 December assessment. All task and gate statuses remain unchanged.

**M0-08 and M0-09 share one installed disk pass.** The
[interrupted attempt](evidence/release-n-lw8-disk-2026-12-13/failed.csv)
ended after 20 verified cycles when the harness counted live helper
intents without accounting for a retirement. The
[fresh attempt](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv)
contains cycles 1 through 100 in order, 99 predecessor collections and
zero recorded failed events. The [terminal checks](release-n-lw8-disk-2026-12-13.md#terminal-verification)
verified process continuity, persistent writes, peer isolation, deletion
and release of reservations.

- **M0-08.** The [backing checks](release-n-lw8-disk-2026-12-13.md#restore-evidence-review)
  compared device, inode, size and mode across collection. The harness
  did not rehash the current backing afterward. L13 still needs installed
  power loss during collection. L08N must correlate the network witness
  with guest clock correction, reconnect and session recovery.
- **M0-09.** The pass covers the nested disk profile. Repeat it on
  representative dedicated hardware. The [earlier network attempt](network-hundred-cycle-d03d-failure-2026-11-17.md#observed-boundary)
  completed 12 cycles and lacks a completion receipt for resume 13.
  Its cause remains unknown. Preserve that failure and investigate it
  before the [separate witnessed campaign](../runbooks/network-checkpoint-witness-controller.md#separate-100-cycle-acceptance).

**M0-10.** At `a2f01c2d6`, the [Android report checks](../plans/completion/execution.md#integrated-restore-checks-on-16-december-2026)
required verified source deletion after checkpoint retirement and before
the leak scan. JSON and Markdown both recorded a failed run when deletion
failed after 100 successful simulated cycles. At `bff451cef`, the
[offline build comparison](../plans/completion/execution.md#release-and-qualification-checks-on-16-december-2026)
accepted the 15 December candidate metadata with its original guest agent
and rejected the newer agent against the same recorded disk hashes.
L15 still needs an installed 100-cycle run with display, ADB, Binder,
app state, clock and cleanup evidence.

**M0-12.** At `2b3bf89b7`, the [campaign checker](../lab-qualification-report-template.md#optional-offline-check-of-cycle-rows)
counts distinct host aliases with a complete Linux disk run. Repeating
a run on B counts once. For tier 2, verify A and B against their original
inventories and receipts and establish physical independence. The
[review record](../lab-qualification-report-template.md#gate-decision)
still needs separate Linux, Android, storage and checkpoint decisions
from the reviewer and owner, plus a revised delivery estimate.

**M0-02 follow-up, 16 December 2026.** The [sixth R8 drill](r8-fresh-install-drill-2026-12-15-sixth.md#installed-observations)
at `9545c0926` passed steps 1–11 on one nested guest, including reboot,
teardown and reinstall. The [transcript and cleanup review](r8-fresh-install-drill-2026-12-15-sixth.md#private-evidence-and-cleanup)
covered 77 wrapper commands. All four filtered sweeps had zero residual
lines. The exact subtype of one backup journal match remains unknown.

The later [boot cleanup checks](../../scripts/lab/README.md#cleanup)
at `1a3109663`, [timing tests](../../scripts/lab/test_boot_timing.py) at
`06cdecfad` and [checkpoint and Android tests](../../scripts/lab/test_checkpoint_namespace_cleanup.py)
at `094538a42` cover a command timing out after creating a resource.
The harness leaves objects of uncertain ownership untouched and reports
cleanup as unverified. These checks ran offline. L01 still needs a clean
repeat after review of the [32 retained markers](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check).
The dedicated L18 pair still needs separate setup, run and cleanup records.
