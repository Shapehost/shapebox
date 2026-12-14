# Release N install A capacity on lab02, 13 December 2026

**Hold H-N2 (4) and the capacity pins.** No single safe profile for LW2–LW13 follows from the current source. Even an arbitrarily large quota would leave two blockers. One qualified node generation cannot serve both candidate images, and the LW8 network launcher requires an empty installation. The multi-day soak and overlapping storage holds also lack an agreed upper bound.

The initial offline review was at `a594f8a92`, with the LW6 and network staging cross-check at `dafb1c7d1`, for [L01](../plans/completion/delegation.md#l01) and [H-N2](../runbooks/release-n-lab02-install.md#c1-install-shape-decisions-h-n2). It changes no acceptance condition, install shape, window order or authorization. The numbers below are conditional sizing inputs for the C review. [Format 4](../runbooks/release-n-format4.md) requires separate review of capacity and the smoke profile. The [older install tool](../../scripts/lab/release_n_lab02_install.py) supplies the G3 arithmetic, not an approved release N plan.

## Evidence and bounds

- [Guest inventory](fresh-m0-lab-02-2026-11-16.md) records 4 vCPUs, 16 GiB RAM, a 24 GiB OS disk and a 96 GiB sparse data disk. Use only the existing data XFS at `/var/lib/agents-cloud` with project quotas and reflink. Its raw upper bound is 98,304 MiB before filesystem overhead.
- [Candidate builds](desktop-rebuild-2026-12-13.md) left 85,835,841,536 bytes free, **81,859 whole MiB**, down from 92,510,068,736 bytes. Both root/data pairs were already present. The desktop pair is 4 + 1 GiB and the minimal pair 2 + 1 GiB. Both hashes differ between pairs. This sample predates the retained S0 work. It is a comparison point, never a current admission reading.
- [LW8 disk evidence](release-n-lw8-disk-2026-12-13.md) records an unsuccessful 20-cycle attempt, cleanup and retained material. Its [CSV](evidence/release-n-lw8-disk-2026-12-13/failed.csv) has a minimum pre-collection sample of 69,373,136,896 bytes at cycle 18. This is neither a post-teardown reading nor a worst-case bound. Parent free space is separate. The time-limited lab01 growth exception does not authorize L01.

All sizes below are MiB. For each [shape](../../internal/runtimeprofile/shape.go), let `B = memory + overhead`, `M = disk + snapshot` and `C = memory + disk + 64`. The table gives one tenant and the matching qualification reserve, each charged separately.

| Source | vCPU | Memory + overhead = B | Disk + snapshot = M | C | PIDs |
|---|---:|---:|---:|---:|---:|
| [G3 minimal](../../scripts/lab/release_n_lab02_install.py#L221) | 1 | 512 + 512 = 1,024 | 3,072 + 512 = 3,584 | 3,648 | 64 |
| [Desktop](../../scripts/lab/desktop_fixture.py#L18) | 2 | 2,048 + 512 = 2,560 | 6,144 + 6,144 = 12,288 | 8,256 | 256 |
| [LW8 Linux fixture](../../scripts/lab/linux_product_fixture.py#L14) | 1 | 1,024 + 512 = 1,536 | 3,072 + 3,072 = 6,144 | 4,160 | 64 |

[Admission](../../internal/machines/admission.go#L202) requires the qualified artifact manifest. [Runtime capability](../../internal/machines/runtime_profile_capability.go) also requires the exact effective shape and current generation capability. Registering two template names or advertising both hashes cannot satisfy these equalities. A reviewed way to serve both generations while preserving install A is an open prerequisite.

[Qualification](../../internal/hostruntime/qualification_lane.go#L383) requires the exact base shape as reserve and fleet vCPUs plus reserve vCPUs at most the helper's visible CPUs. With four visible, desktop allows one active guest and either Linux profile allows three. G3's [memory policy](../../scripts/lab/release_n_lab02_install.py#L248) allocates 2,048 system, 256 helper, 256 node and 6,144 runtime, so trusted total must be at least 8,704. Tenant plus qualification must fit 6,144. Keep the node's 256 cap, zero swap and one transfer slot. Verify [policy](../../internal/resourcepolicy/policy.go), [cgroups and reported fleet](../../internal/hostruntime/resource_envelope.go), [ancestor limits](../../internal/hostruntime/ancestor_capacity.go) and live `MemAvailable >= active B + reserve B + 256` including the proposed guest. The CP node row cannot exceed the helper's tenant limits.

## Capacity after the 100-cycle disk pass

**L01 remains held.** The [independent run](release-n-lw8-disk-2026-12-13.md#terminal-verification) passed all 100 cycles and cleanup. The [subsequent baseline check](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check) found 24 system and eight DATA anchors. These block a fresh T3 plan even with no teardown journal. Preserve the archives. The profile, scheduling and workload constraints still apply.

All 34 parent samples from 18:13:25 through 20:59:19 UTC on 13 December met the window limits. The minima occurred at different times. The independent settlement reading below preceded staging of the next fixtures.

| Parent measure | Lowest sampled during run | After cleanup at 21:01:15 UTC | Excess above window limit after cleanup |
|---|---:|---:|---:|
| Actual free bytes | 124,497,952,768 at 20:59:19 | 124,492,120,064 | 15.94 GiB above 100 GiB |
| Bytes after projected active disk growth | 70,318,567,424 at 18:28:31 | 70,470,574,080 | 35.63 GiB above 30 GiB |

At settlement the parent growth allowance was 54,021,545,984 bytes. The all-disk verdict stayed negative. The exception excludes only future growth of powered-off lab01 with autostart disabled while the separate, fully allocated CI guest remains running. Stop new work on any change to those conditions or breach of either limit. The exception expires with the Linux window.

Inside lab02 the [31 post-cleanup samples](evidence/release-n-lw8-disk-2026-12-13/post-free.csv) and settlement check agreed on 85,782,085,632 bytes available on direct XFS, **81,808 whole MiB**. The OS staging filesystem had 15,575,347,200 bytes available separately. Recheck both before admission. The [minimal sizing calculator](release-n-minimal-sizing-2026-12-13.md) still needs fresh inputs including reservations, quota, placement eligibility and independently verified pins.

## Workload accounting

Take the maximum across windows only after proving prior holds cleared. Otherwise add the surviving charges. [Usage](../../internal/machines/store.go#L110) counts machine slots until release, even when compute is released. [Suspend](../../internal/machines/checkpoint.go#L220) reserves 3C per checkpoint, [resume retry](../../internal/machines/checkpoint_resume.go#L207) can add C and [cold recovery](../../internal/machines/checkpoint_cold.go#L199) can add M. The [helper](../../internal/hostruntime/fleet_checkpoint.go) checks 2C at capture and C at resume. Count all undisposed copies. A [snapshot](../../internal/machines/snapshot.go#L231) adds the two filesystem sizes rounded up, bounded by disk. [Publication](../../internal/machines/publication.go#L34) adds 40 staging and [remote restore](../../internal/machines/publication_restore.go#L123) adds M plus 40. Remote storage quota is separate.

| Window | Concurrent assumptions and tenant disk P |
|---|---|
| [LW2](../runbooks/linux-user-workflow.md), [LW3](../runbooks/m3-installed-fault-matrix.md) | One desktop workflow at a time costs 12,288. Two projects do not imply two active guests. Confirm the fault and multi-CP load schedule. Two live desktops would need 6 vCPUs and 7,680 runtime memory with qualification, short by 2 and 1,536. |
| [LW4](../runbooks/lw4-create-family-kills.md), [LW5](../runbooks/checkpoint-fault-gates.md) | One fresh minimal create costs 3,584. LW4 threshold T is 2,304 with no other runtime, so control and refusal targets are 3,328 and 1,792. One suspend costs M + 3C = 14,528 including the machine. One extra retry and one cold source together would raise that to 21,760. Preserve failed fixtures and recalculate before any next gate. |
| [LW6](../runbooks/lw6-hostile-guest-network.md) | [LW1 B.3](../runbooks/release-n-lab02-install.md#b3-candidates-with-the-release-n-guest-agent) assigns desktop. The hostile and victim guests together need 4 vCPUs, 5,120 memory and 24,576 disk before qualification. With the desktop reserve, CPU and runtime memory exceed the limits by 2 and 1,536. **Minimal is conditional.** P-1 through P-6 specify a Ready node, exec jobs, two projects, qualified restricted networking with default limits and probe tooling. They do not mandate desktop. If the coordinator reconciles B.3 and verifies those prerequisites on G3 minimal, two active tenants need 2 vCPUs, 2,048 memory and 7,168 disk. No substitution is assumed. |
| [LW7](../runbooks/lw7-oom-drill.md) | VA and VB on minimal require 2 vCPUs, 2,048 memory and 7,168 disk. Budget three slots and 10,752 disk for VA stopped while VB and VC run. Check actual release of VA compute. |
| [LW8](../runbooks/release-n-linux-100-cycle.md) | Disk uses S0 before install A. The [network launcher](../../scripts/lab/checkpoint_network_two_cycle_launcher.py#L70) likewise calls [the fresh-install harness](../../scripts/lab/service_split_smoke.py#L574). Two Linux machines plus two checkpoints before [historical collection](../../scripts/lab/managed_checkpoint_fixture.py#L291) cost 2M + 6C = 37,248. The [actual contract](../../scripts/lab/runtime_install_fixture.py#L12) sets 2 vCPUs, 3,072 memory and **45,056** disk, with two project slots and a separate 1 / 1,536 / 6,144 reserve. Keep the third-create refusal. |
| [LW9](../runbooks/object-store-provider-acceptance.md) | One minimal source plus one retained snapshot and one restore with staging costs up to 10,280. If all four F-1 projects keep stopped sources and full paired snapshots together with one restore, 4(M + 3,072) + M + 40 = 30,248, five slots. Verify actual overlaps, export holds, initrd, provider quota and second-node assignment. |
| [LW10](../runbooks/resilience-drills.md) | One running, one suspended and one stopped minimal machine cost 3M + 3C = 21,696 before publication or extra requests. Resume while one runs needs two active slots. Confirm outage driver bounds, separate CP and destination capacity. |
| [LW11](../runbooks/soak.md#multi-day-soak-procedure-lab-hosts) | H-SOAK is open. Eight active minimal machines in the example would need 9 vCPUs and 9,216 runtime memory with reserve, short by 5 and 3,072. Even one machine with three unreleased checkpoints costs 36,416. The [soak loop](../../internal/soak/runner.go#L634) suspends and resumes without LW8's explicit predecessor collection. Bound accumulated checkpoints, concurrent snapshots, restores and all harness processes. |
| [LW12](../runbooks/control-plane-dr-drill.md) | Separate restore installation, scratch PostgreSQL and additional node. Obtain dump and sealed byte counts, referenced artifact logical MiB and retention overlap from the manifest. Budget the restored workload against the destination's own qualification. |
| [LW13](../runbooks/release-n-reboot-replay.md#r1-fixtures-on-install-a-minimal-template) | R.1 names three machines but explicitly requires four charges. Keep four slots and one suspended checkpoint, 4M + 3C = 25,280. Clarify the fourth state and peak active count. Four live minimal machines plus qualification require five CPUs, one more than available. Add any local snapshot still held for the [power-loss publication](../runbooks/resilience-drills.md) and G-R4 scratch. |

## Minimum conditional settings and disk check

For the **bounded minimal cases only**, with four retained slots, at most two active at once, one checkpoint at the four-slot peak and no overlapping extra holds, the minimum fleet and CP node row is **2 vCPUs / 2,048 memory / 25,280 disk**. A single project carrying that peak needs four machine slots and those resources. Split quotas by actual project placement. Reserve **1 / 1,024 / 3,584** outside the tenant row. The [G3 defaults](m5-lab02-w2pppp-2026-12-04.md) lack one tenant CPU, 1,024 memory and three project slots. Their 25,472 disk leaves just 192 above this case. A third concurrent minimal guest raises fleet compute to 3 / 3,072. Two and three live tenants require at least 3,328 and 4,352 available memory respectively at helper admission, including qualification and the 256 floor. A standalone desktop needs **2 / 2,560 / 12,288** plus an equal reserve. None of these settings covers the full union.

For [direct XFS sizing](../../scripts/lab/release_n_lab02_install.py#L625) with pinned images already on disk, take reserve disk R = M. The [live free check](../../internal/hostruntime/fleet_linux.go#L15) needs P + R + 768 at peak. The conservative install estimate adds potentially occupied P + R, 1,024 state margin and 16,384 shared floor. Thus **F = 2(P + R) + 18,176**. Add new image copies, staging and other growth outside those terms separately. The [direct path](../../scripts/lab/release_n_lab02_install.py#L1168) reuses the candidate. Verify qualification artifacts including Firecracker twice plus 177 fit R. The prior 3,301 measured for G3 must be recomputed with current pins.

| Scenario | P | Live free check at P | F | Headroom after cleanup against 81,808 |
|---|---:|---:|---:|---:|
| One desktop | 12,288 | 25,344 | 67,328 | +14,480 |
| Minimal four slots, one checkpoint | 25,280 | 29,632 | 75,904 | +5,904 |
| G3 tool cross-check | 25,472 | 29,824 | 76,288 | +5,520 |
| Four minimal slots, checkpoint and local snapshot | 28,352 | 32,704 | 82,048 | −240 |
| LW9 four-source overlap above | 30,248 | 34,600 | 85,840 | −4,032 |
| LW8 actual rolling charges | 37,248 | 44,160 | 104,960 | −23,152 |
| LW8 configured ceiling fully occupied | 45,056 | 51,968 | 120,576 | −38,768 |

The last two estimates exceed the raw disk by 6,656 and 22,272 respectively. Their install-sizing shortfall does not contradict the [fresh fixture's 64 GiB entry gate](../../scripts/lab/managed_checkpoint_fixture.py#L20) and live checks. The rolling check reproduces its observed 44,160. At the post-cleanup baseline the conservative tenant ceiling is `floor((81,808 − 18,176)/2) − R`, or 28,232 minimal, 19,528 desktop and 25,672 LW8.

## LW8 network on the empty host

The [split-service harness](../../scripts/lab/service_split_smoke.py#L558) checks 64 GiB free before installation. It takes the [managed contract](../../scripts/lab/runtime_install_fixture.py#L12) and enables the resource envelope for network runs. The [Linux fixture](../../scripts/lab/linux_product_fixture.py#L386) wraps the same [two-disk writer](../../scripts/lab/checkpoint_io_reliability_fixture.py#L117) with network observations and carries forward historical collection. The primary and its isolation peer account for 12,288 disk throughout. The peer does not checkpoint.

| Successful path | CP disk held | Helper disk checked | Required free with 6,144 qualification and 768 floor |
|---|---:|---:|---:|
| Both machines admitted | 12,288 | 12,288 | 19,200 |
| First suspend | 24,768 | 20,608 | 27,520 |
| First resume | 24,768 | 24,768 | 31,680 |
| Next suspend with predecessor | 37,248 | 33,088 | 40,000 |
| Next resume before collection | 37,248 | 37,248 | 44,160 |
| Verified predecessor release | 24,768 | 24,768 | 31,680 on that balance |

At suspend the CP books 3 × 4,160. The helper adds two units and then one at resume. The [projection](../../internal/hostruntime/checkpoint_projection.go#L1088) keeps an exited predecessor's disk until collection. The [driver](../../scripts/lab/managed_checkpoint_fixture.py#L291) verifies removal, released predecessor reservation, retained current reservation and unchanged runtime before continuing. This yields a rolling pair for either 2 or 100 cycles. A third unreleased checkpoint would require 49,728 on the CP, 4,672 above the unchanged 45,056 limit. No retry, disposal credit or forced collection is assumed.

**Measured scenario.** The 104,960 full-materialization estimate remains too large. The [100-cycle disk trace](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv) cleared the live rolling threshold at all recorded points. Across the 99 transitions, subtract the next pre-collection free count from the previous post-collection count. The largest observed drop was 6,563,917,824 bytes. The minimum pre-collection free count was 66,071 whole MiB at cycle 99. Subtracting 44,160 leaves 21,911. Carrying the separate L01 shared floor and state allowance as a sensitivity check leaves 4,503. The configured ceiling's 51,968 check plus both allowances would instead fall short by 3,305. These samples follow resume. They cannot establish the minimum between samples, during concurrent qualification or after later archive and ledger growth.

[Network startup](../../scripts/lab/checkpoint_network_fixture.py#L267) requires 128 MiB per ledger plus 32 MiB free on each guest filesystem. Those ledgers live inside the primary disks already priced in M and C. For a sensitivity check against disk-only observations, model a full pair on the primary and on each of six copy units, up to 7 × 256 = 1,792 extra MiB without sharing. That leaves **2,711 MiB** of the 4,503 for other differences. This excludes the uploaded binary, additional writes, qualification occupancy and changed baseline. It cannot certify 100 network cycles. Check guest headroom independently. The writer's 262,144 × 4,115-byte ceiling is 1,028.75 MiB **per disk**, already larger than the candidate's 1 GiB data disk. The [14 December fixture](s29-joint-capacity-2026-12-14.md#network-writer-and-cleanup) now bounds record growth using both guest filesystems. The installed run still needs fresh measurements and reviewed pins.

### What can be staged before L01

1. The earlier staging review found obsolete CLI and helper identities. Revision `6393fb9b0` corrected the [five binary names](../../scripts/lab/checkpoint_network_config.py#L11) and [helper check](../../scripts/lab/checkpoint_network_config.py#L119). The current loader expects `shapebox` and verifies the main process of `shapebox-helper.service` against `/opt/shapebox-services/releases/<node-agent SHA-256>/node-agent`. Prepare a fresh inventory, release artifacts, minimal rebind image, snapshot initrd, closed-gate resolver, qualification observer and matching controller. Verify all pins locally and again on delivery. The [disk run](release-n-lw8-disk-2026-12-13.md#terminal-verification) used a separately frozen bundle. Its pass cannot establish the new network identities.
2. S0 authorizes the disk half. After its verified cleanup and before L01 is a technically compatible empty-host slot for an independent network diagnostic and then a fresh 100-cycle run **only with a reviewed scheduling decision**. [L08N](../plans/completion/delegation.md#l08n) currently requires L07 and S29. Preserve the witness decision, prior gates, separate run identities, independent sequence-zero witness, [two-cycle then 100-cycle procedure](../runbooks/network-checkpoint-witness-controller.md) and a sufficient approved window including recovery. The parent capacity exception covers this Linux window only and grants no network slot. If those dependencies stand, the existing launcher cannot run beside install A.
3. Recheck the empty installation and storage after staging and again between attempts. Budget transfer archive and extraction separately on the OS disk. The [launcher](../../scripts/lab/checkpoint_network_two_cycle_launcher.py#L91) limits the manifest to 1 MiB and 10,000 entries, with [512 MiB total file content](../../scripts/lab/checkpoint_network_two_cycle_launcher.py#L110). On the controller allow up to 384 MiB for three [sample files](../../scripts/lab/checkpoint_network_witness_controller.py#L271) plus reports, clocks and logs. Preserve all failed material. Require typed settlement and fresh capacity readings before L01.

Before C, obtain reviewed profile and slot decisions, the unresolved workload bounds above and a fresh post-S0 inventory. Recheck CPU visibility, usable RAM, ancestor and swap limits, XFS mount, free bytes and inodes, project quotas, remaining reservations, protected archives, OS disk and parent growth. Recompute the table against that evidence. Under C.1, a need to free space, add storage or change parent or peer resources goes to the owner. No such change is assumed.

## Soak allocation preflight on 14 December

On the four-vCPU guest the current [load ladder](../runbooks/lab-load-test.md#load-ladder)
cannot yield an automatic LW11 allocation. The one-vCPU Linux fixture
allows at most three active machines after the matching qualification
reserve. The desktop ceiling is one. Memory, disk or policy may reduce
these further.

For one isolated node with no unrelated guests, cap the running peak by
both the available slots and the sum of tenant limits. The
[report](../../internal/soak/report.go) measures the shared running count.
The [proposal](../../scripts/lab/capacity_proposal.py) uses the largest
observed peak, multiplies by 0.75 and rounds down. Do not add peaks
from different scrapes. For three available slots the upper bounds are

| Step | Tenants | Requested maximum per tenant | Peak at most | Proposed machines at most |
| --- | ---: | ---: | ---: | ---: |
| L0 or L1 | 1 | 1 | 1 | 0 |
| L2 | 2 | 1 | 2 | 1 |
| L3 | 4 | 1 | 3 | 2 |
| L4 if eligible | 4 | 2 | 3 | 2 |

Every proposal is smaller than the tenant count. Even a passing ladder
cannot assign one machine to each tenant under these limits. For two
tenants the observed peak must reach three. For four it must reach six.
The L2 limits first permit three at five available slots. L4 needs at
least six slots and an eligible L3. These are necessary conditions only.
Allow the matching reserve in addition to those slots and check all other
resources independently. Use a larger qualified installation or obtain a
reviewed smaller configuration before scheduling the 72-hour run. The
[installed disk percentiles](m0-baseline-2026-12-14.md#installed-checkpoint-baseline)
cannot supply a load ladder or set an SLO.
