# M0, M2 and M4 exit-gate audit — 30 November 2026

Status: **audit only, docs only.** Nothing was run on any lab host. This page
changes no task status, credits no register row and closes no gate. It reads
`codex/network-retention-integration` at `58c56a62` and maps each exit-gate
clause of M0, M2 and M4 to the evidence the repository holds. For every gap it
then separates three kinds of work: what one host can do, what needs the second
independent host (decision D-01), and what needs another owner decision.

Sources: the tracker's M0, M2 and M4 tables and exit gates
(`docs/implementation-tracker.md:397-418`, `:437-451`, `:469-481`), decisions
D-01 to D-06 (`:580-585`), the [lab evidence plan](../lab-evidence-plan.md)
(LW1–LW18), the [findings register](../security/findings-register.md), the
[M0 baseline and compatibility report](m0-baseline-and-compatibility-2026-11-17.md),
the [execution order](../runbooks/milestone-execution-order.md), the
[M0 lab options](../m0-lab-options.md), the reports and runbooks cited per row,
and the source files cited by path. Evidence `private/` folders were not opened.

## Summary

| Milestone | Gate | Clauses with full evidence | What one host can still add | What only a second host (or a decision) closes |
|---|---|---|---|---|
| M0 | Open | 0 of 5 | Product-path Linux 100 cycles (LW8 disk half), nested baselines (LW7), matrix gaps, the evidence map for M0-04/05/07/08. Android 100 cycles only if lab02 is resized (H-AND plus a capacity decision) | Two-host lab record, Host B column of the matrix, dedicated-hardware baselines, both 100-cycle runs on representative hardware, M0-12 review |
| M2 | Open | 0 of 5 (capacity, isolation and cleanup are proven on one host or on PostgreSQL with simulated nodes) | Installed interrupted-create kills (LW4), host-side capacity check (LNX-04), hostile-guest network (LW6), OOM drill (LW7) | Managing VMs on two hosts (LNX-05), rescheduling after a host fault (LNX-17), two-host network isolation (LNX-03 part); LNX-18 and LNX-19 need decision N3 |
| M4 | Open | 0 of 5 (1 partly: the Android fork disclosure) | Installed corruption, interrupted-upload and concurrent delete/restore cases on release N with a real object store (LW9 plus three added cases); the Linux fork disclosure (code and docs) | Restore of a verified snapshot on a second host with the source gone (M4-02); object storage independent of the source host (D-05) |

The three exit gates share one root cause: there is no independent compute
(D-01, INS-03). The owner decided on 23 Nov: "no additional hardware for now;
testing stays in VMs". So every two-host clause stays open on purpose. The
single-host remainder below is real work. It moves the gates closer, but it does
not close any of them.

## Constraints shared by all three milestones

1. **lab02 is not free yet.** It is running M5 step 5 with `REV_S4`. W2‴ passed
   (#827, merged after this audit's base), and W3‴–W5‴, W6 and the M5-H9 purge still follow. Every LW
   window starts after W6 and the purge ([plan, inputs](../lab-evidence-plan.md#inputs-and-assumptions)).
   The first act after that is LW1: build release N and install it fresh. Most
   of the single-host lab work below needs source merged after `REV_S3`, so it
   needs release N.
2. **One physical parent.** lab01 and lab02 are nested VMs on the shared LAN
   parent P: an AMD Ryzen 9 7950X with about 60 GiB of RAM, shared with other
   projects (about 55 services at the 6 Nov assessment; 19 other-project
   containers on 30 Nov). A second VM on P is a *second node*, not
   independent compute ([execution order, evidence boundaries](../runbooks/milestone-execution-order.md#evidence-boundaries)).
3. **Parent disk is the binding single-host resource.** On 28 Nov the M-C stop
   rule measured a margin of 21.70 GiB below the 30 GiB floor: 99.49 GB
   available minus 76.19 GB of lab02 thin-disk growth still to come. The
   parent's free space had fallen 12.1 GB in 70 minutes; the window did not
   observe which tenant wrote it, but the earlier approval had named another
   project's PostgreSQL container as a heavy writer
   ([M-C report](m5-lab02-mc-2026-11-28.md), lines 61-68 and 284-291). On 30 Nov,
   after the M-C accept-loss teardown, P had 289,520,857,088 B available
   ([part L report](m5-lab02-purge-l-mc-2026-11-30.md), line 146). Any
   lab03 (H-VM2), MinIO VM (H-OBJ) or Android-sized VM must be budgeted against
   this figure. It is volatile and not reserved.
4. **Harnesses pin the lab identity.** `scripts/lab/lab_identity.py:6-7` admits
   only `agents-cloud-m0-01` and `agents-cloud-m0-02`. Any harness run on lab03
   or on a new host needs a reviewed source change first
   ([100-cycle runbook, slot S2](../runbooks/release-n-linux-100-cycle.md)).

---

## M0 — Firecracker primitives and lab

Gate (`docs/implementation-tracker.md:418`): reproducible two-host lab, exact
dependency matrix and benchmark report; at least 100 Linux and 100 Android cycles
on representative hardware without unexplained state loss. Same-host resume is
the initial requirement. Tasks: 2 of 12 DONE (M0-03, M0-06), 8 IN_PROGRESS,
2 TODO (M0-10, M0-12). The tracker's implementation estimate is about 60%.

### Clause map

| Clause | Task(s) | Evidence today | State | One host can do | Needs the second host or a decision |
|---|---|---|---|---|---|
| Reproducible two-host lab | M0-01, M0-02, P0-09, P0-12 | Harness and jailed boot on nested L1 ([first jailed boot](m0-first-jailed-boot-2026-11-06.md)); L2 is a second VM on the same parent. M0-01's "two dedicated test hosts" are not met: P is shared, not dedicated ([baseline report, hosts](m0-baseline-and-compatibility-2026-11-17.md#hosts-and-measurement-classes)) | **None** | Write the two-host runbook that LW18 lists as missing. Write the host admission checklist from [M0 lab options, admission checks](../m0-lab-options.md#admission-checks-before-scaling-a-provider-experiment). Extend `lab_identity.py` to pin a new host | Everything else: inventory of each dedicated host, a reproducible install on both, the P0-12 record |
| Exact dependency matrix | M0-11, D-02 | Consolidated matrix from receipts ([#351](https://github.com/ccycv/agents-cloud/pull/351)). Not recorded: CPU feature list and raw microcode for L1/L2, acceptance Chrome version, the L2 object-store version, the L1 cloud-image digest. Host B column empty | **Partial** | Read-only collection of the missing P/L2 facts (CPU flags, microcode, package versions) on release N in LW1 | Host B column; the "candidate homogeneous pool" decision (M0-01) |
| Benchmark report | M0-11, INS-18, OPS-02 | Nested-only figures from L1/L2. Not measured: cold versus cached boot, Android boot-to-frame and checkpoint, CPU use and VMM overhead, disk growth under sustained writes, display and terminal latency | **Partial (nested only)** | LW7 baselines ([multi-process load test](../runbooks/lab-load-test.md), NOT DRILLED). There is no tool yet for cold-versus-cached boot or for display/terminal latency; both are code work | Re-measure on dedicated hardware (LW18). D-06 (capacity/SLO) follows from those numbers |
| 100 Linux cycles | M0-09, CKP-30, CKP-31 | Primitive run `cycles-3757170da2f6` passed 100/100 on nested L1 on 6 Nov (1 vCPU, 256 MiB, networkless). Product-path runs: 29 (stall), 77 (CKP-30), 100 then `Peer did not delete` (CKP-31). Network run: 12 (d03d). See [baseline report, repeated-cycle counts](m0-baseline-and-compatibility-2026-11-17.md#repeated-cycle-counts-failures-included) | **Partial (nested primitive only)** | **Yes.** LW8 disk half in slot S0 ([release-N 100-cycle runbook](../runbooks/release-n-linux-100-cycle.md), NOT DRILLED, H-SLOT approved) closes CKP-30 and CKP-31 and gives a nested product-path pass. The LW8 network half needs H-WIT | The same run on representative hardware. A nested pass does not meet "representative hardware" unless the owner records that decision |
| 100 Android cycles | M0-10, AND-01–04 | **Never started.** The driver `cmd/android-acceptance` (#361) and its observer are source-only. The reviewed admission contract `scripts/lab/android_managed_contract.py` (`resources(100)`) needs 6 vCPUs, 22,011,707,392 B (20.5 GiB) of available memory and 210,856,050,688 B (196.4 GiB) of free disk on the node. lab02 has 4 vCPUs, 16 GiB and a 96 GiB data disk, so `admit()` refuses (AND-02). Order: cold run, then 2 cycles, then 100 ([runbook](../runbooks/android-managed-acceptance.md)) | **None** | **Only with a resize.** On P, an Android run needs lab02 (or a new VM) at ≥ 8 vCPUs, ≥ 24 GiB and ≥ 250 GiB of XFS, plus H-AND (a written run scope). The parent has the CPU and RAM, but the disk competes with everything in constraint 3 | Recommended: run it on the dedicated host, which also satisfies "representative hardware" |
| "Without unexplained state loss" | M0-09/10 | Every failed run is preserved with a diagnosis (CKP-30 inferred, d03d report, 29-cycle KVM stall with an unproven `no-kvmapf` workaround) | **Partial** | Each new run must keep its failures and diagnose them before a rerun | — |

Not in the gate text, but blocking the M0 sign-off:

- **M0-04, M0-05, M0-07 and M0-08 are IN_PROGRESS with no remaining list.**
  Their last tracker notes date from 6 Nov (`docs/implementation-tracker.md:733`,
  `:751`, `:759`). Much of their scope has since been covered by M2 and
  M5 evidence: managed checkpoints, I/O drain, clock correction, session
  recovery and the M5-05 matrices. What is still missing is mostly active-I/O
  crash consistency (CKP-33, LW5/LW13), reclamation timing under sustained
  writes, and memory backing-file lifetime under faults (M5-02/M5-05). A
  docs-only evidence map would either close these tasks or give each one a
  dated remainder.
- **M0-12** (review the two-host report; decide proceed/revise for Linux,
  Android, storage and checkpoints; re-estimate) is TODO and needs everything
  above plus the owner's sign-off (decisions brief G3).

### M0 (a) Remaining list

1. Two dedicated hosts: inventory (CPU and features, microcode, kernel, KVM,
   cgroups, storage, network), a reproducible install on both, and the P0-12
   record.
2. Matrix: the Host B column, the facts not recorded for P/L1/L2, and a
   homogeneous-pool decision.
3. Baselines: cold versus cached boot (Linux minimal, Ubuntu, desktop), Android
   boot-to-frame and checkpoint timing, CPU use and VMM overhead, disk growth
   and reclamation, display and terminal latency. All of these on dedicated
   hardware.
4. Linux 100 cycles on the product path: a nested pass (CKP-30, CKP-31), then
   a pass on representative hardware.
5. Android: a cold run, a 2-cycle run and the 100-cycle run on a node that
   `admit()` accepts.
6. A remaining list for M0-04/05/07/08, or their closure.
7. M0-12 review, decisions and sign-off.

### M0 (b) Single-host work to start now

Without a lab (source and docs, can start today):

- **Two-host runbook** (LW18 "Missing: a two-host runbook"). Include host
  admission and inventory, enrollment of host B into install A's CP over the
  network link, the M0 matrix capture, and the M2/M4 cases below.
- **`lab_identity.py` extension** with a reviewed pin for one new host (lab03
  or host B). Without it no harness runs there.
- **Baseline tooling** for cold versus cached boot (drop caches between
  samples, separate image-build time from boot time) and for terminal
  keystroke and noVNC frame latency. Neither exists today.
- **Evidence map for M0-04/05/07/08** against the M2/M5 reports (docs only).

In the lab, in order, after W6 and the M5-H9 purge (each needs no new owner
input):

1. **LW1 B**: build and deliver release N (part of LW1, 5–7 h). During LW1,
   also collect the matrix facts the baseline report lists as not recorded.
2. **LW8 disk half, slot S0**, before install A: 100 managed Suspend/Resume
   cycles of one Linux machine with release N (1–2 days, unattended). Closes
   CKP-30 and CKP-31, and moves M0-09 for nested hosts only.
3. **LW7**: OOM drill and nested baselines (4–6 h).

With one owner decision on a single host: **Android on P.** This needs H-AND
plus a capacity decision to resize lab02 or create an Android-sized VM.
Then run cold, 2-cycle and 100-cycle Android in LW15 (1–2 days plus the
100-cycle run; plan its length from the 2-cycle per-cycle median, as the
runbook says). Because of the parent disk, the audit recommends deferring
Android to the dedicated host instead.

### M0 (c) Blocked on the second host or other decisions

- **H-HOST (D-01, INS-03).** Two dedicated hosts in the literal reading of
  M0-01. As a minimum, one dedicated host plus an owner decision that lab02 on
  P counts as host A.
- **D-02**: the full two-host matrix. **D-06**: capacity and SLO targets
  follow from the dedicated baselines.
- **H-AND** and a capacity decision, for any Android run.
- **H-WIT** (Hetzner token) for the LW8 network half. That half belongs to M5
  (CKP-34), but the d03d failure is in M0's "unexplained state loss" history.
- Owner sign-off for M0-12.

### M0 (d) Estimate

- **Single-host part:** about 1.5–2 weeks of lab calendar once LW1 can start:
  LW1 1 day, LW8 disk 1–2 days, LW7 1 day. Budget one rerun, because every
  earlier product-path 100-cycle attempt failed (the three managed disk runs
  and the d03d network run). Docs and tooling
  (runbook, identity pin, boot and latency tools, the evidence map): about
  1 week of source work, in parallel, starting now.
- **Second-host part:** about 2.5–4 weeks after the host is handed over.
  Provisioning, hardening and inventory: 2–3 days. Install and enroll: 1–2
  days. Linux 100 cycles: 1–2 days. Android cold, 2 and 100 cycles: 3–5 days.
  Dedicated baselines: 1–2 days. Report, review and M0-12: 3–5 days.
- **Total:** M0 cannot close before the second host exists. If the host
  arrives when LW1 starts, plan about 4–6 weeks from LW1. The LW1 start date
  depends on the M5 W3‴–W6 track and cannot be predicted from the evidence.

---

## M2 — Linux VM management

Gate (`docs/implementation-tracker.md:451`): manage VMs on two hosts, enforce
capacity and project isolation, safely retry interrupted creates, and remove
runtime, network and storage resources without leaks. Tasks: M2-01 to M2-05 all
IN_PROGRESS. The tracker's estimate is about 73%.

### Clause map

| Clause | Evidence today | State | One host can do | Needs the second host or a decision |
|---|---|---|---|---|
| Manage VMs on two hosts | One-host lifecycle passed scoped acceptance: [lifecycle controller](m2-lifecycle-controller-2026-11-11.md), [cold restart](m2-cold-restart-2026-11-11.md), [running delete](m2-running-delete-2026-11-11.md), and M3 rerun 9 on lab02 (create, cold restart, delete). Two-node placement exists only on PostgreSQL with simulated nodes ([scheduling evidence](../scheduling-capacity-evidence.md)) | **None for two hosts** (LNX-05) | A two-node rehearsal on lab02 plus lab03 (H-VM2): useful, but nested on one parent, so it does not close the gate | LW18: release N on lab02 and host B, both enrolled in one CP; placement and races on real nodes |
| Enforce capacity | CP side: filters, transactional reservations, no overcommit, checkpoint headroom, the 64-way and exact-fit races ([#323](https://github.com/ccycv/agents-cloud/pull/323), simulated nodes). The ancestor cgroup admission fence is source-only (#701, INS-04 partial). The host-side pre-launch `MemAvailable` check has never been exercised (LNX-04) | **Partial** | **Yes.** LNX-04 and the INS-04 drill are per-host checks, so they run on lab02 in LW4 and LW7. [Scheduling evidence](../scheduling-capacity-evidence.md#still-requires-two-physical-hosts-m2-gate) lists the host-side check under "two physical hosts", but nothing in it needs a second host | Placement spill and races across two real nodes (LNX-05) |
| Enforce project isolation | API: cross-project denial passed in M3 rerun 9 (single host); the cross-node and cross-project matrices are source tests (SEC-05, SEC-63 fixed). Network: two-guest bounded evidence ([concurrent runtime](m2-concurrent-networked-runtime-2026-11-11.md)); per-VM limits (#410) proven only in kernel namespaces | **Partial** | **Yes.** LW6 hostile-guest IPv4/IPv6 run (SEC-02 part, SEC-25, the single-host half of LNX-03). The runbook is drafted and NOT DRILLED; it still needs a reviewed raw-frame guest probe (gap G1) | Isolation between projects on separate hosts (the two-host half of LNX-03) |
| Safely retry interrupted creates | CP side: crash before commit, lost response or ack, ack without observation, stale or foreign command rejection, all proven on PostgreSQL (#323). Helper side: explicit recovery for a create that died between its start intent and its started record ([#683](https://github.com/ccycv/agents-cloud/pull/683)), plus the process-death, power-loss and I/O-fault matrices with a fake kernel side ([step map](../lnx-01-interrupted-create.md)). The installed procedure and its `lab-create-kill` trigger exist ([LW4 runbook](../runbooks/lw4-create-family-kills.md), #770), NOT DRILLED | **Partial (source)** | **Mostly yes.** Every helper and node-agent kill point, recovery and absence check runs on one host in LW4. The power-loss kill points need H-PWR and run in LW13; the cross-boot outcome is LNX-02 | **LNX-17**: rescheduling an interrupted create onto another host after a host fault. **LNX-18 and LNX-19**: recovery refuses these two windows and the host stays fenced. They need decision N3 and then source work |
| Remove resources without leaks | One host: [machine deletion](m2-machine-deletion-2026-11-11.md), [running delete](m2-running-delete-2026-11-11.md), rerun 9 deleted 3/3, and the M3/M5 teardowns with parent comparison. No installed leak check after an interrupted create | **Partial** | **Yes.** LW4 absence checks per kill point (TAP, netns, veth, nft, claim, cgroup, disks, jail, records, reservation). LW14 revocation and teardown (CKP-02 T3 merged in #760 but not drilled; the lab plan still lists it as unbuilt) | The same checks on host B, and on both hosts after a cross-host reschedule |

Other M2 task remainders the gate does not name: M2-02 desktop rebuild for
release N (LAB-21); M2-03 serial diagnostics and bounded cancellation of a
running launch, which no run has covered ([scheduling evidence](../scheduling-capacity-evidence.md#still-requires-two-physical-hosts-m2-gate),
last bullet; one host is enough); and M2-04 tuned network defaults and
`nf_conntrack_max` sizing (a decision after LW6).

### M2 (a) Remaining list

1. Two installed nodes on independent compute: lifecycle, placement and the
   capacity race (LNX-05).
2. Host-side pre-launch capacity refusal on a real node (LNX-04) and the
   INS-04 OOM drill.
3. Hostile-guest network isolation on one host (LW6), then across two hosts
   (LNX-03).
4. Installed create-family kills with recovery and absence checks (LNX-01),
   then the power-loss kill points (LW13).
5. LNX-17 cross-host reschedule; LNX-18 and LNX-19 decision and fixes.
6. Serial diagnostics and bounded launch cancellation; desktop image on
   release N.
7. Evidence review and sign-off.

### M2 (b) Single-host work to start now

Without a lab:

- **Complete the LW4 runbook.** It covers LNX-01 only; the plan says LNX-04
  and the OPS-10 part "still need steps". Write the host-side capacity refusal
  procedure. Example: lower the qualification-reserve headroom, or fill
  `MemAvailable` with a pinned balloon payload, then expect a typed refusal
  before any launch.
- **Draft the LNX-18 (a)/(b) and LNX-19 source**, so it can start the day N3
  is decided. The brief recommends both options for LNX-18 and the candidate
  rule for LNX-19 (decisions brief N3).
- **Reviewed guest probe for LW6** (gap G1, raw frames).
- **A serial-diagnostics and launch-cancellation case**, added to the LW4 or
  LW2 procedure.

In the lab, after LW1 (no new owner input needed): **LW4** (5–7 h),
**LW6** (5–7 h), **LW7** (4–6 h). Do not open the LNX-18 or LNX-19 windows
in LW4: recovery refuses them and the host stays fenced.

With H-VM2 (lab03 on P, if parent disk allows): a two-node rehearsal of
placement and a forced reschedule. It is pre-qualification for LW18, not
gate evidence.

### M2 (c) Blocked on the second host or other decisions

- **H-HOST (D-01)**: LNX-05, LNX-17 and the two-host half of LNX-03.
- **N3**: LNX-18 and LNX-19 safety rules.
- **H-PWR**: power-loss kill points (LW13).
- **CKP-02 T3 drill**: the LW14 teardown. The T3 source merged in #760
  (27 Nov); the lab plan's "T3 is not built" note is stale.

### M2 (d) Estimate

- **Single-host part:** about 1 week of lab calendar after LW1 (LW4, LW6 and
  LW7 at about 1 day each, plus a rerun margin). Source and docs: about 1 week
  now (LW4 additions, LW6 probe), plus about 1 week for LNX-18/19 after N3.
- **Second-host part:** 3–5 days after host B is enrolled: placement and races,
  a cross-host reschedule after an injected host fault, cross-host isolation,
  cleanup on both hosts. Plus 1–2 days for the report.
- **Total:** about 3–4 weeks of calendar from LW1, if N3 is decided and the
  host is available by then.

---

## M4 — Durable snapshots and forks

Gate (`docs/implementation-tracker.md:481`): recover a verified disk snapshot
on a second host without the source; detect corruption; survive interrupted
upload and concurrent delete/restore; document fork semantics and credential
copying accurately. Tasks: M4-02 TODO, the other four IN_PROGRESS. The
tracker's estimate is about 56%.

### Clause map

| Clause | Evidence today | State | One host can do | Needs the second host or a decision |
|---|---|---|---|---|
| Recover a verified disk snapshot on a second host, source unavailable | Same-node restore after deleting the source machine and its local snapshot passed: run `service-split-c61e0da5391d` on L1, 14 Nov, store in the same VM ([managed restore](m4-publication-managed-restore-2026-11-14.md), lines 23-25). Placement picks any eligible node in the pool (`internal/machines/publication_restore.go:130`). PostgreSQL tests simulate an unavailable source and a second target. SNP-19 contended placement fixed in #662. M4-02 is TODO; SNP-10 is open | **None for a second host** | Release-N rerun of the same-node restore against a real object store (LW9, H-OBJ). A two-node rehearsal: revoke the lab02 node and restore on lab03 (H-VM2) | LW18: publish from lab02, take lab02's node down (revoke or power off), restore and boot on host B. The object store must not live on the source host |
| Detect corruption | Engine and S3 contract: checksum and conditional-create rejection, corruption and missing-object detection on SeaweedFS in the same VM ([publication engine](m4-snapshot-publication-engine-2026-11-13.md)). Pinned-read tamper and rollback tests on a versioned fake and local MinIO (#702, SEC-04 partial). No installed-node case: LW9 A1–A5 has none ([provider acceptance](../runbooks/object-store-provider-acceptance.md)) | **Partial (contract and local)** | **Yes.** Add an installed case to LW9: overwrite or delete one chunk, or its version, of a verified publication. Expect the restore to be refused before any machine is admitted, and the charges released | — |
| Survive interrupted upload | Worker-crash run `service-split-5db81b905951` (L1, 13 Nov, older source, same-VM store): manifest absent, resume, no early publication ([worker crash](m4-publication-worker-crash-2026-11-13.md)). Cancellation and drain reports are local. LW9 A1 covers a v2 cleanup interruption and a restore abort, not a mid-upload node kill on release N. The LW10 O1 outage drill is planned | **Partial (old source, same-VM store)** | **Yes.** Add a release-N mid-upload node-agent kill to LW9, and run the O1 store outage in LW10 (needs H-KEY for the rest of LW10) | — |
| Survive concurrent delete/restore | Tombstones defer during an admitted restore; a live tombstone fences new restore admission (application check plus a `BEFORE INSERT` trigger on `publication_restore_references`). Proven only on PostgreSQL and SeaweedFS containers on a Mac ([remote retention and GC](m4-remote-retention-gc-2026-11-17.md)). No installed case in LW9 | **Partial (local containers)** | **Yes.** Add an installed case to LW9: tombstone during an admitted restore, then try a second restore. Expect `deferred_reason=restore_reference`, refusal of the second admission, then collection after the restore reference is released | — |
| Fork semantics and credential copying documented | Android: a fixed `fork_disclosure` in template discovery and in the restore answer, plus [Android limitations and fork](../android-limitations-and-fork.md). Linux: only the architecture page ([guest fork bootstrap](../architecture/guest-fork-bootstrap.md)). The restore answer carries no disclosure for Linux templates (`internal/machines/android.go:181-182` returns nil; `internal/httpapi/snapshots.go:148-155`). SNP-34 (application data and credentials copied, unscrubbed) is `accepted-risk-proposed` and needs the owner's confirmation | **Partial (Android only)** | **Yes, source and docs now.** A Linux fork disclosure in the restore answer, CLI and dashboard, plus a tenant-facing page: copied (root and data bytes, application data, credentials, keys, tokens) versus reset (machine-id, hostname, documented SSH host keys, random seed, instance metadata). Same-project default. Then record the confirmed SNP-34 decision | Owner: confirm SNP-34 |

Also needed for the M4 scope ([execution order, remaining gates](../runbooks/milestone-execution-order.md#remaining-full-scope-gates),
line 291): **independent TLS object storage** (P0-11, D-05, SNP-02). It is not
in the gate sentence. But "without the source" means nothing if the store
dies with the source host.

### M4 (a) Remaining list

1. M4-02: restore of a verified publication on a second independent host
   with the source node down. Reject corrupt or missing artifacts there.
   Recover interrupted uploads without publishing incomplete snapshots.
2. Installed corruption, interrupted-upload and concurrent delete/restore
   cases on release N with a real store.
3. Retention and GC acceptance on installed nodes (SNP-27 to SNP-32), and the
   store outage drill.
4. Linux fork disclosure (code and docs); SNP-34 confirmed; SNP-10
   independent-host fork.
5. A store qualified off the source host (D-05, P0-11); its TLS harness
   exists (#769).
6. Evidence review and sign-off.

### M4 (b) Single-host work to start now

Without a lab:

- **Linux fork disclosure.** Extend `ForkDisclosure` to Linux templates with
  fixed text, show it in `vmctl` and on the dashboard recovery view, and
  write the tenant page. Small, no migration. Pair it with an SNP-34 decision
  request.
- **Add three installed cases to the [provider acceptance runbook](../runbooks/object-store-provider-acceptance.md)**,
  next to A1–A5: A6 corruption refusal, A7 mid-upload node-agent kill, A8
  delete during restore. Also add a same-node restore with the source machine
  and local snapshot deleted, as the release-N regression of `c61e0da5391d`.
- **Cross-host restore section** in the two-host runbook (shared with M0 and
  M2).

In the lab: **LW9** (1 day plus store setup) after LW1 and LW7, with H-OBJ
(MinIO in a VM, versioning on). Then **LW10 O1** (needs H-KEY for the rest of
LW10). With H-VM2: A5 (SNP-27) and a cross-node restore rehearsal on lab03.

### M4 (c) Blocked on the second host or other decisions

- **H-HOST (D-01)**: M4-02 and SNP-10.
- **H-OBJ / D-05**: store choice, encryption and retention. For M4-02 the
  store must survive loss of the source host.
- **H-VM2**: SNP-27 and the rehearsal.
- **H-KEY**: the rest of LW10.
- **SNP-34**: owner confirmation.

### M4 (d) Estimate

- **Source and docs:** about 1 week now (disclosure, runbook cases, review).
- **Single-host lab:** 2–3 days after LW1 and LW7, once H-OBJ is given (LW9
  plus the added cases, then O1).
- **Second-host part:** 1–2 days once host B is enrolled and the store is
  reachable from both hosts, plus 1–2 days for the report.
- **Total:** about 3–4 weeks of calendar from LW1, gated on H-OBJ and the
  host.

---

## The second host: what to provide

Two tiers. **Tier 1** is enough for the M2 and M4 gates. It is also enough for
M0, if the owner accepts lab02 on P as host A. **Tier 2** is what M0-01 asks
for literally ("two dedicated test hosts"). It is also what M5-06 (compatible
durable suspend) needs.

| Item | Tier 1 (minimum, one new host) | Tier 2 (recommended, a matched pair) |
|---|---|---|
| Hardware class | One **bare-metal** x86_64 server, dedicated to this project, with AMD-V or VT-x exposed and no other tenants. Not Hetzner Cloud: nested virtualization is not possible there ([M0 lab options](../m0-lab-options.md), line 24). A nested cloud VM (GCP N2, AWS M8i) counts as independent compute for M2/M4, but it is not "representative hardware" for M0 | **Two identical bare-metal servers** of one SKU, ordered together. P is not used as a qualification host |
| CPU and compatibility | Any modern x86_64 with KVM. **Disk restore (M4) has no CPU requirement.** Cold create and scheduling (M2) only need the same artifact set and qualification | Same vendor, model and stepping, the same microcode, BIOS settings and host kernel, so the pair can form a candidate homogeneous pool for RAM restore. The product's rule: compatibility means the same "architecture, CPU vendor/model/features/template, host kernel and qualified microcode information, Firecracker format/version, guest kernel, vCPU/RAM and device layout. A CPU template alone is insufficient" (`docs/checkpoint-ownership.md:27`). lab02 runs nested on P with host-passthrough vCPUs, so a bare-metal host B never matches lab02 for RAM restore, even with the same CPU model |
| Size | ≥ 8 physical cores (16 threads), ≥ 64 GiB RAM (32 GiB absolute minimum), ECC preferred. This covers the Android contract (6 vCPUs, 20.5 GiB available, 196.4 GiB free) beside Linux runs and the qualification reserve | The same per host |
| Storage | Local NVMe. One OS disk, plus a **separate data device of ≥ 1 TB (500 GB minimum)** that we may format as XFS with `reflink=1` and `prjquota`. Not network block storage. The runtime needs same-filesystem reflinks and has no full-copy fallback | The same per host |
| OS | Ubuntu Server 24.04 LTS, x86_64, cgroups v2, KVM API 12, root access for host preparation (P0-02) | The same, with an identical kernel package on both |
| Network | Public IPv4 and a routed IPv6 /64. Our own nftables table. Outbound HTTPS. A **site-to-site tunnel (for example WireGuard) to install A's CP on lab02**: lab02 sits behind libvirt NAT on P, whose uplink is Wi-Fi, and nodes enroll by outbound mTLS to the CP. Alternatively, move the CP to a reachable host. Record the link's latency, because it affects the M0 measurements | Both hosts in one datacenter, on a private link between them |
| Object store (M4) | Reachable from both nodes over TLS, and **not on the source host**. Hetzner Object Storage or MinIO on a separate small VM (D-05; decisions brief recommends MinIO in a VM now) | The same |
| Access and authority | SSH keys only; written authorization to format the data device, change the firewall and reboot; a rescue console or provider reset API for the power drills (H-PWR) | The same |

Ask the provider for the exact CPU model, microcode and BIOS version, and
check them with the M0 lab options admission steps before enrolling. The
owner's standing guidance (decisions brief O3) is to rent one Hetzner
dedicated host only when the two-host gates are the last beta blockers.
Tier 1 fits that guidance.

## Suggested order

1. **Now, no lab:** two-host runbook; `lab_identity.py` pin; Linux fork
   disclosure; LW4 LNX-04 steps; LW9 cases A6–A8; LW6 guest probe; boot and
   latency tooling; the M0-04/05/07/08 evidence map.
2. **Ask the owner now:** N3, H-OBJ, H-VM2 (only with a parent-disk budget),
   SNP-34, H-AND (with the capacity choice), and the second-host tier (H-HOST).
3. **After W6 and the M5-H9 purge on lab02:** LW1 B → LW8 disk half (S0) →
   LW1 rest → LW4 → LW6 → LW7 → LW9 (H-OBJ) → LW10 O1.
4. **When host B exists:** LW18: inventory and matrix, enrollment, the M2
   two-host cases, the M4 source-unavailable restore, the dedicated Linux and
   Android 100-cycle runs and baselines, then the M0-12 review.
