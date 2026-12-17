# Lab evidence plan (27 Nov 2026, refreshed 30 Nov 2026)

**November planning baseline.** This page credits no row. It
orders every `needs-lab-evidence` row in the
[findings register](security/findings-register.md) (47 rows on 27 Nov) and the
lab-only remainders of open or partial rows into lab windows. The 30 Nov refresh brings
the starting state, the human inputs and the M5-06 row up to the
[M5 exit-gate audit](reports/m5-exit-gate-audit-2026-11-30.md) (slice C10). A milestone gate
closes only on installed-host evidence: a merged report from the window, cited
in the register row and the [tracker](implementation-tracker.md). Source-only
work, local tests and container tests never close a row in this plan.

Window IDs use the prefix **LW** so they do not collide with the M5 step-5
windows (W1–W6, W1′–W5′, W1″–W5″, W1‴–W5‴) of the frozen
[M5 runbook](runbooks/m5-lab02-installed-transition.md). This page does not
change that runbook.

## Inputs and assumptions

- **Starting state (30 Nov).** M5 step 5 is in progress on lab02, on `REV_S4`
  (frozen at `1931f0d5`; release A4, with B4 built from `REV_T4` `98d28e2b`):
  - W1‴ passed ([#794](https://github.com/Shapehost/shapebox/pull/794),
    [report](reports/m5-lab02-w1ppp-2026-11-27.md)): B.2 on the Mac on 27 Nov,
    C.2 on lab02 on 30 Nov, on the coordinator-accepted boot `c1613882…`;
  - M-C, the abandon teardown of the stuck W2″ installation, is done
    ([#798](https://github.com/Shapehost/shapebox/pull/798),
    [report](reports/m5-lab02-mc-2026-11-28.md)): MC-R r4 applied the
    accept-loss teardown on 30 Nov;
  - its M5-H9 purge is done: part L on lab02
    ([#826](https://github.com/Shapehost/shapebox/pull/826),
    [report](reports/m5-lab02-purge-l-mc-2026-11-30.md)) and part M on the Mac
    ([#830](https://github.com/Shapehost/shapebox/pull/830),
    [report](reports/m5-lab02-mac-purge-m-c-2026-11-30.md)), each with
    `secret_matches=0`;
  - W2‴ passed ([#827](https://github.com/Shapehost/shapebox/pull/827),
    [report](reports/m5-lab02-w2ppp-2026-11-30.md)): a fresh A4 install, node
    `e3165992…` Ready at 15:39:45Z on 30 Nov;
  - W3‴ passed ([#829](https://github.com/Shapehost/shapebox/pull/829),
    [report](reports/m5-lab02-w3ppp-2026-11-30.md)): E.1–E.4, F.0–F.5 and G,
    leaving checkpoint `85953374…` `resume_retryable` on helper A4;
  - W4‴ passed ([#858](https://github.com/Shapehost/shapebox/pull/858),
    [report](reports/m5-lab02-w4ppp-2026-11-30.md)): the same-boot handoff
    A4 → B4 (H.1–H.4), with the H.3 preflight digest equality `6844478d…`;
  - W5‴ **stopped at I.5** with `launch_uncertain`
    ([#869](https://github.com/Shapehost/shapebox/pull/869),
    [report](reports/m5-lab02-w5ppp-2026-11-30.md)): I.1–I.4 passed and the
    admission was sent (`TRANSITION_OP` `8f6031a3…`); the CP issued a launch
    grant, the helper answered the launch with a non-200, and nothing was
    launched. The coordinator decided: stop, no re-run. M5's transition is not
    proven in this window;
  - the I.5 diagnosis ([#870](https://github.com/Shapehost/shapebox/pull/870),
    [report](reports/m5-w5ppp-i5-diagnosis-2026-11-30.md)): **a product bug**.
    No typed settlement exists for this state on `REV_S4`, so no terminal,
    repair, no-delivery or ambiguous operation is to be admitted. The install
    is to be settled by a new r4 **abandon** teardown modelled on M-C
    (diagnosis §4.4; **M-D**, in progress, not merged), then a re-freeze
    (`REV_S5`, with CKP-12 and a D2 fix) and a reinstall (diagnosis §5);
  - step 9, the r4 success-path binding of the W2‴ install, is merged
    ([#840](https://github.com/Shapehost/shapebox/pull/840)). The diagnosis (§4) notes that r4's success path refuses
    the W5‴ state, so the teardown of this install is M-D, not that path.

  **lab02 must not be touched or rebooted until M-D**, and its helper must
  not be restarted (W5‴ report; diagnosis §4.5): the root holds a
  transition-admitted machine
  ([why](runbooks/m5-lab02-installed-transition.md#why-lab02-must-not-reboot)).
  The binding deadline is the `REV_S4` time bound: W2‴'s
  **`d7_plus_9d = 2026-12-09T15:39:45Z`**
  ([W2‴ report](reports/m5-lab02-w2ppp-2026-11-30.md)), and the abandon
  teardown must run before it (diagnosis §4.5).

  The tracker's execution-order step 5 is the record (its step-5 cell predates
  W3‴; the reports above are newer). **Every LW window starts after the M5
  step-5 track ends with W6 and the M5-H9 purge** (audit §5); after W5‴ that
  track runs through M-D and the `REV_S5` cycle. Lab02 must not reboot before W6
  ([M5 runbook, "Why lab02 must not reboot"](runbooks/m5-lab02-installed-transition.md#why-lab02-must-not-reboot)).
- **Release N.** The ‴ windows run `REV_S4`. Most rows below need source
  merged after `REV_S4`. Examples: LNX-01 (#683), INS-04 (#701),
  OPS-10 (#734), OPS-03 (#682), OPS-36 (#696, #700, #720, #725), OPS-09 (#726),
  SEC-15 (#724, #743), INS-40 (#713), SEC-06 (#705), CKP-22 (#664), CKP-02 T3
  (#760), and the CP and node qualification-row retention (#632, #633). None of
  them is in `REV_S4`. Without #632 and #633 a node goes
  `Validating` for good after about 9 days, which would void the soak
  ([soak runbook](runbooks/soak.md#multi-day-soak-procedure-lab-hosts)).
  So the first post-W6 act is one new signed lab release, **release N**, built
  from one reviewed commit of `codex/network-retention-integration`, with a
  matching guest agent and desktop candidate. A test signing key is acceptable
  for the lab only (REL-02).
- **Hosts.** lab02 is the single-host target. lab01 (`agents-cloud-m0-01`)
  holds the preserved retained evidence (run 13345). Both are nested VMs on one
  LAN parent, so a second VM is a **second node**, not **independent
  compute** ([execution order, evidence boundaries](runbooks/milestone-execution-order.md#evidence-boundaries)).
  The 23 Nov owner answer to D-01/D-02 is "no additional hardware, VMs only"
  ([decisions brief](decisions-brief.md), O3). The audit reads it as "a second
  node, not independent compute" for M5-06 (H-HOST below).
- **"No human input"** means no owner decision and no physical act beyond the
  standing operator rule (Mac on AC with its lid open while a window drives
  lab02 from the Mac). It assumes the coordinator keeps lab02 ownership after
  W6 and writes each run scope itself, as it did for the M3 and M5 windows. If
  the owner wants to authorize each scope, every window below needs that input.
- **Durations** are estimates from the M3 and M5 windows: pre-checks, the lab
  gate and the parent comparison add about 1 h per window. They are not
  commitments.
- **Milestone moves** use the tracker's implementation-progress estimates
  (M0 ~60, M1 ~80, M2 ~73, M3 ~80, M4 ~56, M5 ~79, M6 ~30, M7 ~46). The points
  are judgment, not gate progress.

## Human decisions these windows need

| Key | Decision | Source | Needed by |
|---|---|---|---|
| H-VM2 | Authorize a second nested VM node (call it lab03) on the same parent, joined to install A, with parent capacity checked | D-01; brief O3 | LW9 (SNP-27), LW10 (node drain), LW12 (CA drill needs ≥2 nodes); optionally the LW8 disk half on lab03 while lab02 is busy (that harness refuses only beside an installation on its own host). The audit says to ask now: the W2‴ A.P margin was 198.56 GiB |
| H-OBJ | Object store for the lab: MinIO in a VM (brief recommendation), versioning on | D-05; brief 3 | LW9, LW10 object-store drill, LW11 snapshot concurrency |
| H-WIT | Hetzner API token for the network witness, through a secret prompt | brief O2 | LW8 network half (CKP-34). The witness is the network half's external endpoint, not a Firecracker host. The audit says to ask now, so the network half is not delayed after W6 |
| H-PWR | Authorize hypervisor power control (destroy/start) of lab02 for drills | [resilience drills, scope](runbooks/resilience-drills.md#scope-and-authority) | LW13. Checkpoints stranded by the power loss stay refused until the multi-generation reboot steps 3+, which need a human security review |
| CF-H1 | Authorize killing the helper while a VMM runs (K1, K5), knowing the default unit's restart may kill that VMM | [checkpoint fault gates](runbooks/checkpoint-fault-gates.md) | LW5 K1 and K5. Without CF-H1, K1 and K5 do not run. Building their injectors (audit C4) does not need it |
| H-KEY | Authority key custody for the drills (node CA, execution, wrapping keys) | brief 2 (blocks the OPS-36 drill and OPS-19) | LW10 key rotation, LW12 |
| H-SOAK | Book the 72 h soak window and accept the measured concurrency ("you generate, I confirm") | D-06; brief 7 | LW11 |
| H-CKP02 | CKP-02 design §8 questions (failed-installation teardown) | CKP-02 row | Slices T4–T8 only; the LW14 T3 drill uses the merged T3 source (#760), not this decision |
| H-AND | Written run scope naming an Android-capable node; capacity contract met | [Android runbook, precondition 1](runbooks/android-managed-acceptance.md#preconditions-all-required-stop-if-any-is-missing) | LW15 |
| H-LAB01 | Authorize changes to lab01's preserved retained root | execution order, evidence boundaries | LW16 |
| H-DNS | Preview domain, DNS, CAA and certificate (checklist N4) and a public deployment | D-04; [preview domain](runbooks/preview-domain.md) | LW17 |
| H-HOST | Approve independent compute for the intended scope. Two VMs on the same parent cannot establish physical independence. The [Paris worksheet](reports/lw18-paris-inventory-2026-12-16.md) used the one-time inventory approval. Both servers and keys were removed. Any future rental requires new approval. Apply the [24-hour limit including cleanup](runbooks/lw18-two-host-lab.md#0-human-gates) or a shorter approved limit. Leave cases pending if they cannot fit. | D-01; INS-03; [M5 audit](reports/m5-exit-gate-audit-2026-11-30.md) §5 | LW18, including its M5-06 part |

### Human inputs by window

From the [M5 exit-gate audit](reports/m5-exit-gate-audit-2026-11-30.md), §5,
for the M5 windows, with the other keys above:

| Window | Human inputs | Notes |
|---|---|---|
| LW1, LW2, LW3, LW4, LW6, LW7 | none beyond the standing operator rule | |
| LW5 | **CF-H1** for K1 and K5; an owner decision on capturing a still-valid pre-fence grant for K2 | The audit C4 injectors are merged and pinned ([#855](https://github.com/Shapehost/shapebox/pull/855)), not run. The [fault-gate runbook](runbooks/checkpoint-fault-gates.md) marks the K2 grant capture MISSING as an owner decision. The other gates run without either |
| LW8 disk half | none: **H-SLOT** S0 was approved on 27 Nov. Or **H-VM2** to run it on lab03 | |
| LW8 network half | **H-WIT** | after LW1–LW5 passed |
| LW9, LW10, LW12 | H-OBJ, H-KEY and **H-VM2**, as in each row | |
| LW11 | H-SOAK (and H-OBJ) | |
| LW13 | **H-PWR** | stranded checkpoints stay refused (see H-PWR) |
| LW14 | none | T3 merged in #760; not drilled |
| LW15, LW16, LW17 | H-AND, H-LAB01, H-DNS | |
| LW18, with M5-06 | **H-HOST / D-01** (or the lab03 redefinition) | plus the M5-06 design and implementation ([LW18 (M5-06) row](#lw18-m5-06)) |

## Install groups

One install serves every window that does not end it. Windows run in order:
non-destructive first, then the windows that kill or re-enroll nodes or reboot
the host, then the teardown.

| Group | Install | Windows | Re-install count |
|---|---|---|---|
| A | Release N on lab02, one node (plus lab03 from LW9 once H-VM2 is given) | LW1–LW14 | 1 |
| B | Android on install A if `admit()` passes on lab02 between LW11 and LW12; otherwise its own install after LW14 | LW15 | 0 or 1 |
| C | No install: lab01's preserved retained installation | LW16 | 0 |
| D | Public deployment (install A only if lab02 gets a public endpoint) | LW17 | 0 or 1 |
| E | Two independent hosts | LW18 | 1 per host |

## Windows

Rows are register IDs. "Closes" means the window's report is the lab evidence
the row asks for. "Part" means the row has another lab or human remainder,
named in the cell.

### Group A: release N on lab02

| Window | Closes (rows) | Prerequisites | Host | Est. duration | Destructive | Runbook | Evidence to capture | Starts after W6 with no human input |
|---|---|---|---|---|---|---|---|---|
| **LW1** Release N, fresh install, passive checks | LAB-22 (one-hour renewal observed); SNP-32 part (migration 0026 applied; v2 acceptance is LW9); LAB-21 part (agent+release pair built; qualified in LW2) | W6 and M5-H9 done; release N commit reviewed; H-KEY = `disposable-lab` (the B.1 helper refuses any other key); two identical builds, signed, `manifest_cmp=0`, no duplicated migration number; new desktop candidate with the release-N guest agent; H-N2 answered; the C pin PR (release-N pins in the install tool) and its pins PR merged | lab02 | 5–7 h (2 h of it is the passive renewal watch) | No | Partial. Build and delivery follow the pattern of the [M3 fresh cycle §C](runbooks/m3-lab02-fresh-cycle.md) and the [M5 runbook §B, §D](runbooks/m5-lab02-installed-transition.md); generic steps in [service install](runbooks/service-install.md) and [operator install](operator/install.md). Procedure: [release-N lab02 install](runbooks/release-n-lab02-install.md) (NOT DRILLED); its tooling is in [LW1 tooling](runbooks/release-n-lab02-install-tooling.md): the B.1 build and sign helper, the migration-list assertion and the release-N install tool with its tests. The tool's release-N pins and pin rows stay unfilled until B.1–B.3 run and the C pin PR and its pins PR merge. Its H-N2 flags default to the M5 shape until H-N2 is answered. The read-only [renewal allow-probe retry step](runbooks/renewal-allow-probe-retry-lab.md) runs here | Release and binary SHA-256s, migration list, node Ready, two renewals in the node journal with CP rows, the allow-probe retry rows, parent comparison | **Yes** |
| **LW2** Ordinary workflow and session/file fault matrix | BRW-17, BRW-19, BRW-20, BRW-21, BRW-24, BRW-25, BRW-26, BRW-27, LAB-21, LAB-23; BRW-18 part (crash and malformed-journal cases; reboot cases in LW13) | LW1 | lab02 | 1–1.5 days | No (fixture machines deleted at the end) | [Linux user workflow, executable acceptance](runbooks/linux-user-workflow.md#executable-persistent-user-acceptance) and the [M3 fresh cycle step-3 rerun](runbooks/m3-lab02-fresh-cycle.md). [M3 installed fault matrix](runbooks/m3-installed-fault-matrix.md) (not drilled; it lists the cases whose installed driver is still missing: helper and browser crash, PTY lost response, relay stress, the UNKNOWN branch, the G1 desktop and file-stream closes. The G1 terminal, T1 and T2 (absolute lifetime) drivers are committed and run only after their pins PR). Earlier qualifiers: the 13 Nov `m3-terminal-*-crash` reports | Full workflow record; per fault case: injection time, typed close reason, journal ranges, replay outcome, leak check; agent version in the guest equals release N | **Yes** |
| **LW3** Authorization, revocation and request limits | BRW-16, BRW-22, BRW-23; SEC-28 part (load test with several CP processes; the preview rate-limit choice stays human) | LW1; two ordinary accounts in different projects | lab02 | 4–6 h | No | [Project membership](runbooks/project-membership.md), [loopback origin](runbooks/m3-loopback-origin.md), [request limits](operator/request-limits.md), the [fault matrix](runbooks/m3-installed-fault-matrix.md) cases A1–A3 and V2, and the [multi-process load test](runbooks/lab-load-test.md) (not drilled). **Missing:** a reviewed layout with two control-plane processes, which the SEC-28 probe needs | Denials with status codes for each route class, revocation latency during active file I/O and preview, rate-limit counters across processes | **Yes** |
| **LW4** Create family, host capacity validation, helper metrics | LNX-01, LNX-04; OPS-10 part (real-node checks; INS-40 hook, guest session readiness and thresholds remain) | LW1. Do not open the LNX-18 or LNX-19 windows: recovery refuses them and the host stays fenced | lab02 | 5–7 h | No, if every injected create is recovered; a refusal fences the host and moves LW14 forward | [LNX-01 step map](lnx-01-interrupted-create.md#step-map) (design only). **Missing:** a lab procedure for the create-family kills on real XFS, cgroups, netns and Firecracker; drafted, NOT DRILLED: [LW4 create-family kills](runbooks/lw4-create-family-kills.md) (LNX-01; LNX-04 §L and the OPS-10 part §O drafted, their payloads committed and pinned, not run) | Per kill point: helper journal, `shapebox` recovery output, TAP, netns, disk and cgroup absence; pre-launch refusals; helper metric values against `/proc` and cgroup files | **Yes** |
| **LW5** Checkpoint fault gates | CKP-32, CKP-35, CKP-36; CKP-33 part (helper and ownership interruption; the active-I/O power-loss case is LW13) | LW1; CF-H1 for K1 and K5 | lab02 | 5–7 h | No | [Checkpoint resume diagnostics](runbooks/checkpoint-resume-diagnostics.md), [ordinary recovery delivery](runbooks/ordinary-recovery-delivery.md), [checkpoint fault gates](runbooks/checkpoint-fault-gates.md) K1–K6 (not drilled). The LW5 tools are merged and pinned, not run ([#855](https://github.com/Shapehost/shapebox/pull/855), [`scripts/lab/lw5_lab02`](../scripts/lab/lw5_lab02/README.md)): the I/O-writer adapter, the helper-kill injector (K1, K5), the stale-grant presenter (K2), the helper-busy injector (K4) and the dm fsync-error target. **Missing:** the capture of a still-valid pre-fence grant for K2 (an owner decision), the K3 partial-upload-across-suspend driver, and the other cases the runbook marks MISSING | Default unit files (no overrides), stale-grant refusal, lost-reply and busy refusals, recovery receipts, released holds | Partly: K1 and K5 need CF-H1 |
| **LW6** Hostile guest network | SEC-02 part (limits on a real guest, `nf_conntrack_max` sizing; tuned defaults are a decision after the run); SEC-25; LNX-03 part (single-host hostile-guest runs; the two-host part is LW18) | LW1. N1 (guest egress model) is decided **after** this run (brief 6) | lab02 | 5–7 h | No | [Guest network limits](operator/guest-network-limits.md). **Missing:** a hostile-guest IPv4/IPv6 runbook; drafted, NOT DRILLED: [LW6 hostile guest network](runbooks/lw6-hostile-guest-network.md) (the raw-frame guest probe for gap G1 is drafted as `cmd/lab-guest-probe`, source pinned, awaiting independent review and two reproducible builds; B11's host probe is still missing; the G2 host reads are committed and pinned, [`scripts/lab/lw_lab02`](../scripts/lab/lw_lab02/README.md), not run) | Per limit: counters at the limit, drops, conntrack use; IPv6 RA/ND/spoof attempts and their refusals; co-tenant guest unaffected | **Yes** |
| **LW7** OOM drill and capacity baselines | INS-04 part (installed OOM drill; overcommit and restart policy stay human); SNP-29 part (helper side; drain/import under pressure is LW9); OPS-02 part (nested-host baselines; reference hardware is LW18) | LW1 | lab02 | 4–6 h | Partly: kills fixture VMMs and the helper by design; the install survives | [INS-04 map, "Remaining"](ins-04-oom-capacity.md#remaining-installed-host-only); baselines: [multi-process load test](runbooks/lab-load-test.md) (not drilled). **Missing:** a step procedure for the OOM drill; drafted, NOT DRILLED: [LW7 OOM drill](runbooks/lw7-oom-drill.md) (INS-04, INS-39, INS-40; its G1 payloads are committed and pinned, [`scripts/lab/lw_lab02`](../scripts/lab/lw_lab02/README.md), not run; SNP-29 still needs steps) | VMM exit class in the journal, the 409 header, unit result, co-tenant survival, fence refusal after lowering helper `MemoryMax`, measured value of H; boot, checkpoint and restore timings, RSS | **Yes** |
| **LW8** 100-cycle disk and network runs | CKP-30, CKP-31 (disk run); CKP-34 (network run with deny probes) | Disk half: release N built (LW1 B) and **no install A yet** (H-SLOT = S0, approved by the coordinator on 27 Nov under the user's 22 Nov delegation: the harness refuses beside any installation); network half: LW1–LW5 passed, H-WIT | lab02 | 1–2 days per run, unattended | No if both pass; a failed disk run is preserved for typed recovery and blocks LW1 D until it is settled; a failed network run ends install A early (CKP-02) | [Checkpoint network witness controller](runbooks/network-checkpoint-witness-controller.md); the 17 Nov failed attempt is the reference (execution order). Disk half: [release-N Linux 100-cycle run](runbooks/release-n-linux-100-cycle.md) ([100/100 passed with cleanup](reports/release-n-lw8-disk-2026-12-13.md#terminal-verification) in slot S0 before install A). The chosen path (H-SLOT); the alternative [checkpoint fault gates, D100](runbooks/checkpoint-fault-gates.md#d100-release-n-100-cycle-disk-run-ckp-30-ckp-31-ckp-04-part) (`soak-harness` on install A, not drilled) now has that harness's `preserve_on_failure`, which keeps the first failed machine out of the drain and writes `preserved.json` for the recovery step ([soak runbook](runbooks/soak.md#preserving-a-failed-machine); tested on fakes only) | Per cycle: resume completion, retained-request counts against the 1,024 bound, cleanup priority, deny-probe counters, witness log | Disk half **yes**; network half needs H-WIT |
| **LW9** Object store and M4 retention | SNP-28, SNP-30, SNP-31, SNP-32 (v2 acceptance with interrupted cleanup and abort); SNP-29 (mid-drain and import OOM); SNP-27 (needs lab03) | LW1, LW7; H-OBJ; H-VM2 for SNP-27 | lab02 + MinIO VM (+ lab03) | 1 day plus store setup | No | [Publications](operator/publications.md), [bucket protection](operator/bucket-protection.md), [local object-store fixture](local-object-store-fixture.md) (local only), [object-store provider acceptance](runbooks/object-store-provider-acceptance.md) (not drilled). **Missing:** TLS support in the S3 contract tests | Tombstones, collection and sweep receipts, remote object listing before and after, charges released, reassignment after the source node is revoked, `TestContractMultipartCleanupOwnedOnlyOnRealS3` on the store | No: H-OBJ (and H-VM2) |
| **LW10** Resilience drills (no reboot) | SEC-27, OPS-21; OPS-20 part (partition, database outage, object-store outage, node certificate rotation, execution-key rotation, node drain; power loss is LW13; the upgrade drill waits for INS-01 U2–U5, which are not built) | LW9; H-KEY; H-VM2 for the drain | lab02 (+ lab03) | 1–1.5 days | No: every fault uses an owned, removable mechanism | [Resilience drills](runbooks/resilience-drills.md) with `cmd/lab-resilience-drill` | The evidence keys each drill lists, invariants checked, the original signer preserved across key replacement | No: H-KEY, H-OBJ |
| **LW11** 72 h soak | OPS-01; OPS-02 part (p99, memory growth, GC baselines on the nested host); OPS-04 part (rules evaluated and tuned; receiver and on-call are human, O1) | LW1–LW10 passed; release N contains #632 and #633; H-SOAK; H-OBJ for snapshot concurrency | lab02 (+ lab03) | ~3.5 days (30-min smoke, review, 72 h, report) | No | [Soak](runbooks/soak.md#multi-day-soak-procedure-lab-hosts), [report template](lab-qualification-report-template.md), [alerts](runbooks/alerts.md) | Sanitized `report.md`, leak checks, latency and process trends, `gc_pause_p99`, alert firings | No: H-SOAK |
| **LW12** DR drill and node CA replacement drill | OPS-19 part (installed drill; D-05 and D-06 objectives are proposed from the measurements); OPS-03 part (installed drill; off-site destination and retention policy are human); OPS-09 (restore with a non-superuser role on a separate PostgreSQL, as a managed service would run it); OPS-36 part (drill of the interim procedure; K3–K8 rotation is not built) | LW11 (backup job healthy for days); H-KEY; H-VM2 (≥2 nodes) and a scratch node for the restored variant | lab02 + lab03 + scratch PostgreSQL | 1–1.5 days | **Yes**: every node is re-enrolled under the new CA; the restored target is destroyed at the end | [CP DR drill](runbooks/control-plane-dr-drill.md), [disaster recovery](runbooks/disaster-recovery.md), [backup schedule](runbooks/control-plane-backup-schedule.md), [node CA replacement, lab drill checklist](runbooks/node-ca-replacement.md#lab-drill-checklist) | RPO and RTO measured, verify-only restore check, fenced mode, fresh keys on the target, every checklist item with UTC times and digests | No: H-KEY, H-VM2 |
| **LW13** Reboot and power loss | SEC-15 part (replay across a real reboot; the other grant kinds stay source work); LNX-01 part (the create-family power-loss kill points; [LW4 runbook](runbooks/lw4-create-family-kills.md#power-loss-is-not-in-this-window) lists them, the cross-boot outcome is LNX-02); OPS-20 part (power-loss drill); BRW-18 part (reboot windows); CKP-33 part (active-I/O crash consistency) | LW12, or before LW12 if the CA drill is deferred; H-PWR. Checkpoints stranded by the reboot are refused, since multi-generation reboot steps 3+ are not built | lab02 | 4–6 h | **Yes**: stranded checkpoints stay refused; the install goes to LW14 | [Resilience drills, power loss](runbooks/resilience-drills.md), [SEC-15 report](reports/sec-15-grant-replay-restart-2026-11-27.md) (section 6). Procedure: [release-N reboot replay](runbooks/release-n-reboot-replay.md) (NOT DRILLED) | Boot IDs, new node generation, refused replays, fsynced journals intact, file-stream journal repair, power-off proof | No: H-PWR |
| **LW14** Revocation and teardown | INS-17 (clean revoked-node stop, #472); CKP-02 part (T3 lab drill) | LW13. T0–T2, the read-only `shapebox node teardown-plan`, merged in #746 (`ea2af34e`). T3, the lab-only, archive-only `teardown-apply`/`teardown-verify`, merged in #760 (`df054bf7`), with local tests only; it is not drilled. The design §8 decisions (H-CKP02) gate T4–T8, not this window | lab02 (+ lab03) | 4–6 h | **Yes**: ends install A | CKP-02 design (`docs/design/failed-installation-teardown.md`), [node teardown plan](operator/node-teardown-plan.md); precedents [M3 teardown](runbooks/m3-lab02-teardown.md) and [M5 runbook §M](runbooks/m5-lab02-installed-transition.md#m-teardown-window-w6) | `node-revoke` output, node-agent stop in the journal with no restart loop, teardown plan and receipt, absence observation, parent comparison | No human input (T3 merged in #760) |

The CKP-22 host-stack guard drill (audit slice C6, I4: "a real stack change
on an installed node") runs on install A after LW1. It is not an LW window of
its own. Its runbook, [CKP-22 host-stack drill](runbooks/ckp22-host-stack-drill.md)
(NOT DRILLED, [#847](https://github.com/Shapehost/shapebox/pull/847)), and its read-only observer are audit slice C6.
The [G2 candidate](runbooks/ckp22-sanction-review.md) passed offline tests. Independent review, published pins for the merged payload and tests, and G3 change and restore tooling remain open. L01H stays on hold.

### Groups B to E

| Window | Closes (rows) | Prerequisites | Host | Est. duration | Destructive | Runbook | Evidence to capture | Starts after W6 with no human input |
|---|---|---|---|---|---|---|---|---|
| **LW15** Managed Android | AND-03, AND-04, SEC-26; M0-10 (Android 100-cycle) | LW1 (or a release-N install of its own); Android template and pinned kernel; probe APK from the reviewed bundle; H-AND | lab02 if `admit()` passes, else another VM or host | 1–2 days plus the 100-cycle run | No | [Android managed acceptance](runbooks/android-managed-acceptance.md), [Android persistent acceptance](runbooks/android-persistent-acceptance.md) | The runbook's expected output, cold-reopen result, ADB loopback only, the `raw_android_access_not_offered` refusal, per-cycle display, ADB, Binder and app state | No: H-AND |
| **LW16** lab01 retained recovery | LAB-25 (installed certificate recovery); LAB-24 (warm resume and full cleanup, once the V3 ownership lifecycle and recovery-only helper the row names exist) | H-LAB01; LAB-24 source prerequisite | lab01 | 4–6 h | **Yes** for lab01's retained root (cleanup is the point) | [Node certificate recovery](node-certificate-recovery.md), [ordinary recovery delivery](runbooks/ordinary-recovery-delivery.md), [retained schema backup](runbooks/retained-schema-backup.md), [retained node transient recovery](runbooks/retained-node-transient-recovery.md) | Certificate recovery ticket and new certificate, warm resume result, cleanup receipts, zero holds left | No: H-LAB01. It does not use lab02, so it can run in parallel with group A if the parent has capacity |
| **LW17** Public preview and browser TLS | SNP-26; SEC-08 part (installed public qualification); SEC-74 renewal drill (fixed in source; drill outstanding) | H-DNS; an install with a public listener | public endpoint | 4–6 h after DNS and certificate exist | No | [Preview domain checklist](runbooks/preview-domain.md#qualification-evidence-still-required) | Browser trust with a real CA, SNI and host checks, CAA and CT records, certificate reload on renewal | No: H-DNS |
| **LW18** Independent second host | LNX-05, INS-18; LNX-03 part (two-host M2 exit); also open rows INS-03 and LNX-17 and the M0-01, M0-11, M0-12, M4-02 and M5 durable-suspend gates (the M5-06 part is the next row) | H-HOST; release N installed on both hosts | lab02 + independent host (two dedicated hosts for M0) | November estimate of several days exceeds the 24-hour limit | New installs; teardown afterwards | [Scheduling capacity evidence, two-host part](scheduling-capacity-evidence.md#still-requires-two-physical-hosts-m2-gate), [report template](lab-qualification-report-template.md). [LW18 two-host lab](runbooks/lw18-two-host-lab.md) covers admission, installation, CP tunnel, object store and fence targets. The installed drill needs H-HOST and reviewed pins for both hosts. | Host fingerprints and compatibility matrix, placement race results, two-host interrupted create, source-unavailable restore, fenced durable suspend, display and terminal latency | No: H-HOST |
| <a name="lw18-m5-06"></a>**LW18 (M5-06)** Durable suspend and fenced same-class recovery | M5-06 lab part: "remote-durable suspend and fenced recovery on a qualified compatible second host" (audit I6), with the I7 and I8 parts it needs (the cross-host admission refuses on ambiguous ownership; fencing is never a database epoch). The milestone table's LW18 M5 +6 depends on this part | The [M5-06 design](design/m5-06-durable-suspend-fenced-recovery.md) merged in [#842](https://github.com/Shapehost/shapebox/pull/842). Its scope is audit slice C1: upload of immutable artifacts with the manifest published last (plan §10 steps 8–9), a compatibility-class definition for a pool, the fencing evidence model (operator-attested power-off, boot-ID change or termination proof), cross-host restore admission, single use and memory pinning on the target, and reuse of the M4 publication and object-store path. Keep remote suspend off pending verified encryption before upload and deployment-controlled external key management. **H-HOST / D-01**, or the owner's decision that a nested lab03 with hypervisor power-off as the fence counts as same-class (then H-VM2). Release N on both hosts | lab02 + a qualified compatible second host (or lab03, if so decided) | The November estimate exceeds the 24-hour limit. It included about one week of lab work after setup and 5–7.5 weeks for all of I6, including 1–1.5 weeks of design and 3–5 weeks of implementation and review | Yes for the source runtime: the fencing evidence the audit names is a power-off, a boot-ID change or a termination proof | Implementation review and the [LW18 two-host drill](runbooks/lw18-two-host-lab.md), §6 and §8, remain pending. | Upload receipts with the manifest last; the fencing evidence; the cross-host admission and its refusals on ambiguity; single use and memory pinning on the target | No: H-HOST and the M5-06 source |

### Runbooks for these windows

Four runbooks written on 27 Nov fill the "Missing" notes above. None has
been drilled, so none credits a row:

- [M3 installed fault matrix](runbooks/m3-installed-fault-matrix.md): LW2
  and the fault half of LW3;
- [multi-process load test](runbooks/lab-load-test.md): LW7 baselines, the
  LW3 SEC-28 probe and the "you generate, I confirm" capacity proposal for
  D-06 and LW11;
- [checkpoint fault gates](runbooks/checkpoint-fault-gates.md): LW5 and the
  disk half of LW8;
- [object-store provider acceptance](runbooks/object-store-provider-acceptance.md):
  LW9 and the LW10 object-store outage drill.

Each names the cases whose installed-host driver does not exist yet. Those
cases stay open until a reviewed tool exists.

The [M0 baseline measurement tools](runbooks/m0-baseline-measurement-tools.md)
(30 Nov, NOT DRILLED) add the cold versus cached boot timing and the terminal
and desktop latency client that the LW7 baselines and the LW18 dedicated-host
baselines (M0-11, INS-18) need. They credit no row.

### Coverage check

All 47 `needs-lab-evidence` rows are placed: SEC-02 (LW6), SEC-25 (LW6),
SEC-26 (LW15), SEC-27 (LW10), SEC-28 (LW3), INS-17 (LW14), INS-18 (LW18),
LNX-01 (LW4, LW13), LNX-03 (LW6, LW18), LNX-04 (LW4), LNX-05 (LW18), BRW-16 (LW3),
BRW-17 (LW2), BRW-18 (LW2, LW13), BRW-19 to BRW-21 (LW2), BRW-22 and BRW-23
(LW3), BRW-24 to BRW-27 (LW2), SNP-26 (LW17), SNP-27 to SNP-32 (LW9; SNP-32
starts in LW1), CKP-30 and CKP-31 (LW8), CKP-32 (LW5), CKP-33 (LW5, LW13),
CKP-34 (LW8), CKP-35 and CKP-36 (LW5), AND-03 and AND-04 (LW15), OPS-19
(LW12), OPS-20 (LW10, LW13), OPS-21 (LW10), LAB-21 (LW1, LW2), LAB-22 (LW1),
LAB-23 (LW2), LAB-24 and LAB-25 (LW16).

Lab-only remainders of open or partial rows: OPS-03 and OPS-36 (LW12), LNX-01
(LW4), SEC-25 (LW6), INS-04 (LW7), OPS-10 (LW4), SEC-15 (LW13), CKP-02 (LW14),
OPS-01 (LW11), OPS-02 (LW7, LW11, LW18), OPS-04 (LW11), OPS-09 (LW12), SEC-08
(LW17), INS-03 and LNX-17 (LW18).

Not placed, because no lab window can close them yet: the
`m7-upgrade-suspended-checkpoints` drill and INS-01 U5 (upgrade slices U2–U5
are not built); LNX-18 and LNX-19 (human safety rules, N3); OPS-36 K3–K8
(rotation not built). They join LW10 and LW13 once their source exists.

## Milestone moves per window

| Window | M0 | M1 | M2 | M3 | M4 | M5 | M6 | M7 |
|---|---|---|---|---|---|---|---|---|
| LW1 | | +1 | | +1 | | | | |
| LW2 | | | | +4 | | | | +1 |
| LW3 | | +1 | | +2 | | | | +2 |
| LW4 | | | +4 | | | | | +1 |
| LW5 | | | | | | +3 | | |
| LW6 | +1 | | +2 | | | | | +3 |
| LW7 | +2 | | +3 | | +1 | | | +1 |
| LW8 | +5 (M0-09) | | | | | +4 | | |
| LW9 | | | | | +8 | | | |
| LW10 | | | | | +1 | +1 | | +4 |
| LW11 | +1 | | | | | | | +5 |
| LW12 | | +3 | | | | | | +4 |
| LW13 | | | | +1 | | +2 | | +2 |
| LW14 | | +2 | +1 | | | | | |
| LW15 | +8 (M0-10) | | | | | | +25 | +1 |
| LW16 | | +1 | | | | +2 | | |
| LW17 | | | | +4 | +1 | | | +1 |
| LW18 | +15 | | +8 | | +10 | +6 | | +1 |

Points are rough; the sum for a milestone is not its future value, since the
non-lab remainders (decisions, unbuilt slices, the human security review and
sign-off) still hold every gate.

## Critical-path summary

The minimal lab sequence that closes each milestone's lab gates. Every path
starts with the rest of the M5 step-5 track: **M-D (the r4 abandon teardown
of the W2‴ install, in progress; before 2026-12-09T15:39:45Z) → `REV_S5`
re-freeze and reinstall → the `REV_S5` windows through W6 → M5-H9 purge →
LW1**. The W5‴ diagnosis says to allow for one more I.5 refusal of the same
kind in the `REV_S5` W5 plan (§5).

- **M0:** LW1 → LW8 disk half (Linux 100 cycles) → LW7 (baselines) → LW15
  (Android 100 cycles, H-AND) → LW18 (two dedicated hosts, matrix and report;
  H-HOST). Cannot close without H-HOST.
- **M1:** LW1 → LW12 (CA replacement drill; H-KEY, H-VM2) → LW14 (clean
  revoked-node stop; CKP-02 T3 merged in #760, not drilled). The upgrade, rollback and uninstall path (INS-01)
  is source work first.
- **M2:** LW1 → LW4 (LNX-01, LNX-04) → LW6 (single-host isolation) → LW7
  (INS-04) → LW18 (LNX-05, LNX-17, two-host exit; H-HOST). LNX-18 and LNX-19
  need the N3 decision.
- **M3:** LW1 → LW2 → LW3 → LW17 (public preview; H-DNS).
- **M4:** LW1 → LW9 (H-OBJ, H-VM2) → LW10 (object-store outage) → LW18
  (source-unavailable restore on a second host; H-HOST).
- **M5:** W6 → LW1 (then the CKP-22 drill) → LW5 (CF-H1 for K1, K5) → LW8
  (both halves; H-WIT) → LW13 (real reboot; H-PWR) → LW18 with its M5-06 part
  (fenced durable suspend on a compatible second host; the M5-06 design and
  implementation, and H-HOST or the lab03 redefinition).
- **M6:** LW1 → LW15 (H-AND).
- **M7:** LW1 → LW6 → LW3 → LW10 (H-KEY, H-OBJ) → LW11 (72 h soak; H-SOAK)
  → LW12 → LW13 (power loss; H-PWR). The upgrade drill waits for INS-01
  U2–U5, and the human security review is outside the lab.

**Start right after W6 with no human input:** LW1 B (release N), the disk half
of LW8 (H-SLOT = S0: before install A exists), the rest of LW1, then LW2, LW3,
LW4, LW5 (K1 and K5 only with CF-H1), LW6 and LW7, in that order on install A. Together they
target 22 rows in full (LAB-21 to LAB-23, BRW-16, BRW-17, BRW-19 to BRW-27,
LNX-01, LNX-04, SEC-25, CKP-30 to CKP-32, CKP-35, CKP-36), plus parts of
BRW-18, CKP-33, SEC-02, SEC-28, LNX-03, SNP-29, SNP-32, OPS-10, INS-04 and
OPS-02. Ask for H-OBJ, H-VM2, H-KEY, H-WIT,
CF-H1 and H-SOAK while they run: they unblock LW5's K1 and K5, LW8's network
half and LW9–LW12, and LW13–LW14 then need only H-PWR (T3 merged in #760).
H-HOST, or the lab03 redefinition, gates LW18 and its M5-06 part.
