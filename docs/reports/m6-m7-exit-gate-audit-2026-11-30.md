# M6 and M7 exit-gate audit (30 Nov 2026)

Status: **audit only.** This page credits no row, changes no status and decides
nothing. It maps each clause of the M6 and M7 exit gates to the evidence in the
repository, sorts every gap into one of three kinds, and estimates how long the
remaining work takes. Record any change in the
[tracker](../implementation-tracker.md) and the
[findings register](../security/findings-register.md), not here.

- Base: `origin/codex/network-retention-integration` at `58c56a62` (PR #826
  merged, 30 Nov). This is not `main`.
- Method: read-only. I read the tracker sections, the
  [decisions brief](../decisions-brief.md), the
  [lab evidence plan](../lab-evidence-plan.md), the register, the M6 Android
  docs and runbooks, the M7 DR, soak, load, resilience and threat-model docs,
  and the relevant source (`internal/soak`, `internal/androidruntime`,
  `scripts/lab/android_managed_contract.py`). I did not access the lab, use Docker
  or open any evidence `private/` folder. I did not run tests: the Mac has no Go
  toolchain, and the lab host is off limits for this audit.
- Gap classes:
  - **CODE**: code or docs we can write now;
  - **LAB**: a single-host lab run we can do once the host is free, on lab02 or
    on the lab host (the LAN parent that runs the guarded Docker test runner);
  - **BLOCKED**: waits on a decision or an external resource. Each one is named
    by its ID in the decisions brief, the tracker's D-01 to D-06, or the lab
    plan's H-keys.
- State of the lab today: lab02 is in the M5 REV_S4 cycle. W2‴ passed on 30 Nov
  (#827, merged after this audit's base), and W3‴, W4‴, W5‴, W6 and the M5-H9 purge are still to come.
  The lab plan starts every LW window after W6
  ([lab evidence plan](../lab-evidence-plan.md), "Inputs and assumptions"). So
  no M6 or M7 lab run can start on lab02 today.

## Summary

| | M6 Android | M7 beta hardening |
|---|---|---|
| Tracker estimate | ~30% (`docs/implementation-tracker.md:391`) | ~46% (`docs/implementation-tracker.md:392`) |
| Gate clauses with installed-host evidence | **0 of 4** | **0 of 4** |
| Largest single blocker | **No Android-capable host.** The managed contract needs 6 vCPU, 20.5 GiB available RAM and 196.4 GiB free data. lab02 is 4 vCPU, 16 GiB RAM and a 96 GiB data disk | **Serial lab02 path:** LW1 → LW2–LW7 → LW11 soak → LW12 DR, then the human security review (G3) |
| Ready now with no decision | 6 code slices | 9 code slices and 1 lab-host run |
| Realistic gate-evidence date | **Mid-January 2027** if an Android host is decided this week; **February 2027** if Android waits for lab02 after LW14 | **Early to mid February 2027** for the four gate clauses. M7-02 and M7-05 in full come later, at the end of February or in March |

I agree with ~30% as an implementation figure for M6: the source is broad and
reviewed, but there is no runtime result. For M7, ~46% is fair for source, but
gate progress is lower, because each of the four clauses needs lab time or a
human act that has not started.

---

## M6: Android product support

Exit gate (`docs/implementation-tracker.md:543`): "supported sample apps pass
the full workflow; unsupported scenarios have clear limitations; no ADB endpoint
is publicly reachable. Container privilege remains inside the tenant microVM."

### Clause-by-clause evidence

| Clause | Evidence today | What is missing | Class |
|---|---|---|---|
| **G6.1** Supported sample apps pass the full workflow | Source for every step: APK upload, install, list, launch and uninstall; native RFB viewer, tap, swipe and screenshot; managed text; signed orientation; bounded logcat; fork disclosure (M6-02 and M6-03 rows, `docs/implementation-tracker.md:538-539`). A fail-closed driver ([android managed acceptance](../runbooks/android-managed-acceptance.md), `cmd/android-acceptance`) and a reviewed probe-APK bundle ([bundle report](android-acceptance-bundle-feb90b5.md)). The register lists AND-03 as `needs-lab-evidence` and AND-01 as open | (a) **No run of any kind on a managed node.** (b) **No defined "supported sample app" set.** Every fixture is Java: `fixtures/android-api-probe`, `android-counter` and `android-text-ime`. There is no Kotlin app and no x86_64 native (JNI) app, which M6-04 names (`docs/implementation-tracker.md:540`). (c) The probe's state is activity-local, so durable **app data** is not tested. Only the installed package is shown to survive (`docs/runbooks/android-managed-acceptance.md:61-63`). (d) No software-graphics or concurrent-session profile (M6-04). (e) The release-N plan and tooling cover Linux candidates only: the install tool pins a minimal candidate (`scripts/lab/release_n_lab02_install.py:167`), and LW1 lists a new desktop candidate (`docs/lab-evidence-plan.md:95`). Nothing builds an Android candidate or registers an Android template for release N (no Android step in `scripts/lab/release_n_build.py`, `scripts/lab/release_n_lab02_install.py` or `docs/runbooks/release-n-lab02-install.md`) | CODE (b–e), LAB (a), BLOCKED (a: host) |
| **G6.2** Unsupported scenarios have clear limitations | Template discovery carries an `android.limitations` block with six statements (`internal/androidruntime/disclosure.go:44-49`): x86_64 only with no ARM translation, no Google services, software rendering, a fixed 720×1280 display, loopback ADB only, and acceptance pending. Fork disclosure separates copied data from reset data. The UI renders the block | (a) **No statement that the Android machine has no guest network.** The runtime is `isolated_no_nic` (`docs/architecture/android-managed-checkpoints.md:16`; the observer requires it), so apps cannot reach the Internet, and nothing tells the user. (b) An **ARM-only APK fails only when the package manager runs**. There is no typed pre-install refusal: `internal/androidops` has no ABI check, and the statement relies on the user reading it. (c) Other gaps are not listed: audio, camera and sensors, concurrency limits (one runtime per contract), and no raw ADB (already stated). Each needs checking against the image before it is written. (d) `runtime_acceptance: "pending"` is a fixed source value, and no promotion path is bound to evidence ([limitations doc](../android-limitations-and-fork.md), "Limitations block") | CODE (a–d) |
| **G6.3** No ADB endpoint is publicly reachable | Source: exact `127.0.0.1` publication and listener checks, iptables and ip6tables `INPUT` drops and the IPv4 `DOCKER-USER` drop required before Docker work, and raw ADB refused for exec, files, terminals and previews (`docs/android-limitations-and-fork.md:7-22`; threat model B10). The driver has `M6-05.adb_loopback_only` and `M6-05.no_public_adb` | No managed-node observation. SEC-26 (high) and AND-03 are `needs-lab-evidence`. The reachability probe covers only the driver's vantage point (`docs/runbooks/android-managed-acceptance.md:58`). That is enough for a lab gate, since the microVM has no NIC, but the report must say so | LAB, BLOCKED (host) |
| **G6.4** Container privilege remains inside the tenant microVM | Architecture: the `--privileged` container is created by the guest's Docker (`internal/androidruntime/startup.go:180`) inside a jailed Firecracker guest. Threat model B5 records jailer, per-VM UID and GID, seccomp and cgroups as runtime evidence collected at qualification | (a) **No explicit assertion anywhere.** The driver and observer check ADB, leaks and identity, but not that the Android VMM runs under the jailer with its per-VM UID and seccomp, or that the host runs no Docker or containerd process for it. (b) The threat model's B10 row covers only the guest ADB surface; no boundary row covers the privileged container and the microVM boundary it depends on | CODE (a, b), LAB (run it) |

M6 task rows: M6-01 to M6-05 are all `IN_PROGRESS` with source and local
tests only (`docs/implementation-tracker.md:537-541`). The
[managed acceptance driver](../runbooks/android-managed-acceptance.md) is the
single run that would credit M6-01, M6-02, M6-03 and M6-05, plus M0-10 at
`cycles: 100`. M6-04 needs (b), (c) and (d) above in addition.

### The capacity problem (why M6 is host-blocked)

`scripts/lab/android_managed_contract.py:11-31` gives the same budget for
`cycles: 2` and `cycles: 100`:

| Resource | Contract | lab02 today | Source for lab02 |
|---|---|---|---|
| vCPU | 6 (2 runtimes × 2, plus a 2-vCPU qualification reserve) | 4 | `docs/reports/fresh-m0-lab-02-2026-11-16.md:16` |
| Available RAM | 20,992 MiB (20.5 GiB) | 16 GiB total, about 15.1 GiB (15,790,948 kB) available on 16 Nov | same, `:196` |
| Free data space | 201,088 MiB (196.4 GiB) | 96 GiB **virtual** data disk | `docs/reports/lab-host-docker-cleanup-and-virsh-survey-2026-11-19.md:275` |

`admit()` refuses anything smaller, and the runbook forbids lowering it. The
lab host (the LAN parent) has the CPU (16 cores, 32 threads) and the RAM (about
60 GiB, with lab01 kept off) to grow lab02 or to host a dedicated Android VM.
Its disk is the constraint: brief **M3** records about 109 GB free, down from
148 GB at 13:40Z on 27 Nov, mostly because of another tenant's writes, and an
A.P pass line of about 108.43 GB (`docs/decisions-brief.md:301-303`). After
the M-C teardown the parent had 289,520,857,088 B available on 30 Nov
(`m5-lab02-purge-l-mc-2026-11-30.md:146`); the figure is volatile and not
reserved. A sparse 200+ GiB guest disk would pass
`admit()`, but it would overcommit the parent. That needs an explicit owner
approval, like the M5-H5 approvals.

Two smaller Android gates do fit lab02 as it is:

- the **single-machine API and browser fixture**: 4 CPUs, 14,848 MiB available
  memory and 77,824 MiB free ([single API lab](../android-single-api-lab.md),
  "Resource admission"). It covers APK, viewer, input, text, orientation and
  logcat, but no fork and no cycles;
- the **persistent cold-reopen gate** (AND-04): 8 GiB available RAM and 16 GiB
  free ([persistent acceptance](../runbooks/android-persistent-acceptance.md)).

Both create their own disposable installation, so on lab02 they need a slot
with no install A. That is the S0 slot after the M5-H9 purge (shared with the
LW8 disk half), or a slot after LW14.

### (a) Precise remaining list (M6)

1. Choose where managed Android runs, and make it ≥ 6 vCPU, ≥ 21 GiB available
   RAM and ≥ 197 GiB free data. **BLOCKED**
2. Build an Android candidate with the release-N guest agent and the pinned
   kernel, and register an Android template in the release-N install. **CODE**
   (tooling), then **LAB** (build)
3. Define the supported sample-app set and build the missing fixtures: Kotlin,
   x86_64 JNI, durable app data, and an ARM-only negative case. **CODE**
4. Complete the limitations: no network, ARM-only pre-install refusal, and the
   other unsupported surfaces after checking the image. **CODE**
5. Add a privilege-boundary assertion to the driver and observer, and a
   threat-model boundary row for the privileged container (B10 covers only
   guest ADB). **CODE**
6. Add M6-04 profiling to the driver: software-graphics frame timing and CPU,
   and concurrent viewer sessions. **CODE**
7. Run AND-04 persistent cold-reopen on a fresh candidate. **LAB** (lab02, slot
   S0)
8. Run the single-API browser fixture. **LAB** (lab02, slot S0)
9. Run managed `cycles: 2`, covering M6-01, M6-02, M6-03 and M6-05, SEC-26 and
   AND-03. **LAB**, needs 1
10. Run managed `cycles: 100` (M0-10, AND-01). **LAB**, needs 1
11. Run the representative apps through the full workflow: install, UI,
    persistence across cold restart and fork, and repeated resume (M6-04).
    **LAB**, needs 1 and 3
12. Decide the viewer: the plan says scrcpy (M6-02), but the product ships a
    signed native RFB viewer, and the runbook says "scrcpy is not exercised"
    (`docs/runbooks/android-managed-acceptance.md:60`). **BLOCKED** (a new owner
    decision, not in the brief)
13. Change `runtime_acceptance` from `pending` only after a reviewed run, with
    template promotion bound to that run. **CODE** (the mechanism), then
    review
14. Owner sign-off with the milestone template. **BLOCKED** (G3 sign-off part)

### (b) Work we can start now (M6), in slices for parallel agents

None of these needs lab access. Each slice touches a different area, so they
can run in parallel. Go and PostgreSQL tests run in the lab host's guarded
Docker runner, between M5 windows.

| Slice | Scope | Files | Done when |
|---|---|---|---|
| **M6-S1 Limitations completeness** | Add a "no guest network (isolated, no NIC)" statement. Check the pinned image for audio, camera, sensors and telephony, and state each surface that is absent. Add a typed pre-install ABI refusal in the APK parser: a `lib/<abi>/` set with no `x86_64` (or `x86`) entry gives `apk_native_abi_unsupported` before anything is sent to the package manager. Show it in the UI | `internal/androidruntime/disclosure.go`, `internal/androidops/apk.go`, the Android UI panel, `docs/android-limitations-and-fork.md` | Unit and fuzz tests (the APK parser already has a fuzz target), a UI test, and a docs update |
| **M6-S2 Representative sample apps** | Add an offline, pinned builder for (i) a Kotlin app that writes durable app data (a file plus SharedPreferences, with a digest the driver can read through the screen or logcat), (ii) an x86_64 JNI app whose UI shows a value computed natively, and (iii) an ARM-only APK for the negative case. Use the pattern of `build_android_api_probe_apk.py` (JDK, SDK and NDK pins, a disposable signing key, a build receipt) | `fixtures/android-*`, `scripts/lab/build_android_*_apk.py`, tests | Two identical builds; receipts; a reviewed bundle report like [android-acceptance-bundle-feb90b5](android-acceptance-bundle-feb90b5.md) |
| **M6-S3 Driver M6-04 steps** | Add config-listed APK sets to `cmd/android-acceptance`: install, launch, a UI assertion and **durable data** across cold restart and fork for each app, the ARM-only refusal, and the graphics profile (RFB frame interval and node cgroup CPU over a fixed swipe script). Add **concurrent viewer sessions** up to the per-user limit | `internal/androidacceptance`, `cmd/android-acceptance`, the runbook | Fake-backed tests in the style of the existing ones; runbook steps added |
| **M6-S4 Privilege-boundary assertion** | Add observer and driver checks `M6-05.privilege_inside_microvm`: the Android VMM runs under the jailer with its per-VM UID and GID and seccomp mode 2 in its helper cgroup (from `hostruntime.Evidence`); the host has no `dockerd`, `containerd` or Android container process outside a jailed VMM; the container's `Privileged=true` is seen only through the guest. Add a threat-model boundary row for the privileged container (B10 covers only guest ADB) | `scripts/lab/android_acceptance_observer.py` and its test, `internal/androidacceptance`, `docs/security/threat-model.md` | Python and Go tests; a threat-model row marked P (lab pending) |
| **M6-S5 Release-N Android candidate and template** | Extend the release-N tooling with an Android candidate step: `build-android-rootfs.sh` with the release-N guest-agent SHA and the pinned kernel, plus template registration and an artifact-policy step in the install tool. Add pin rows | `scripts/lab/release_n_build.py`, `scripts/lab/release_n_lab02_install*`, the LW1 runbook, pins tests | Plan, dry run and pin tests pass; the mutating steps refuse until their pins PR merges, as G-N1 does |
| **M6-S6 Android host plan and promotion design** | (i) A capacity plan for the owner. Option A: grow lab02 to 8 vCPU, 28 GiB RAM and a ≥ 300 GiB sparse data disk. Option B: a dedicated `lab-android` VM on the parent. Option C: a Hetzner dedicated host. Give the parent's disk arithmetic and the risk of each. (ii) A short design for evidence-bound template promotion, replacing the fixed `runtime_acceptance: "pending"` | `docs/` only | Doc reviewed. It is the input to decision 1 below |

### (c) Blocked work (M6) and what unblocks it

| Blocked item | Unblocked by |
|---|---|
| Managed `cycles: 2` and `cycles: 100`, fork, and representative apps (items 9–11) | **H-AND** (a written run scope naming an Android-capable node; [lab plan](../lab-evidence-plan.md) H-AND). It also needs **a host that meets the contract**, which takes one of: brief **M3** (lab host disk: free or add space with the other tenant's owner, `docs/decisions-brief.md:301`) plus a lab02 resize authorization, which is a D-01 "authorized changes" question; or brief **O3** (rent hardware, `docs/decisions-brief.md:324`; the Hetzner path also needs the token, H-WIT/O2); or an owner approval of a sparse overcommit of the parent (new; modelled on M5-H5) |
| Items 7 and 8 on lab02 | **M5 W6 and the M5-H9 purge** (lab02 ownership). There is no owner decision under the standing delegation, but they share the S0 slot with the LW8 disk half, so the coordinator must order them |
| Viewer acceptance (item 12) | **New owner decision:** accept the signed native RFB viewer in place of scrcpy for M6-02, or require scrcpy. It is not in the decisions brief yet. Recommendation: accept RFB. It is built and reviewed, and adding scrcpy is new work with no product gain shown |
| "Supported sample apps" sign-off | **New, cheap owner confirmation** of the set built in M6-S2. It can be folded into G3 sign-off |
| Milestone close | **G3** (owner sign-off with the tracker template) |

M6 does not depend on D-03, D-04, D-05 or D-06, except that a fork through a
**publication** (rather than a local snapshot) would need H-OBJ/D-05. The
driver uses local snapshots, so it does not.

### (d) Estimate (M6)

- Code slices M6-S1 to M6-S6: about 1–1.5 weeks of parallel agent time,
  including review.
- Lab, once a host exists: candidate build 0.5 day; single-API fixture 1 day;
  `cycles: 2` 1–2 days; `cycles: 100` about 1 day unattended; representative
  apps and profiling 1 day.
- Rework: managed Android has **never run**. Both earlier cold runs failed
  (AND-04: a Docker inspect timeout and the `/dev/root` alias), and the M3 and
  M5 lab windows show that first installed runs find product defects. So plan
  for 2–3 fix-and-rerun loops of about 3–4 days each.
- **Realistic:** if the host decision lands this week and Android runs on its
  own VM in parallel with the M7 windows, M6 gate evidence comes about 5–7
  weeks out, **mid-January 2027**. If Android has to wait for lab02 after LW14
  (install group B in the lab plan), it comes in **February 2027**. The
  tracker's "2–3 weeks" is pure lab-and-fix time after the host exists, and it
  does not count the host lead time.

---

## M7: Multi-tenant beta hardening

Exit gate (`docs/implementation-tracker.md:558`): "multi-day soak without
unexplained leaks/state loss, repeatable disaster recovery, documented supported
capacity and reviewed threat model. Public production readiness requires an
additional assessment of findings; beta completion alone is not authorization to
deploy."

### Clause-by-clause evidence

| Clause | Evidence today | What is missing | Class |
|---|---|---|---|
| **G7.1** Multi-day soak without unexplained leaks or state loss | `cmd/soak-harness` with metric-based leak checks and a capacity and latency report ([soak runbook](../runbooks/soak.md)). Harness defects TST-007, TST-008 and TST-010 are fixed (#589). The qualification-row retention fixes #632, #633 and #639 remove the roughly 9-day node-age limit for release N. Alerts and dashboards exist (#676, #695, #734). OPS-01 (blocker) is open | (a) **No run.** It has been exercised only against fakes. (b) **The harness cannot detect state loss.** Its actions are create, stop_start, delete, snapshot create and delete, checkpoint_cycle and storage_pressure (`internal/soak/runner.go:448-546`). None writes a canary or checks data after stop/start, suspend/resume or a snapshot, and there is no restore action. The gate says "state loss", so the soak needs integrity canaries. (c) There is no combined leak check across several harness processes (`docs/runbooks/lab-load-test.md:38`). (d) Kernel-object leaks (namespaces, TAP devices, cgroups) and orphaned files are left to manual inventories (`docs/runbooks/soak.md:321`). (e) Publication, restore and cold recovery are not in the mix (`:319`), and sessions are modelled as exec, with no stream driver (BRW-24) | CODE (b–e), LAB (a), BLOCKED (a: H-SOAK) |
| **G7.2** Repeatable disaster recovery | `control-plane-recovery` backup, fenced and takeover restore, and a receipt-bound startup gate (#332). Scheduled backup with a restore check, retention, alerts and an off-site hook (#682). Fresh authority on fenced restore (#698), the CA trust set, the SPKI identity check and the version and privilege preflights (#700, #710, #718, #726). A non-superuser restore on lab PG 16 ([report](ops-09-nonsuperuser-restore-2026-11-27.md)). Three local tiny-data drills ([report](m7-disaster-recovery-local-drill-2026-11-17.md)). An [installed drill procedure](../runbooks/control-plane-dr-drill.md) | (a) **No installed drill.** The procedure "has not been run" (`docs/runbooks/control-plane-dr-drill.md:11`); OPS-19 (blocker) is `needs-lab-evidence`. (b) The local drill script was updated for #698 **but not rerun** (M7-01 row, `docs/implementation-tracker.md:551`). Every change from #698 to #726 is shown only by unit and PG tests. (c) Recovery objectives (RPO, RTO, retention) are undecided (OPS-06 high, D-05/D-06). (d) There is no off-site destination (OPS-03). (e) Key custody is undecided (D-04/K2). The drill runbook assumes a bundle and wrapping key "in custody". (f) There is no restore on an actual managed PostgreSQL service | LAB (a, b), BLOCKED (c–f) |
| **G7.3** Documented supported capacity | A load ladder, a measurement list and a "you generate, I confirm" proposal table ([lab load test](../runbooks/lab-load-test.md)). Placement and quota proven on PostgreSQL ([scheduling evidence](../scheduling-capacity-evidence.md)). INS-04 opt-in memory bounds. OPS-02 (blocker) is open | (a) **No measurements**: the LW7 baselines have not run. (b) **No operator page** states a supported capacity: `docs/operator/` has none, and no doc outside the tracker, register and execution order uses the phrase. (c) No D-06 confirmation. (d) The lab plan assigns reference hardware to LW18 (H-HOST). Whether nested lab02 numbers are enough for a *beta* statement has not been decided | LAB (a), CODE (b), BLOCKED (c, d) |
| **G7.4** Reviewed threat model | A [draft threat model](../security/threat-model.md) with a §8 reviewer checklist. A 638-row [findings register](../security/findings-register.md) with 11 proposed beta blockers. An authorization matrix over every project route and 156 node routes, fuzzing (SEC-14 fixed), replay tests (SEC-15 parts 1–4) and host-path inventory guards. SEC-01 (blocker) is open | (a) **No reviewer named.** "Status: DRAFT — requires human security review" (`docs/security/threat-model.md:3`). (b) §8 asks the reviewer to prioritise §5 items 1–6. Items 1, 3 and 4 need lab runs (LW6 and LW10). (c) No boundary row covers the privileged Android container; B10 covers only guest ADB (see G6.4). (d) 49 `accepted-risk-proposed` rows and several [SEC] decisions (N1 egress, SEC-75, SEC-59, SEC-07 Q1/Q2) are inputs the review must confirm | BLOCKED (a: G3), LAB (b), CODE (c and reviewer packet) |

### M7 tasks beyond the four gate clauses

| Task | Remaining | Class |
|---|---|---|
| M7-01 | Installed drill, objectives and custody (above) | LAB, BLOCKED |
| M7-02 | All eight drills are lab-pending (OPS-20 high). Partition, DB outage, rotations and drain are LW10 (H-KEY, H-OBJ, and H-VM2 for the drain). Power loss is LW13 (H-PWR). The **upgrade-with-suspended-checkpoints drill cannot run**: INS-01 U2–U5 are not built and wait on brief #4. BMC fencing and old-boot recovery are open (CKP-05, a conditional blocker) | LAB, BLOCKED, CODE after #4 |
| M7-03 | Open as source work: the SEC-15 remainder (suspend, resume, discovery and probes; and a real reboot, which is LW13), the SEC-82 runtime hostile cases, reused-key probes for keys stored outside `operations`, and the Android requester who lost membership (the one surviving matrix mutant). Decisions: SEC-06/N1, SEC-75, SEC-76/A2, SEC-07 S2 (K2), INS-02 IdP (A1) | CODE, BLOCKED |
| M7-04 | Soak and capacity (above). Alert delivery (O1), installed Prometheus evaluation (LW11), authenticated scraping, and the outbox O3 pruning window (D-06) | CODE, LAB, BLOCKED |
| M7-05 | Release key custody (K1, brief #1), name and licence (G4, brief #9), vulnerability channel (G5, brief #10), source publication, the supported-versions owners, the REL-11 remainder (format-2 default and the bootstrap verifier), and the REL-05 A4+ slices (K7) | BLOCKED, some CODE |
| M7-06 | The owner confirms 11 blockers and their severities, the 49 accepted risks (brief accepted-risk table), the SSH gateway (N5), and CI and branch protection (G1, brief #5; #697 open) | BLOCKED |

The beta blockers outside the four clauses that M7-06 also gates: BRW-16 (LW3),
SEC-02 and SEC-25 (LW6), SEC-03 (D-05, S1), REL-01 (G5), REL-02 (K1) and INS-01
(brief #4, then U2–U5).

### (a) Precise remaining list (M7, gate clauses first)

1. Add state-loss canaries to the soak harness; add a combined leak check and a
   post-soak kernel-object inventory. **CODE**
2. Release N: build, install and passive checks (LW1). It needs a reviewed
   commit and the G-N1 pins PR. **CODE** (pins), then **LAB** (lab02)
3. Capacity baselines: the LW7 load ladder (and the LW4 and LW6 prerequisites
   in plan order). **LAB** (lab02)
4. Write the D-06 capacity and SLO proposal from LW7 and get the owner's
   confirmation. **CODE** (doc), then **BLOCKED** (D-06/H-SOAK)
5. Write a supported-capacity operator page. **CODE** (skeleton now, values
   after 3)
6. Smoke soak (30 min), then the 72 h soak (LW11). **LAB** (lab02), **BLOCKED**
   (H-SOAK)
7. Rerun the local DR drill script on the current base, three runs.
   **LAB** (lab host, owned Docker containers)
8. Installed DR drill: three runs from two entries (LW12 DR half). **LAB**
   (lab02 plus a scratch PostgreSQL), **BLOCKED** (H-KEY/K2; objectives
   D-05/D-06)
9. Name the threat-model reviewer, review against §8, fix the findings, and get
   sign-off. **BLOCKED** (G3)
10. Run the lab items the review depends on: LW6 hostile guest (SEC-25, SEC-02)
    and LW10 rotation (SEC-27). **LAB** (lab02), with LW10 **BLOCKED** on H-KEY
    and H-OBJ
11. M7-02 drills: LW10 and LW13. Upgrade drill after brief #4 and U2–U5.
    **LAB** / **BLOCKED** / **CODE**
12. M7-05 owner acts (K1, G4, G5) and source publication. **BLOCKED**
13. M7-06 beta gate review. **BLOCKED** (owner)

### (b) Work we can start now (M7), in slices for parallel agents

| Slice | Scope | Files | Done when |
|---|---|---|---|
| **M7-S1 Soak state-loss canaries** | At create, write a random marker file with its SHA-256 (through the existing exec API) and keep a RAM canary (tmpfs and a sleeping process) per machine. Verify the disk marker after every stop_start, checkpoint_cycle and restore, and the RAM canary after every checkpoint_cycle. Add an optional `snapshot_restore` action that restores into a new machine and checks the marker. Add a `state_loss` check to the report that fails on any mismatch, with typed categories | `internal/soak/*`, `cmd/soak-harness`, [soak runbook](../runbooks/soak.md) | Fake-backed tests for pass, missing, changed and RAM-lost; report regeneration from recorded files still works |
| **M7-S2 Combined leaks and kernel-object inventory** | Add a `soak-harness combine` that reads N run directories and judges leaks only between the first baseline and the last final sample. Add a read-only post-soak node inventory payload: network namespaces, TAP devices, helper cgroups, jailer directories, and files under runtime, checkpoint and snapshot roots that no CP record owns, compared with a pre-soak inventory | `internal/soak`, `scripts/lab/` (new payload plus tests and pins) | Unit tests; a pinned payload like the M5 read-only payloads |
| **M7-S3 Stream load driver** | Add a WebSocket driver for terminal, desktop and file streams (BRW-24), selectable as `session_kind`, using the existing `internal/userclient` | `internal/soak`, `internal/userclient` | Tests against the existing relay fakes. This is the largest slice and can come last |
| **M7-S4 Supported-capacity page and D-06 proposal generator** | Add `docs/operator/supported-capacity.md` (layout, what each limit means, how it was measured, with values `TBD` until LW7), and a `soak-harness report --capacity-proposal` that fills the [load-test proposal table](../runbooks/lab-load-test.md) from a run directory | `docs/operator/`, `internal/soak/report.go` | Tests on recorded fixtures; the page linked from the operator README |
| **M7-S5 Installed DR drill tooling for release N** | Turn the [installed drill procedure](../runbooks/control-plane-dr-drill.md) into pinned payloads for the release-N install: a scratch-PG provision, a restore into the separate target, timing capture (the RPO and RTO split), the four startup-refusal probes, and cleanup. Split LW12 into **LW12a (DR only, one node)** and **LW12b (CA drill, needs H-VM2)**, so DR does not wait on a second VM | `scripts/lab/`, the runbook, pins | Dry-run and unit tests; mutating steps refuse until pinned |
| **M7-S6 Threat-model refresh and reviewer packet** | Bring the threat model up to date with the base: add the privileged-container boundary row; update the §5 items fixed since its last update (SEC-15 part 4, 27 Nov); map each §8 checklist line to its evidence. Write a self-contained reviewer brief (scope, entry points, the 11 blockers, the [SEC] decisions, the 49 accepted risks) so a reviewer can start on the day G3 names them | `docs/security/` | Docs PR; register citations lint passes (`internal/docscheck`) |
| **M7-S7 M7-03 source remainders** | Parts 5 and up of SEC-15 (suspend, resume, discovery and probe grants across a modelled restart); the SEC-82 runtime hostile cases; reused-key probes for exec, files, previews, keepalive, terminals and reboot retire/collect keys; and a matrix case for an Android requester who lost membership (kills the surviving mutant) | `internal/machines`, `internal/httpapi`, `internal/hostruntime` tests | Mutants killed and recorded; register rows updated |
| **M7-S8 INS-01 decision-free remainders and REL-11** | The U1 `helper_start_writes_state` release test, a tracked per-release `compat.json` declaration, and `--compat` wired into the release build. Let the bootstrap verifier accept signed manifest format 2, so format 2 can become the default later (REL-11) | `internal/release`, `cmd/vmctl`, the bootstrap verifier | Tests; nothing changes the default until reviewed |
| **M7-S9 Soak and lab plan reorder (docs)** | Propose running **LW11 directly after LW7**, with publications left out of the mix. The plan now puts it after LW10, which waits on H-KEY and H-OBJ. Snapshot concurrency is already covered by local snapshots (`internal/soak/runner.go:514-528`). This takes two decisions off the soak's critical path | `docs/lab-evidence-plan.md` (proposal section only) | Coordinator review |

**Lab-host run we can do now (between M5 windows):** rerun
`scripts/lab/control_plane_dr_drill.sh drill` three times on the current base,
in the guarded Docker runner on the lab host (owned PostgreSQL and SeaweedFS
containers only). This is item 7 above, and it re-validates #698–#726 end to
end. The runner rules apply: it is refused while a lab02 proof window runs, and
it needs the disk guard (100 GB free since 27 Nov; brief M3). It credits no row
on its own; it lowers the risk of LW12a.

**lab02 runs with no human input, after W6** (from the lab plan, unchanged):
LW1, LW2, LW3, LW4, LW5, LW6 and LW7, in that order. For the M7 gate, LW1, LW6
and LW7 matter most. LW3 closes BRW-16, a beta blocker.

### (c) Blocked work (M7) and what unblocks it

| Gate item | Decision or resource | Brief or plan ID | Brief's recommendation |
|---|---|---|---|
| 72 h soak (G7.1) | Book the soak window; confirm the concurrency | **H-SOAK** = brief **#7** (D-06, S3, OPS-01) | "You generate, I confirm"; book after M5 W6 |
| Soak with publications (optional) | Object store | **H-OBJ** = brief **#3** (D-05, S1) | MinIO in a VM now |
| Installed DR drill (G7.2) | Key custody for the drill | **H-KEY** = brief **#2** (K2, D-04) | Files on the CP host for beta, with the bundle held off-host |
| DR objectives (G7.2) | RPO, RTO and backup retention | brief **#7** (S3, D-06) and **#3** (D-05) | Coordinator proposes from measurements |
| Off-site backups (OPS-03) | Destination | brief **#3** (S1) / OPS-03 human row | Hetzner Object Storage later |
| CA drill half of LW12 | Second VM node | **H-VM2** (D-01, brief O3) | — |
| Managed-PG restore | An actual managed service | external resource; no brief ID (OPS-19 remainder) | Accept a separate self-hosted PG 16 for beta (proposal; needs owner) |
| Capacity statement (G7.3) | Confirm the values; accept nested-VM numbers for beta or require reference hardware | brief **#7** (D-06); **H-HOST**/O3 (D-01) only if reference hardware is required | Nested numbers, labelled as such (proposal) |
| Threat-model review (G7.4) | Name a reviewer and a date | **G3** = brief **#8** (SEC-01) | One external or second reviewer |
| Inputs the review confirms | Guest egress; SEC-75; SEC-59; accepted risks | brief **#6** (N1), N2, accepted-risk table | Accept for a capped beta |
| Rotation drills (LW10) | Keys and object store | H-KEY, H-OBJ, and H-VM2 for the drain | — |
| Power-loss drill (LW13) | Hypervisor power control | **H-PWR** | — |
| Upgrade drill | Node upgrade policy, then U2–U5 code | brief **#4** (INS-01 Q1–Q3, Q5) | Take the design's proposals |
| Release trust (M7-05) | Release signing-key custody; name and licence; disclosure | brief **#1** (K1), **#9** (G4, D-03), **#10** (G5) | Offline hardware key; `bothy`, Apache-2.0; GitHub private reporting |
| Beta gate (M7-06) | Confirm blockers and accepted risks; CI and protection; SSH gateway | G3, brief **#5** (G1), N5 | — |
| Alert delivery (OPS-04) | Receiver and on-call | **O1** | One receiver; the owner is on call |

### (d) Estimate (M7)

- **Before LW1:** M5 W3‴ to W6 and the M5-H9 purge. History since 21 Nov
  shows about one window in three stopping on a product or tooling defect, so count **1–2 weeks** (to about 7–14 Dec).
- **lab02, gate path, no failures:** LW1 (1 day), LW2–LW7 (6–8 days), smoke
  plus LW11 (3.5 days), LW12a (1–1.5 days). That is about **2.5–3 weeks**
  after W6. With the reorder in M7-S9, LW9 and LW10 come off this path.
- **Rework:** the M3 workflow passed on its ninth rerun, and every first
  installed run so far has found defects. Add **2–4 weeks**.
- **Human review (G3):** this is off the lab path if it is commissioned now. A
  reviewer's lead time plus the review is about 2–4 weeks, and fixes take 1–2
  weeks. It ends on the critical path if it is commissioned after the soak.
- **Realistic, for the four gate clauses:** **early to mid February 2027**,
  provided H-SOAK, H-KEY and G3 are decided in the first week of December and
  M7-S1 merges before LW11. Each week of decision delay moves the date by about
  a week, because the soak and the DR drill sit at the end of a serial lab02
  queue.
- **M7 complete** (all six task rows, including the upgrade drill after brief
  #4 and 2–3 weeks of U2–U5 code, LW10 and LW13, and M7-05 publication): **end
  of February to March 2027**.
- The tracker's "4–6 weeks" assumed two engineers and two dedicated test hosts
  (`docs/implementation-tracker.md:364`). With one nested lab host shared with
  M5 and M6, the lab queue, not the code, sets the date.
- Public production readiness is a separate assessment after the beta gate.
  This audit does not estimate it.

---

## Cross-milestone notes

- **M6 and M7 compete for lab02.** M6 cannot use lab02 as it is sized, and M7
  needs lab02 for about 3–6 weeks. The quickest plan for both is an
  Android-capable VM or host alongside lab02. That is one owner decision (brief
  M3 or O3, plus H-AND), and it is worth taking with H-SOAK and H-KEY this week.
- **Ask for these together:** H-SOAK (#7), H-KEY (#2), G3 (#8), H-AND with the
  Android host choice (M3/O3), and the RFB-viewer confirmation. These five
  answers unblock every gate item above except the upgrade drill (brief #4) and
  the M7-05 release trust (#1, #9, #10).
- New decisions this audit found that are **not in the decisions brief**: the
  viewer (RFB in place of scrcpy), the supported sample-app set, a
  parent-disk overcommit for an Android VM, and whether nested-VM capacity
  numbers are acceptable as the documented beta capacity. Add them to the brief
  when it is next refreshed.
