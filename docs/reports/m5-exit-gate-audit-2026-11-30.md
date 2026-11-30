# M5 exit-gate audit (30 November 2026)

Status: **audit only.** Docs only. No code, pin, payload or runbook changes. No lab02,
lab01 or lab-host access was used, and no evidence `private/` folder was opened. This
page credits no row and changes no milestone estimate. The
[tracker](../implementation-tracker.md) stays the execution record.

Base: `codex/network-retention-integration` at `58c56a62` (#826 merged). Step-5 state, as
the coordinator gave it and the repository shows:
- `REV_S4` is frozen at `1931f0d5`;
- M-C is done ([report](m5-lab02-mc-2026-11-28.md)), and its part L purge is done
  ([report](m5-lab02-purge-l-mc-2026-11-30.md));
- W1‴ passed ([report](m5-lab02-w1ppp-2026-11-27.md));
- W2‴ passed: A4 install, node `e3165992…` Ready at 15:39:45Z. Its report is
  [#827](https://github.com/ccycv/agents-cloud/pull/827), open at the time of this audit;
- W3‴ is running. W4‴, W5‴, W6 and the final M5-H9 purge remain.

## 1. The gate and the invariants

The tracker's exit gate is: "all M5 invariants pass, including sustained-I/O cycles, clear
incompatible restore handling and fenced same-class host recovery. Ambiguous runtime
ownership blocks recovery; database epochs alone are not fencing." The invariants come from
the plan's M5 exit (`firecracker-orchestrator-implementation-plan.md` §16, with §10, §13 and
§17 item 4). This audit numbers them I1–I8.

| # | Invariant or clause | Evidence today | What is missing |
| --- | --- | --- | --- |
| I1 | No state or disk generation mixing | Source matrices: #331 process death (24 SIGKILL cases), the #439 fsync-error and power-loss model ([report](checkpoint-fsync-powerloss-injection-2026-11-18.md)), and the transfer-journal matrices ([report](hostruntime-transfer-journal-faults-2026-11-19.md)). Bounded installed runs: managed checkpoint ([report](m5-managed-checkpoint-2026-11-14.md)), resume-ACK recovery, cold, dead-resume and integrity recovery | Installed fault boundaries under load (K5, K6: CKP-33). Real power loss (LW13). A passing product-path 100-cycle run (CKP-04) |
| I2 | No duplicate active runtimes | pidfd exit proof before the successor launches, and exact-replay resumes (managed checkpoint and dead-resume reports). Step 5 adds a same-boot helper handoff (see §2) | Helper or VMM loss under load (CKP-14, CKP-15). The default-unit contained recovery (CKP-32). Any cross-host case: no cross-host resume exists |
| I3 | No premature memory-file deletion | #439 found and fixed a replay that unlinked `memory.bin` before its collection intent was durable. Typed collection receipts bind the consumer's exit | Installed power loss during collection (LW13). Retention over 100 cycles (CKP-30) |
| I4 | Clear incompatible restore handling | Pre-launch refusal and abort ([report](m5-prelaunch-refusal-2026-11-15.md)); its compatibility change was **synthetic** (a helper-private `/proc/cpuinfo` with changed microcode). Explicit cold boot after refusal (PR116). Same-inode integrity recovery (PR120). Host-stack guard (#664, CKP-22): **source only, no installed drill** | A real stack change on an installed node (the CKP-22 drill). Helper-upgrade compatibility (CKP-09; step 5 covers a marker-only pair). Damage beyond same-inode (CKP-10, CKP-101; the design is Proposed). The upgrade-with-suspended-checkpoints drill, which waits for INS-01 U2–U5 (not built) |
| I5 | Repeated cycles under sustained disk **and** network activity | Nothing passes. Disk runs ended at 29 (stall), at 77 (CKP-30), and at 100/100 writer cycles followed by `Peer did not delete` (CKP-31). The d03d network run failed at resume 13 with an unknown cause (CKP-01). Only the 2-cycle network run passed | The release-N 100-cycle disk run ([LW8 disk half](../runbooks/release-n-linux-100-cycle.md), NOT DRILLED). The network 100-cycle run with deny probes (CKP-34, needs H-WIT). See the note below on CKP-105 |
| I6 | Durable suspend, then fenced recovery on a same-class host (M5-06) | Only the upgrade guards of #368: the installer refuses with checkpoint history, and maintenance blocks draining nodes. **Nothing implements remote-durable checkpoint upload, a cross-host checkpoint resume or a fencing integration, and no design exists.** In source, publications are disk snapshots only (`internal/machines/publication.go:20`: "neither label establishes remote durability"). `internal/resiliencedrill/catalog.go:141`: "No BMC/STONITH fencing integration exists; fencing evidence is operator-supplied" | Everything: a design, an implementation, a qualified compatible second host (D-01, H-HOST) and a lab run (LW18) |
| I7 | Ambiguous runtime ownership blocks recovery | Strong on one host. Marker-only launch ambiguity is held (CKP-25). Dead-resume, cold and contained recovery need same-boot ownership proof. Post-Pause residue is held (CKP-105; W3″ was settled by an abandon teardown, not by recovery). Reboot retirement needs an authenticated boot change | Applies to I6 too: the cross-host recovery admission must refuse on ambiguity. Not designed |
| I8 | Database epochs alone are not fencing | The reboot fence (#381, #395) binds an authenticated boot change, not a database row. Plan §13 says the same | The fencing evidence model for I6 (power-off proof, runtime termination proof, or an infrastructure fence). Not designed |

**CKP-105 bears on I5.** A slow `PUT /snapshot/create` left a guest paused for good
(CKP-105). #784 raised the create bound to 60 s, but the suspend grant still caps the whole
create at 30 s (`internal/machines/checkpoint_delivery.go:181`). After `Pause`, every failure
is still untyped and stuck: recovery is designed in
[#791](../design/checkpoint-post-pause-recovery.md) but not implemented. Sustained I/O makes
the snapshot slower, so an I5 run on a release without #791 can hit the same stop. That
would end the run as an abandon teardown, with no recovery. **Record the snapshot-create time
per cycle in every I5 run.** Before the 100-cycle runs, decide whether the 30 s grant is
enough.

### M5 task rows

| Task | Tracker status | Open part (from its acceptance text) |
| --- | --- | --- |
| M5-01 checkpoint transaction | IN_PROGRESS | Bounded installed acceptance exists. Missing: real power loss and active I/O (I1, I5), plus the post-Pause failure class (CKP-105 follow-up, #791) |
| M5-02 exclusive single-use restore, pinned memory | IN_PROGRESS | "Compatible placement" exists only on one host (I6). Immutable memory lifetime is still a separate gate in the [execution order](../runbooks/milestone-execution-order.md) ("Remaining full-scope gates", M5) |
| M5-03 guest recovery, incompatible or corrupt restore | IN_PROGRESS | I4 gaps; CKP-10, CKP-101, CKP-102 and CKP-103 remainders; CKP-104; reboot-inventory families (CKP-06, CKP-07); multi-generation reboot (Proposed; human security review before steps 3+) |
| M5-04 idle policies and wake | DONE (bounded isolated lab) | Nothing for the gate beyond the broader fault gates |
| M5-05 failure injection at every step under load | IN_PROGRESS | Source matrices exist. Missing: helper and VMM boundaries under load, power loss and fsync errors on a real disk (CKP-03, CKP-33), and CKP-32, CKP-35, CKP-36 |
| M5-06 remote-durable suspend, fenced second-host recovery, upgrade and resize restrictions | IN_PROGRESS | Only the guards of #368. Durable suspend and fenced recovery are unbuilt and undesigned (I6). Package changes outside the installer are covered by #664 in source; its drill is not done |

## 2. What the step-5 track proves, and what it does not

If W3‴–W6 and the purge pass, the track proves on **one installed host, same boot, release
A4 → B4**:
- fresh qualification with provenance;
- a RAM-and-disk checkpoint;
- a claimed, never-launched resume refused by a lab-owned fault, then typed retirement and
  disposal;
- a same-boot helper handoff, then transition admission and launch, with guest continuity
  (boot ID, PID, start ticks, nonce, counter, disk marker);
- a successor suspend and resume;
- typed collection of the old capture, cleanup with every hold released, and teardown
  ([runbook](../runbooks/m5-lab02-installed-transition.md), "What this proves").

For the gate, this is installed evidence for I2 and I3 on the transition path, for I7 (the S3
rule and the F.3 gate), and for the CKP-09 row's "installed transition/compatibility proof".
For CKP-09 it is a part only, because B differs from A only by a marker.

The runbook itself says the track does **not** prove:
- a stale still-valid grant after the transition;
- the transition under disk or network load (I5);
- incompatible restore (I4);
- cross-host durable suspend (I6);
- a helper change that alters behaviour (the rest of CKP-09);
- installer upgrade or replay, or production signing.

It also does not touch:
- the process-death, power-loss and I/O-error matrices on an installed host (M5-05, CKP-03,
  CKP-33);
- any LW window (LW5, LW8, LW13, LW16, LW18);
- reboot survival of checkpoints (CKP-05; lab02 must not reboot before W6);
- damaged-checkpoint classes (CKP-10);
- post-Pause recovery (#791).

A suspend that fails after Pause at W3‴ E.4 or W5‴ K.1 is a stop (S3). It is settled by an
abandon teardown and a reinstall, about 1.5 d more.

## 3. (a) What remains to close M5 after the step-5 track

1. **I6: remote-durable suspend and fenced same-class host recovery (M5-06).** Design,
   implementation, review and a two-host lab run. This is the largest item. The plan has no
   window for it except LW18, which needs H-HOST.
2. **I5: sustained-I/O cycles.** One passing release-N 100-cycle disk run (LW8 disk half:
   CKP-04 part, CKP-30, CKP-31) and one passing network 100-cycle run with deny probes (LW8
   network half: CKP-34; the CKP-01 cause or its recurrence explained). Record the
   snapshot-create time per cycle (CKP-105 above).
3. **M5-05 on an installed host.** The LW5 gates K1–K6 (CKP-32, CKP-35, CKP-36, and the
   CKP-33 part under the writer). The CKP-03 remainder: fsync errors on a real disk (MISSING
   tool) and real power loss with active I/O (LW13, CKP-33 part).
4. **I4: incompatible restore.** The CKP-22 host-stack guard drill on an installed node (a
   real or sanctioned stack change, then refusal, `--disarm`, cold restart). A
   behaviour-changing helper upgrade, the rest of CKP-09. CKP-10 implemented at least for the
   classes the gate needs (decision: which).
5. **Post-Pause recovery (#791 S0–S5)**, or an owner decision that a held,
   operator-abandoned paused guest is acceptable "clear handling" at M5 exit. Without one of
   them, any I5 run can end in a stuck checkpoint.
6. **Reboot.** Either old-boot checkpoint recovery (the multi-generation reboot contract
   steps 3+, after human security review, plus CKP-05) or an owner decision that M5 exit
   needs only a typed refusal across a reboot. §17 item 4 lists "same-host reboot". LW13
   evidence either way.
7. **Open M5 register rows:** CKP-06 and CKP-07 remainders (installed reboot-retirement
   acceptance), CKP-99 (#821 open), CKP-101, CKP-102, the CKP-103 remainder and CKP-104. Each
   is either fixed or accepted by a named human.
8. **Sign-off:** the tracker's milestone sign-off template, an independent evidence review,
   and the M5-01/02/03/05/06 rows moved with cited reports.

## 4. (b) Work that can start now, beside the step-5 windows

lab02 is busy until W6 and the purge, and lab01 must stay off for each window's A.P (M5-H5).
So **no installed-host M5 evidence can be produced in parallel**. What can run now is source
work, design work and container runs on the lab host. Container runs give source-level
evidence only and close no row (lab evidence plan).

**Lab-host rule:** while the gate file reads "closed" (inside a window), do not use the lab
host or the Mac's Colima. Queue runs for the gaps between windows, at most about 4 containers
at once, and keep the A.P free-space arithmetic in mind.

### Code and design slices (no lab, no decision needed to start)

| # | Slice | Closes or unblocks | Notes |
| --- | --- | --- | --- |
| C1 | **M5-06 design: remote-durable checkpoint and fenced same-class recovery.** Upload of immutable artifacts with the manifest published last (plan §10 steps 8–9); a compatibility-class definition for a pool; the fencing evidence model (operator-attested power-off, boot-ID change or termination proof; never a database epoch); cross-host restore admission that refuses on ambiguity; single use and memory pinning on the target; reuse of the M4 publication and object-store path | I6, I7, I8 | Critical path. Ends in human questions (fencing authority, what counts as same-class, D-01). Start this week |
| C2 | #791 **S0** (test-only residue classification) and **S1** (typed suspend failure, migration part 1, no 2 s loop) | I5 risk, CKP-105 follow-up | S0 is test-only. The design marks only S6 as HUMAN; S1 can use its defaults |
| C3 | #791 **S2** (read-only probe) and **S3** (host abort) | Same | Uses the default Q1 (project writer). Q4 and Q6 affect only S5 and S6 |
| C4 | LW5 and CKP-03 tooling the [fault-gate runbook](../runbooks/checkpoint-fault-gates.md) marks MISSING: the `vmctl user exec` adapter for the reviewed I/O writer, a default-unit helper-death injector (K1, K5), a stale still-valid Resume grant injector (K2), a helper-busy injector (K4), and a reviewed device-mapper fsync-error target | M5-05, CKP-32, CKP-33, CKP-35, CKP-36, CKP-03 | Building needs no CF-H1; running K1 and K5 does |
| C5 | Snapshot-create timing in the I5 harness output, and a decision note on the 30 s suspend grant against measured create times | I5, CKP-105 | Small |
| C6 | CKP-22 drill runbook and a pinned read-only observer (sanction, change, refusal, `--disarm`, cold restart) | I4 | Write and review it now. Run it after LW1 |
| C7 | Decision-free slices of the CKP-10 design; the CKP-104 release path; review and merge of #821 (CKP-99) | M5-03 rows | CKP-10 has 8 owner questions, so only the slices that do not depend on them |
| C8 | Multi-generation reboot contract steps 1–2 (before the security-review gate) | Reboot item 6 | Steps 3+ wait for the review |
| C9 | Release N readiness: name the reviewed release-N commit so it contains the slices above that should be in LW evidence (C2–C4 at least), and pre-review the [release-N install](../runbooks/release-n-lab02-install.md) and [100-cycle](../runbooks/release-n-linux-100-cycle.md) runbooks | LW1, LW8 | If #791 misses release N, any I5 stop needs another release |
| C10 | Refresh the [lab evidence plan](../lab-evidence-plan.md): it still names W1″–W5″ and says CKP-02 T3 is not built, while the tracker records T3 in #760. Add an M5-06 row with real work behind it (LW18 alone credits +6) | Planning | Docs only |

### Container runs on the lab host (between windows)

| # | Run | Why |
| --- | --- | --- |
| R1 | The full I/O-error matrix (`io-a` … `io-h`, `io-rest` of `scripts/ci/hostruntime-chunks.sh`) at the integration tip | #669's full 5-hour matrix was never completed, by its author or by the review |
| R2 | All 18 hostruntime groups, plus PostgreSQL integration for `internal/machines` (the checkpoint, transition and fence tests) at the candidate release-N commit | A baseline before release N is frozen |
| R3 | The `internal/checkpoint` power-loss and fsync matrices and the process-death matrix at the tip | Regression check after the post-15-Nov owner-lock (#669) and retention changes |
| R4 | The C2–C4 slices' own matrices and mutants, as each lands | Review evidence |

### Lab runs that do not need lab02

None can run in parallel without a human input:
- **LW16** (lab01) needs H-LAB01, and lab01 must stay off for the A.P of each ‴ window. So it
  cannot overlap them anyway.
- A **lab03** nested VM (H-VM2) could run the LW8 disk half while lab02 is busy, because that
  harness refuses only beside an installation on its own host. This needs H-VM2 and parent
  capacity. The W2‴ A.P margin was 198.56 GiB (#827), so ask now.
- The **Hetzner witness** (H-WIT) is the network half's external endpoint, not a Firecracker
  host. Ask for the token now, so the network half is not delayed after W6.

## 5. (c) Blocked work, and what blocks it

| Work | Blocked on |
| --- | --- |
| Every installed M5 LW window (LW1 → LW5 → LW8 → LW13) | W6 and the M5-H9 purge (lab02 must not reboot before W6); then release N built and installed (LW1) |
| LW5 K1, K5 | CF-H1 (authorize killing the helper with a live VMM), plus C4 tooling |
| LW8 disk half | H-SLOT S0 (approved): it runs after the release-N build and before install A. Or H-VM2 for lab03 |
| LW8 network half (CKP-34, I5) | H-WIT (Hetzner token by secret prompt); LW1–LW5 passed |
| LW13 power loss (CKP-33 part, I1, I3) | H-PWR. Stranded checkpoints stay refused until the multi-generation reboot steps 3+, which need a human security review |
| #791 lab windows (S1–S5 evidence) | Q3 (lab fault method: `io.max` with an `io` delegation override, or a `ckp105fault` build, and whether fault-build evidence counts); S5 and S6 on Q1, Q4, Q6; D5 |
| I6, M5-06 | C1 design and implementation (not started). **H-HOST / D-01**: the owner's 23 Nov answer is "VMs only", and a second VM on the same parent is "a second node, not independent compute". The owner must either rent a host or decide that a nested lab03 with hypervisor power-off as the fence counts as "same-class host" for M5 |
| I4 upgrade drill | INS-01 U2–U5 (not built); the [node service upgrade design](../design/node-service-upgrade.md) is Proposed with 9 human questions |
| CKP-10 full implementation | 8 owner questions (design §6) |
| CKP-103 remainder | Human questions (execution-row retirement, untyped permanent failures, destructive abandon) |
| M5 sign-off | Human evidence and security review |

## 6. (d) Estimate

These are working-time ranges at the observed pace (many agent PRs a day, one review each,
lab windows of 0.5–1 d). They are not commitments.

| Track | Estimate | Main risk |
| --- | --- | --- |
| Step 5: W3‴ → W6 and purge | 1.5–2.5 d (to about 2 Dec) | An S3 stop at E.4 or K.1: +1.5–2 d |
| C2–C4 and C9: post-Pause S0–S3 and LW5 tooling, merged before release N | 1.5–2.5 weeks of source, running now | #791's S3 crash matrix and review rounds |
| Single-host lab evidence: release N, LW1, LW5, LW8 (both halves), LW13 | 2.5–4 weeks after W6 | 0 of 4 product-path 100-cycle runs have passed. Plan one rerun per half (1–2 d each, unattended). H-WIT, CF-H1 and H-PWR must come in time |
| I6, M5-06: design (1–1.5 weeks with human questions), implementation and review (3–5 weeks), two-host lab (1 week after the host exists) | 5–7.5 weeks if C1 starts now | H-HOST or the lab03 redefinition. With neither, I6 cannot close as the plan words it |
| Reboot item and CKP rows (item 6, item 7) | Mostly in parallel with I6 | Security review of the reboot contract steps 3+ |

**Overall:** about **6–9 weeks** to close the M5 gate, so mid-to-late January 2027. That
holds only if the M5-06 design starts this week, the hardware question (H-HOST or the lab03
redefinition) is settled within about 3 weeks, and the 100-cycle runs pass by their second
attempt. Without an answer on the second host, everything except I6 can close in about
**4–5 weeks**, but the gate stays open.

The tracker's ~79% reflects implemented source and scoped evidence. It is not a measure of
gate distance. A step-5 pass adds little to the gate: two of its eight invariants (I2, I3)
gain installed same-boot evidence. I6 has no design and no code yet.

## Sources read

At `58c56a62`:
- the [tracker](../implementation-tracker.md): the M5 rows, the gate, the progress tables and
  the step-5 gap table;
- the [findings register](../security/findings-register.md): CKP-01 to CKP-105;
- the [lab evidence plan](../lab-evidence-plan.md);
- the [execution order](../runbooks/milestone-execution-order.md);
- the [M5 runbook](../runbooks/m5-lab02-installed-transition.md): "What this proves", and the
  REV_S4 section with E.4 S0–S4, D1–D6 and wall time;
- [checkpoint fault gates](../runbooks/checkpoint-fault-gates.md) and the
  [release-N 100-cycle runbook](../runbooks/release-n-linux-100-cycle.md);
- the designs [post-Pause recovery](../design/checkpoint-post-pause-recovery.md) (#791),
  [damaged recovery](../design/checkpoint-damaged-recovery.md),
  [multi-generation reboot](../design/multi-generation-reboot-contract.md) and
  [helper upgrade compatibility](../checkpoint-helper-upgrade-compatibility-design.md);
- the reports [I/O reliability](m5-checkpoint-io-reliability-2026-11-15.md),
  [managed checkpoint](m5-managed-checkpoint-2026-11-14.md),
  [pre-launch refusal](m5-prelaunch-refusal-2026-11-15.md) and
  [fsync/power-loss](checkpoint-fsync-powerloss-injection-2026-11-18.md);
- the [decisions brief](../decisions-brief.md) (M1–M5, O3);
- the plan, §§10, 13, 16 and 17;
- source greps for remote durability, checkpoint upload and fencing in `internal/` and `cmd/`;
- the open PR list, including #827 (W2‴) and #821 (CKP-99).
