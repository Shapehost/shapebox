# M1 exit-gate audit (installation and enrollment), 30 November 2026

Status: **audit only.** This is a read-only document review. Nothing was run on
a lab host, and no `private/` evidence folder was opened. It changes no
tracker row, register row or milestone status, and it signs off nothing. A
named reviewer must check every claim below before any of it is used for an
M1 sign-off.

Base: `codex/network-retention-integration` at `58c56a62` (merge of #826).
Every `path:line` citation is against that commit.

## Summary

- **The literal M1 exit gate is closer than the tracker's ~80% suggests.**
  Every clause has installed-host evidence on at least one release. However,
  the clauses are spread over **four releases**, and no single commit shows all
  of them:
  - restart of both sides with live-machine rediscovery: only on release
    `85718976` (19 Nov);
  - fresh install, Ready and completed-plan replay: shown again on `REV_S3`
    `3cadf7d1` (W2″, 27 Nov);
  - the clean revoked-node stop: shown on `REV_S`, `REV_S2` and `REV_S3`.
- **The tracker's "#472 is source only" item is stale.** On M-A (22 Nov,
  `REV_S`) and M-C r2 (28 Nov, `REV_S3`), the installed agent logged the exact
  #472 line `node revoked by control plane; stopping`. systemd recorded
  `Deactivated successfully` and `NRestarts=0` on both, with no restart loop;
  M-C r2 also recorded `Result=success` (M-A did not print `Result`). The code prints that line only on the exit-77 path
  (`cmd/node-agent/main.go:51-62`, `internal/nodeclient/revocation.go:31-35`).
  No run has directly read `ExecMainStatus=77` or the `revoked.json` marker.
- **By the plan text, INS-01 (upgrade, rollback and uninstall) is not part of
  the M1 exit gate.** The plan's M1 exit line names no upgrade
  (`firecracker-orchestrator-implementation-plan.md:519`), and upgrades are an
  M7 item (`:563`). M1-03 asks only to *document* the upgrade and uninstall
  boundaries, and #354 did that. INS-01 is beta blocker 8 of the register. The
  tracker files it under M1; whether it stays there is the owner's decision
  (D1 below).
- **What remains:**
  - one consolidated M1 acceptance on a single reviewed release. The natural
    vehicle is release N (LW1), plus a short M1 follow-on and the revocation
    at the end of that install;
  - three interpretation decisions;
  - a records clean-up for the stale tracker and register rows;
  - the named review and sign-off.
- **Estimate:** about 2–3 calendar weeks to a narrow-scope sign-off, gated by
  the M5 queue on lab02. If INS-01 stays in M1, add about 5–9 weeks after its
  decisions.

## 1. Sources read

- Tracker:
  - M1 section (`docs/implementation-tracker.md:420-435`);
  - milestone dashboard and estimate rows (`:366-393`);
  - sign-off template (`:739-749`);
  - step-5 narrative (`:498`).
- Plan: §4 (`firecracker-orchestrator-implementation-plan.md:94-132`) and §16
  M1/M7 (`:512-519`, `:561-566`).
- M1 reports: `docs/reports/m1-*` (installer preflight and apply, enrollment,
  rotation, service split, readiness policy, signed releases, Compose, fresh
  runtime install, local account recovery, OIDC).
- Lab02 cycle reports:
  - `m3-lab02-persistent-m1-2026-11-18.md`;
  - `m3-lab02-fresh-install-2026-11-19.md`;
  - `m3-lab02-step3-rerun9-2026-11-19.md`;
  - `m3-lab02-fresh-teardown-2026-11-19.md`.
- M5 lab02 window reports:
  - installs: `m5-lab02-w2-2026-11-21.md`, `-w2p-2026-11-22.md`,
    `-w2pp-2026-11-27.md`;
  - handoff and teardowns: `-w4-2026-11-22.md`, `-ma-2026-11-22.md`,
    `-mb*-2026-11-23.md`, `-node-journal-2026-11-23.md`,
    `-mc-2026-11-28.md`;
  - releases and purge: `-w1ppp-2026-11-27.md`,
    `-purge-l-mc-2026-11-30.md`.
- Register: INS-01 to INS-40 and LAB-22 (`docs/security/findings-register.md`,
  beta blockers `:124-136`).
- Other documents:
  - `docs/design/node-service-upgrade.md` §5–§6;
  - `docs/lab-evidence-plan.md`;
  - `docs/operator/known-gaps.md`;
  - `docs/supported-versions.md`;
  - `docs/runbooks/milestone-execution-order.md`.

## 2. Exit-gate clauses mapped to evidence

The gate is quoted at `docs/implementation-tracker.md:433`. Its source is the
plan's line `:519` plus §4 step 8 (`:118`).

Status key:
- **Shown** means installed-host evidence exists on the named commit.
- **Shown (older)** means the only evidence predates large changes to the
  code path (see §4).
- **Gap** means no installed evidence exists.

| # | Clause | Best evidence | Release (commit) | Status | Caveats |
|---|---|---|---|---|---|
| G1 | Enroll a clean supported host… | **W2″ r3**: fresh install from A3, node `0eabb6ed…` Ready at D.7 `2026-11-27T16:14:37Z`, first challenge accepted 16:14:29Z (`m5-lab02-w2pp-2026-11-27.md:1-10`). Also W2 (21 Nov, `m5-lab02-w2-2026-11-21.md:420`), W2′ (22 Nov, `-w2p-…:485`) and the 19 Nov fresh cycle (`m3-lab02-fresh-install-2026-11-19.md:9-11`) | `REV_S3` `3cadf7d1` (also `REV_S`, `REV_S2`, `85718976`) | Shown | lab02 is a nested Ubuntu 24.04 amd64 VM, made "clean" by typed teardown, not by an OS reinstall. The supported matrix is that nested lab (`docs/supported-versions.md:9-17`) |
| G1′ | …without manual follow-up (configuration) | The node side is product-driven (`service-plan`/`service-apply`). The lab tool (`scripts/lab/m5_lab02_install.py`) still does by hand what the product lacks: the node account (`:1185-1186`), the lab data XFS (`data-fs`), and the CP unit, configuration and start (`cp-prepare`/`cp-start`, `:812-854`). After enrollment, D.7 registers four admin specifications: artifact policy, node capacity, project quota and template (`docs/runbooks/m3-lab02-fresh-cycle.md:981-1003`) | — | **Interpretation gap** | INS-07 (CP unit installed by hand, never started by the product) and `known-gaps.md` Install rows. Whether the admin approvals count as "follow-up configuration" is decision D2 |
| G2 | Rerun the installer without damage | Completed-plan replay `replayed: true`, same MainPIDs, `NRestarts=0`: W2″ D.8 (`-w2pp-…:911-914`), W2′ (`:500`), W2 (`:432`), 19 Nov (`m3-lab02-fresh-install-2026-11-19.md:77-78`), 18 Nov (`m3-lab02-persistent-m1-2026-11-18.md:28-34`) | `REV_S3` and earlier | Shown | Replay is the *same completed plan*. A changed plan or digest is refused by design (`known-gaps.md` "No node-service upgrade"). That refusal is the intended non-damage behaviour, but no lab run has tested it. Adding one cheap negative is suggested (§7 a, R3) |
| G3 | Revoke a node | CP side: 19 Nov `fb235e48…` (`m3-lab02-step3-rerun9-2026-11-19.md:227-229`; `Revoked`, heartbeat frozen for 120 s, no relay); M-A `d4d897ac…`; M-B (dead-node form); M-C r2 `0eabb6ed…` (`m5-lab02-mc-2026-11-28.md:555-559`). Node side, the clean stop (#472): M-A (`m5-lab02-ma-2026-11-22.md:113-121`) and M-C r2 (`m5-lab02-mc-2026-11-28.md:562-568`): the exact `RevokedMessage` line, `Deactivated successfully`, `NRestarts=0` (both), and `Result=success` (M-C r2 only; M-A did not print `Result`) | CP: all four. Clean stop: `REV_S` `188b31a0` and `REV_S3` `3cadf7d1` (both contain #472 `92e441b4`) | **Shown; one residual** | Not directly read: `ExecMainStatus=77` and the `revoked.json` marker. M-A says the evidence is "consistent with exit 77, but [does] not prove it"; M-C's unit was in the collected form. Since `RevokedMessage` is printed only on the 77 path, the remaining doubt is small. A one-line read at the next revocation closes it. A restart of a revoked agent (does the marker make it exit 77 at once?) is not shown |
| G4 | Restart both sides and recover accurate inventory | 19 Nov follow-on B: CP restart, then node-agent restart, with one **live** machine; `rediscovered cp` and `rediscovered node` both pass with `mismatch: []` (`m3-lab02-step3-rerun9-2026-11-19.md:186-198`). 18 Nov: CP plus helper plus agent restart with an **empty** inventory (`m3-lab02-persistent-m1-2026-11-18.md:43-76`). Supporting: W4 (22–23 Nov, `REV_S2`) restarted helper and agent on the same boot (handoff A2→B2), returned Ready, and kept checkpoint `c7fdb796…` `resume_retryable` (`m5-lab02-w4-2026-11-22.md:9`, `:28-33`) | **`85718976` only** for live-machine rediscovery | **Shown (older)** | The helper was not restarted with a live VMM (`skipped_live_vmm`, `rerun9…:196`, `:321-323`). A helper restart ends running microVMs by design (`docs/design/node-service-upgrade.md` §1.4.2), so this sub-case is not expected to pass. Large changes to the agent start and heartbeat path since then (§4) |
| G5 | Never format implicitly | Product source: no formatting or partitioning call in `cmd/` or `internal/`. The only `mkfs` is the lab tool's own explicit `data-fs` step, and the M5 teardown journal reader that mirrors it (`internal/m3teardown/m5_journal.go:47`). Preflight observes storage read-only and needs an existing data mount (`docs/node-installer-preflight.md:3`, `:30`; `docs/node-installer-apply.md:5`) | all | Shown by source audit | No installed negative exists, such as preflight against an unmounted, unformatted or foreign-layout device. The plan's separate "prepare a dedicated data device" operation (`plan:128`) does not exist: the operator prepares storage before install. That is consistent with "never implicit" |
| G6 | Readiness requires all mandatory smoke tests | Positive: W2″ D.7 shows Ready only after the challenged qualification was accepted (`-w2pp-…:7-10`). Negative on an installed host: on `REV_S2`, a failed smoke (`failed_stage=dns-allow`, `success=no error_code=smoke_failed`) left the node `Validating` (`m5-lab02-node-journal-2026-11-23.md:14-15`, `:99`; `m5-lab02-mb-2026-11-23.md:167`). Contract: `m1-node-readiness-policy-2026-11-07.md` (approval, fresh heartbeat, current qualification, generation and storage binding) | `REV_S3` (positive), `REV_S2` (negative) | Shown | The plan's smoke list (`plan:117`) matches the helper smoke (boot, handshake, block I/O, DNS/egress, isolation, cgroup limits, stop and cleanup) per the M1 helper, network and generation reports. A reviewer should confirm the list one item at a time against the `REV_S3` or release-N helper |

## 3. Task criteria (M1-01 to M1-06) mapped to evidence

All six tasks are `IN_PROGRESS` (`docs/implementation-tracker.md:426-431`).

| Task | Criterion | Evidence | Open items (finding) |
|---|---|---|---|
| M1-01 | Modules, configuration validation, migrations, durable operations and outbox, desired/observed state | `m1-operations-2026-11-06.md`, `m1-operation-transitions-2026-11-06.md`; migrations applied by `vmctl bootstrap` on every installed CP (through 0068 on `REV_S3`/`REV_S4`; the base tip has 0085) | No M1-specific gap found. The tracker's 7 Nov paragraph (`:849`) is stale. OPS-12 (outbox retention) is M7 |
| M1-02 | Bootstrap, authentication and recovery, OIDC, project authorization, role model, secrets | `m1-browser-bootstrap-auth-2026-11-06.md`, `m1-local-account-recovery-2026-11-14.md`, `m1-oidc-2026-11-14.md`; bootstrap and login on every lab install | Organizational IdP deployment and account management (INS-02 high, INS-05 high, D-04; INS-13 medium). Not in the exit-gate text |
| M1-03 | Signed packaging, checksums, systemd/container install, Compose, embedded dashboard, upgrade and uninstall boundaries **documented** | `m1-signed-release-archives-2026-11-14.md`; signed lab releases A–A4/B–B4 verified on lab02 (W1–W1‴); `m1-control-plane-compose-2026-11-14.md` (ARM64); boundaries documented (#354, `docs/operator/upgrade.md`, `uninstall.md`) | INS-07 (CP unit and accounts installed by hand); INS-12 (native amd64 container runtime unqualified); no production key (REL-02). The *documentation* half of upgrade and uninstall is done; the *implementation* is INS-01 (§5) |
| M1-04 | Preflight, plan and apply, journaled and idempotent; preserve unrelated configuration; explicit device preparation only; NeedsReboot | `m1-installer-preflight-2026-11-06.md`, `m1-installer-apply-2026-11-06.md`, `m1-service-split-2026-11-07.md`; replay on every lab install; preflight refused on `reboot-required` (`network-4b53-preflight-2026-11-17.md`, `lab02-reboot-149-2026-11-17.md`); parent comparisons equal across the M5 windows | INS-09 (cross-boot forwarding residue; medium). No installed refusal of an unknown storage layout (G5). The parent-delta attribution caveat (`m3-lab02-fresh-install-2026-11-19.md:22-31`) still needs a reviewer verdict |
| M1-05 | One-use pool-scoped enrollment, pinned CA, outbound mTLS, rotation and revocation, constrained socket | `m1-node-enrollment-2026-11-06.md`, `m1-node-certificate-rotation-2026-11-06.md`, `m1-local-helper-2026-11-06.md`; installed hourly renewal across many hours (`m3-lab02-persistent-m1-2026-11-18.md:148-151`; on W2″ the certificate was still renewing at M-C, expiry `09:02:36Z` on 28 Nov, `m5-lab02-mc-2026-11-28.md:553`); clean revoked stop (G3) | Residual G3 read; the restart-after-revoke case. OPS-36 (one-year node CA cliff, high; no CA rotation; interim runbook not drilled) is in the lab plan's M1 path (LW12) but not in the exit-gate text (decision D3). LAB-22 still reads `needs-lab-evidence` despite the renewal evidence above |
| M1-06 | State, inventory, heartbeats, capabilities, journal rediscovery, host overview UI, isolated readiness smoke | G4, G6; `m1-node-overview-2026-11-06.md` (browser, test VM) | Host overview UI not re-checked on an installed release. Live-machine rediscovery only on `85718976` (G4). INS-40 (dead VMM reported as running; medium, partial) affects "accurate inventory" after a VMM death, a case outside the gate's restart scenario |

## 4. Evidence that later merges may have invalidated

Changes since each evidence release, in the M1 code paths (`cmd/node-agent`,
`internal/nodeclient`, `internal/enrollment`, `internal/serviceinstall`,
`internal/installer`, `cmd/control-plane`, `migrations`):

| Range | Diff | Notable M1-path changes |
|---|---|---|
| `85718976`..`3cadf7d1` (19 → 23 Nov) | 57 files, +5371/−52; 1 migration | #472 revoked exit; #596 recovery-required qualification refusals made non-fatal (the agent keeps running while deferred) |
| `3cadf7d1`..`58c56a62` (`REV_S3` → base tip) | 233 files, +29862/−591; 17 migrations | #620/#625/#645 qualification fixes; #646 expired-certificate ticket cancel (0073); #657 renewal allow-probe retry; #700/#725 CA trust set and rotation state; #701 helper memory bound; #751 REL-05 security floor raised **at agent start and every heartbeat**, and at CP start (0083); SEC-07 audit; CKP-02 T0–T3 teardown; CKP-06 reboot fences (0084, 0085) |
| `3cadf7d1`..`1931f0d5` (`REV_S4`) | 0 files in these paths | `REV_S4` changes only `internal/vmm/firecracker/` |

Consequences:

1. **G4 (restart and rediscover) on `85718976` is the most exposed clause.**
   Agent start, heartbeat and CP start have all changed since then (#596,
   #751, migrations 0068–0085). It should be re-shown on the release being
   signed off.
2. **G1, G2, G3 and G6 on `REV_S3` stay valid for `REV_S3` and `REV_S4`.**
   They are byte-identical in the M1 paths. They do not carry over to release
   N (the base tip or later) without a rerun. In practice every fresh install
   re-shows G1, G2 and G6.
3. **Signing off on `REV_S3`/`REV_S4` would sign off an already superseded
   product**, because 17 migrations and the security floor have landed since.
   Signing off on release N needs the whole gate re-shown on N. §7 (a) chooses
   N.

## 5. Is INS-01 part of M1's exit gate?

**No, by the plan text. It is a beta blocker that the tracker currently files
under M1.**

- The plan's M1 exit line is "enroll a clean supported host without manual
  follow-up configuration; repeat the installer without damaging it; revoke a
  node; restart both sides and recover inventory accurately. Formatting a disk
  is never implicit." (`firecracker-orchestrator-implementation-plan.md:519`).
  It names no upgrade, rollback or uninstall.
- The plan places upgrades in **M7**: "Restore drills, host power-loss tests,
  network partitions, cert/key rotation and upgrades." (`:563`). See also the
  validation matrix, "host upgrade with suspended VMs" (`:584`).
- M1's deliverable list (`:514-517`) has "signed packaging" and "host
  installer preflight/plan/apply". The tracker's M1-03 adds "document
  upgrades/uninstall boundaries" (`docs/implementation-tracker.md:428`), and
  #354 delivered that documentation (`docs/operator/upgrade.md`,
  `uninstall.md`).
- The register states the blocker in beta terms: "Without an upgrade path,
  security fixes cannot be delivered to beta hosts" (beta blocker 8,
  `docs/security/findings-register.md:134`). The beta list is "ordered by the
  M7 exit gate first" (`:120-121`).
- The lab evidence plan also keeps it off the M1 lab path: "The upgrade,
  rollback and uninstall path (INS-01) is source work first"
  (`docs/lab-evidence-plan.md:195-196`). The M7 path waits for its drill
  (`:207-208`).
- Against: the M1 estimate row lists INS-01 as M1 remaining work
  (`docs/implementation-tracker.md:386`). The milestone execution order's
  "M1–M2" row asks for "complete installer…evidence"
  (`docs/runbooks/milestone-execution-order.md:289`), which could be read
  broadly. One plan sentence ties installation to upgrade: "Jailer, seccomp
  and cgroups active and verified after every provisioning/upgrade test"
  (`plan:445`). That is an M7/§14 requirement, not an M1 exit line.

Recommendation: keep INS-01 as beta blocker 8 under M7 (M7-02/M7-05). Take it
off the M1 remaining list and record M1-03's documentation half as met. This
is the owner's call (D1). If INS-01 stays in M1, M1 cannot close before U2–U4
are built and drilled, and that needs Q1–Q3 and Q5 first, plus K1 (key
custody) for production.

## 6. Stale records found (for the records clean-up, not changed here)

| Record | Says | Evidence says |
|---|---|---|
| Tracker M1-05 row (`:430`), M1 estimate row (`:386`), M1 lab note (`:435`) | #472 clean stop "source only; lab confirmation on the next install" | Seen on M-A (`REV_S`) and M-C r2 (`REV_S3`); only the direct exit-status and marker read is missing |
| INS-17 (`findings-register.md:671`) | `needs-lab-evidence`: rediscovery and revocation "not yet shown on installed host" | Both shown 19 Nov (`rerun9…:186-229`); the clean stop shown 22 and 28 Nov |
| LAB-22 (`findings-register.md:1090`) | One-hour renewal "not observed" | Observed 18 Nov (`m3-lab02-persistent-m1-2026-11-18.md:148-151`), and implied by W2″ running for about 16 h before M-C |
| `docs/lab-evidence-plan.md:108`, `:195-196` | LW14 is "blocked on CKP-02 T3 source", "T3 is not built" | T3 merged in #760 (`df054bf7`, 27 Nov); not drilled (`ckp-02-teardown-apply-t3-2026-11-27.md`) |
| Tracker `:849` | 7 Nov list of M1-06 gaps | Superseded by the later readiness, recovery and retention work |

One new observation, not yet in the register (low): after the 28 Nov lab-host
hard reset, the CP's first start failed with `database initialization failed`
and succeeded on systemd's restart 11 s later (`m5-lab02-mc-2026-11-28.md:918`,
`:956`). The shipped unit orders only after `network-online.target`
(`packaging/systemd/agents-cloud-control-plane.service`), so a co-located
PostgreSQL can lose the race. `Restart=on-failure` recovers it. The node
units of that install were `disabled` by its `enable_service: false` choice,
so the reset gives no node-side reboot-recovery evidence.

## 7. Deliverables

### (a) What remains to close M1

**Evidence gaps and the runs to close them.** All runs are on lab02, release N
(LW1), install A. Release N must be one reviewed integration commit, built
twice, signed with the `disposable-lab` key, and include #472, #596 and #751.

| ID | Gap | Run | When |
|---|---|---|---|
| R1 | G1, G2, G6 on the sign-off commit | LW1 D–E as written (fresh install, Ready after challenge, completed-plan replay) | LW1; nothing extra |
| R2 | G4 on a current release (the 19 Nov evidence is on `85718976`) | M1 follow-on B on install A: create one machine, wait for `running`, restart the CP, check `rediscovered cp`, restart the node agent, check `rediscovered node`, delete, settle. Reuse the 19 Nov `m1_live.py` and `m1-restart-*.sh` pattern with release-N pins. Optionally also restart the helper with **no** live VMM, plus helper and agent together, and check the generation, re-qualification and Ready return | right after LW1, before LW2 changes the install; about 1–2 h |
| R3 | G2 negative (optional but cheap) | Send `service-apply` once with a *different* plan digest and expect a refusal with nothing changed. Optionally run preflight against an unmounted or foreign device and expect a refusal with no format (G5 negative) | with R2; under 1 h |
| R4 | G3 residual on N | At the end of install A (LW14, or a dedicated M1-C step if install A ends earlier): revoke once, then read `systemctl show -p ExecMainStatus,ExecMainCode,Result,NRestarts` **before** systemd collects it, read `revoked.json` (existence, owner, mode and node ID only, no secret content), and do one `systemctl start` to show an immediate exit 77 with no loop | ends install A; 30 min within the teardown window |
| R5 | M1-06 UI | Run the 6 Nov node-overview browser checks once against install A (inventory, ticket, revoke control, viewer denial) | with R2; about 1 h |

**Records clean-up (docs only, no lab):** §6 rows: tracker M1-05 and `:435`;
INS-17 to `fixed`, subject to review; LAB-22; the lab plan's LW14 dependency;
and the INS-01 scope per D1.

**Open findings that bear on the M1 gate, and their proposed handling:**

| Finding | Severity | Bearing | Proposed handling |
|---|---|---|---|
| INS-07 CP unit and accounts installed by hand | medium | G1′ "without manual follow-up" | Under D2 (a): accepted-scope note. Under D2 (b): build a CP install step in the product (a new slice) |
| INS-17 | high | G3/G4 | Close after the R2 and R4 review (stale today) |
| INS-01 | blocker | none for the gate, by the plan (§5) | Move to M7 (D1) |
| OPS-36 node CA cliff | high | M1-05 "rotation", not the gate | D3: M7 (proposed) or M1 |
| INS-12 native amd64 container runtime | medium | M1-03 container install | Mark the container path dev-only for M1, or qualify it |
| INS-02, INS-05, INS-13 | high/high/medium | M1-02 | Outside the gate text; D-04 |
| INS-09, INS-40 | medium | reboot residue; dead-VMM inventory | Outside the gate scenario; M2/M7 |
| CP unit ordering (§6 observation) | low | G4 under a host reboot | File as a register row; add `After=`/`Wants=` guidance or a drop-in for co-located PostgreSQL |

**Not M1 (do not let these hold M1):** INS-01 U2–U7, the CP upgrade,
uninstall, two-host work (D-01), power loss (LW13), the CA replacement drill
(LW12, unless D3 says otherwise).

### (b) Draft M1 sign-off (template at `docs/implementation-tracker.md:739-747`)

```text
Milestone: M1 — Installable control plane and host enrollment
Named reviewer: <OWNER TO NAME>  (independent of the lab delegate that ran R1–R5)

Exact commit(s), report and compatibility fingerprint:
  - Release N: <commit> (reviewed integration commit; built twice, identical;
    signed disposable-lab key; manifest sha256 <…>; compat.json <…>)
  - Install A on lab02: boot <uuid>, DB <name>, node <id>, helper <sha256>
  - Reports: LW1 report <#PR>, M1 follow-on report (R2/R3/R5) <#PR>,
    revocation/teardown report (R4) <#PR>, this audit (m1-exit-gate-audit-2026-11-30)
  - Supporting earlier evidence (not the sign-off commit): 85718976 (19 Nov B/C),
    REV_S/REV_S2/REV_S3 (W2, W2′, W2″, W4, M-A, M-B, M-C)

Required tasks and exit assertions verified:
  G1  clean supported host enrolled, Ready ............ <D.7 time, challenge id>
  G1′ no manual follow-up (scope per decision D2) ....... <list of operator steps, each classified>
  G2  installer rerun without damage .................... <replayed:true, PIDs, NRestarts=0; R3 refusal>
  G3  node revoked; clean stop .......................... <CP Revoked; ExecMainStatus=77; revoked.json; no restart>
  G4  restart both sides; inventory accurate ............ <rediscovered cp / node, mismatch: []>
  G5  never format implicitly ........................... <source audit + R3 preflight negative>
  G6  Ready only after all mandatory smoke tests ........ <qualification receipt; smoke list per item>
  M1-01..06 criteria: <met / met-with-scope-note per §3 of the audit>

Commands/run IDs and observed results:
  <payload hashes, composed hashes, output hashes, gate open/close times, parent compare>

Open findings, severity, owner and disposition:
  INS-17 high — <fixed by R2/R4 | reviewer>
  INS-07 medium — <accepted scope note per D2 | owner>
  INS-01 blocker — moved to M7 / beta blocker 8 per D1 (not an M1 exit item)
  OPS-36 high — <M7 per D3>
  INS-12 medium — <container path dev-only for M1>
  INS-02/05/13 — M1-02 org-IdP deployment outside the M1 gate; D-04
  CP unit ordering (low, new) — <register id>

Decision: pass / fail / revise scope — <rationale>
Next authorized scope and re-estimate: <M1 → 100% (gate) or the residual list>;
  overall average recomputed per the tracker update rule.
```

### (c) Estimate

- **Agent and doc work, about 1–1.5 working days:** the §6 records clean-up,
  the M1 follow-on payloads (R2, R3, R4, R5 adapted from the 19 Nov payloads,
  with pins PRs), and the sign-off draft filled in.
- **Lab time on lab02, about 3–4 h on top of LW1:** R2, R3 and R5, plus about
  30 min inside the final teardown for R4. LW1 itself is 5–7 h
  (`docs/lab-evidence-plan.md:95`).
- **Queue:** LW1 can start only after the M5 sequence ends (W2‴–W5‴, W6, then
  the M5-H9 purge) and release N is reviewed and pinned. W1‴ passed on 30 Nov,
  and the `REV_S4` time bound is `d7_plus_9d` once W2‴ runs. Judging by the
  stop rate of past windows, that is about 1–2 weeks. (Since this audit's
  base, W2‴ passed on 30 Nov, node `e3165992…` Ready at 15:39:45Z, so
  `d7_plus_9d` is `2026-12-09T15:39:45Z`: `m5-lab02-w2ppp-2026-11-30.md`,
  #827.)
- **Revocation timing:** if R4 waits for LW14 (after LW2–LW13), M1 closes only
  at the end of install A, weeks later. To close sooner, either accept M-C
  (`REV_S3`) as the G3 evidence with the residual noted, or spend a separate
  short install/teardown cycle (about 1 lab day plus purge) for M1 alone
  (D4).
- **Calendar to a narrow-scope M1 sign-off:** about 2–3 weeks, about 1 week of
  it after LW1 starts. Review and sign-off take 0.5–1 day of human time.
- **If INS-01 stays in M1:** add the U2 (CP authorization), U3 (plan, apply,
  recover and lab drill) and U4 (operator procedure) slices after decisions
  Q1–Q3 and Q5. The design's lab drill alone needs its own fresh install
  after M5 W6 (`docs/design/node-service-upgrade.md:1042-1069`). CP upgrade
  and rollback and product uninstall have no design yet. Realistically 5–9
  more weeks, and a production-supported upgrade also waits on K1 (key
  custody).
- **Percentage:** under the narrow scope, M1 is nearer 90% than 80% (all six
  clauses shown somewhere; one consolidated run and one review left).
  Re-estimate only after the reviewer accepts §2.

### (d) Decisions needed from the user

| ID | Decision | Options | Recommendation |
|---|---|---|---|
| **D1** | Is INS-01 (upgrade, rollback, uninstall) in M1's exit gate? | (a) No: M7 and beta blocker 8; M1-03 is met by the documented boundaries. (b) Yes: M1 waits for U2–U4 | (a), per plan `:519` and `:563` (§5) |
| **D2** | What does "without manual follow-up configuration" allow? | (a) Pre-install host preparation (data XFS, node account) and the admin trust approvals (artifact policy, capacity, target, template) are allowed. Only steps *after* the installer that repair or edit generated configuration fail the clause. The CP unit install stays a documented manual step (INS-07, scope note). (b) Strict: the CP install, the accounts and the approvals must be product commands, which means new installer slices | (a) for M1, with INS-07 kept open for M7. Approvals are a deliberate trust gate (`m1-node-readiness-policy-2026-11-07.md`) |
| **D3** | Is a node CA replacement or rotation drill (OPS-36, LW12) required for M1? | (a) No: M7 "cert/key rotation". (b) Yes: as the lab plan's M1 path implies (`lab-evidence-plan.md:195`) | (a). Keep OPS-36 high in the beta list |
| **D4** | Which revocation evidence does the sign-off use? | (a) Revoke on release N at the end of install A (LW14), so M1 closes late. (b) Accept M-C r2 (`REV_S3`) plus the code argument for the exit-77 residual, and re-check on N later. (c) A dedicated short M1 install/teardown on N | (b) if the reviewer accepts mixed commits for G3 only. Otherwise (c) |
| **D5** | Is lab02 (a nested Ubuntu 24.04 VM, cleaned by typed teardown) a "clean supported host"? | (a) Yes, for M1. (b) Needs an OS-fresh host (lab03, or the D-01 Hetzner host) | (a). Two dedicated hosts are M0's and M2's gate |
| **D6** | Should the helper restart with a live VMM be part of G4? | (a) No: by design, a helper restart ends microVMs. G4 uses CP and agent restarts plus a helper restart on a drained node. (b) Yes | (a) |
| **D7** | Who is the named M1 reviewer? | — | An independent reviewer, not the lab delegate |
| **INS-01 design (only if D1 = b, or when M7 work starts)** | `docs/design/node-service-upgrade.md` §6: Q1 CP-signed authorization for classes (ii)–(iv) and its binding rules; Q2 automatic rollback only before admission reopens, and whether the CP enforces a floor; Q3 never restart running machines; Q3b stopped machines across a helper or boot change (U6/U6′); Q4 carrying suspended machines (class iii, proposed not in beta); Q5 N/N−1 skew window and its length; Q6 template and policy succession; Q7 signing-key custody (REL-02, D-03, D-04) and release-key rotation; Q8 a lab02 reboot window for the U5 kernel drill; Q9 retention of old releases, and a prune command | The decisions brief's "cheap" bundle U1 (Q1, Q2, Q3, Q5: take the design's proposals) unblocks U2–U3 with test keys. K1 (Q7) is the costly one (`docs/decisions-brief.md:67-70`) |

## 8. Limits of this audit

- Read-only. No lab host, `private/` folder or secret was opened. Lab facts
  come from the reports as written, and the runs themselves were not checked.
- The change counts in §4 are `git diff --shortstat` over the named
  directories. They show where to look, not whether behaviour changed.
- The mapping of smoke items to the plan's list (G6) was not re-derived from
  the `REV_S3` helper source.
- Nothing in the tracker or the register is changed by this document.
