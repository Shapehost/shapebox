# M3 exit-gate audit: evidence map, gaps and draft sign-off

30 November 2026. This is a read-only audit of `origin/codex/network-retention-integration`
at `58c56a62` (PR #826 merged). There was no lab access, nothing was run and no
private evidence folder was opened. This is not a sign-off and not a security
review. It changes no task status in the
[tracker](../implementation-tracker.md) and no row in the
[findings register](../security/findings-register.md).

## Summary

- **The exit gate's clauses are evidenced once, at release `85718976`.** That is
  [rerun 9](m3-lab02-step3-rerun9-2026-11-19.md): run
  `f97f74f545cf6c09a120627e53f0be1c` on 19 Nov, with checks `initial` 16/16,
  `cold_restart` 17/17 and `deleted` 3/3. Only the human-review and sign-off
  steps are missing for that narrow claim.
- **Under the tracker's own rule, M3 cannot close yet.** The rule says
  "Milestone completion requires every required task, the exit gate and review
  of the evidence" (`docs/implementation-tracker.md:341`). All five tasks,
  M3-01 to M3-05, are `IN_PROGRESS`. Their remaining criteria need the release-N
  lab windows LW1–LW3. M3-04 also needs a separate registrable preview domain
  (LW17, which waits on H-DNS), unless a human revises the scope.
- **The evidence is older than the source it would sign.** After `85718976`, at
  least 14 merged PRs changed code on the paths that rerun 9 exercised (desktop,
  terminal, file stream, tickets, relay) or on the preview path. Rerun 9 proves
  the 19 Nov release, not the current integration head. Any release built from
  the current head needs its own W1 run.
- **The register is out of date for M3.** BRW-17, BRW-16, INS-17 and LAB-21, and
  beta-blocker row 2, cite only the earlier lab02 runs; none of them cites
  rerun 9 or #469. Row 2 still says "Both installed M3 workflow runs on lab02
  failed" (`docs/security/findings-register.md:128`).

## Sources read

- Tracker: the dashboard M3 row (`:371`), the progress row (`:388`), the tracking
  rules (`:341`), the M3 task table and exit gate (`:459-467`) and the sign-off
  template (`:739-749`).
- Plan §16, Milestone 3 (`firecracker-orchestrator-implementation-plan.md:529-535`).
- Runbooks:
  - [execution order](../runbooks/milestone-execution-order.md) (step 3 and the
    remaining gates at `:290`);
  - [fresh cycle](../runbooks/m3-lab02-fresh-cycle.md);
  - [installed fault matrix](../runbooks/m3-installed-fault-matrix.md);
  - [lab evidence plan](../lab-evidence-plan.md).
- Reports:
  - [fresh release](m3-lab02-fresh-release-2026-11-19.md),
    [fresh install](m3-lab02-fresh-install-2026-11-19.md),
    [rerun 9](m3-lab02-step3-rerun9-2026-11-19.md) and the
    [rerun 8 diagnosis](m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md);
  - the 13–14 Nov M3 slice reports cited below;
  - [local paired snapshots](m4-local-paired-snapshots-2026-11-13.md).
- PR #469's body and coordinator review comment.
- `scripts/lab/persistent_workflow_browser.mjs` and
  `scripts/lab/persistent_user_workflow.py`, for what each check asserts.
- `git log`/`git diff 85718976..58c56a62` on the M3 runtime paths.

## Rerun 9's runtime identity

These are the values the sign-off template's "exact commit and fingerprint"
line needs:

| Item | Value | Source |
|---|---|---|
| Release | `v0.0.0-lab+m3.85718976`, `source_commit` `857189761865eae23ecc9a50c13922cac2c59feb`; archive `dd4c5b2a…`, manifest `a1a07484…`, signature `cad4b915…`; disposable lab test key `550783d8…` | [release report, C.1](m3-lab02-fresh-release-2026-11-19.md) |
| Desktop candidate | `candidate-tdhzf2wX`, guest agent `656c6a33…`, `CANDIDATE_OK` | same report, C.4 |
| Installation | policy `efe4472c09d115782541baedc70976e4` (helper `5081e3da`, Firecracker `9b15fcdc`, jailer `86314fcb`, kernel `e20e46d0`, root `8ea4af04`, data `543a7a2d`); template `c636c426…`; node `fb235e48…` | [fresh install, rows 15–16](m3-lab02-fresh-install-2026-11-19.md) |
| Harness checkout | integration `e38e5bd0`; runner `cdfef15d…`, vmctl `63b8f17b…`, executor `88d9aa3e…`; 50 pins matched | [rerun 9, Source](m3-lab02-step3-rerun9-2026-11-19.md#source-checkout-and-pins) |
| Compatibility fingerprint | **None.** `compat.json` (INS-01 U1, #684; REL-05 A1 in #751 added record version 2) postdates `85718976`. The policy digest above is the nearest runtime fingerprint | — |
| Review | PR #469 merged after a coordinator (agent) comment that accepted finding 1. Codex review found nothing. **No named human review** | PR #469 conversation |

## Exit-gate clause map

The gate reads: "a user creates a machine, installs software, uses a desktop,
reconnects and retains expected files after stop/start. Another project's user
cannot attach or reuse a session ticket. No live disk consistency claims yet."
The plan's text adds "disconnects/reconnects".

| Clause | Evidence (rerun 9 unless stated) | Verdict |
|---|---|---|
| Creates a machine | Machine `9b5e5415…` created 12:33:11; `runtime_start` 12:34:23 | Evidenced at `85718976` |
| Installs software | `hello` `2.10-3build1` was not installed before the run. A detached `systemd-run` job installed it (exit 0, `install ok installed`). The browser check `package_version_visible` passed in `initial` and in `cold_restart` | Evidenced at `85718976` |
| Uses a desktop | `desktop_rendered`, `control_input`, `firefox_launched`, `renewed_over_40_seconds`, and `viewer_rendered` plus `viewer_input_refused` (view-only mode). All passed in both phases, and every attach succeeded at attempt 1 | Evidenced at `85718976` |
| Disconnects/reconnects | `disconnect_closed` in both phases; `reconnected_stream_active` in `initial` only (`persistent_workflow_browser.mjs:14`, `:460`); a fresh-ticket reattach after the cold restart. **Not exercised:** the 60 s idle gap (rerun 9 finding 5), a browser-tunnel drop (fault-matrix N2) and a reconnect across a node-certificate rotation (the run was slotted to avoid one) | Evidenced, narrow scope |
| Retains expected files after stop/start | A 64 KiB `/data/workflow-<run>` marker and file `dfe30136…`, checked by CLI and browser (`data_marker_visible`, `file_upload_download_hash`) after a cold stop/start to generation 2 with a changed boot ID (`persistent_user_workflow.py:371-389`) | Evidenced at `85718976` |
| Another project's user cannot attach | The foreign account's `machines` call was refused (exit 1). Desktop `GET` returned 403, and the desktop WebSocket upgrade with the foreign cookie returned 403 (`cross_project_attach_denied`, `persistent_workflow_browser.mjs:476`). **Desktop route class only:** terminal, file-stream, exec and preview attach across projects have source and PostgreSQL tests only (`internal/machines/ticket_adversarial_integration_test.go:203`) | Evidenced for desktop; the other route classes are source-only (fault-matrix A1) |
| …or reuse a session ticket | The foreign account presented the operator's live desktop ticket; the stream was not admitted (`cross_project_ticket_denied`, `:477`). Same-user one-use replay and cross-kind refusal are tested in source only (`TestTicketCrossProjectScopeNeverConsumes`, `TestTicketKindsAreDomainSeparated`). Expiry (fault-matrix T1) has no driver | Evidenced for desktop tickets |
| No live disk consistency claims | Snapshot creation requires desired and observed `stopped` (`internal/machines/snapshot.go:207`) and a non-forced `guest_shutdown_observed` proof with valid root and data filesystems (`:147`). The reports state that "filesystem clean-state evidence does not establish application transaction consistency" ([m4-local-paired-snapshots](m4-local-paired-snapshots-2026-11-13.md)) | Satisfied in source and docs. Needs only a reviewer's confirmation that no UI or docs text claims more |

**Staleness.** Every row above is evidence about `85718976`. These merged
changes touch the same paths:

| Path | PRs merged after `85718976` | Effect on the rerun-9 evidence |
|---|---|---|
| Relay call bound and typed closes | #473 (`node_relay_timeout`, 4504 `node_timeout`, transient retries in the desktop, terminal and file-stream UI and handlers) | Changes the open/renew failure paths the workflow drives |
| Create authorization ordering | #622, SEC-58 (`machineInProject` before the idempotency record in `CreateDesktop`, `CreateTerminal` and file/preview creation) | Changes the cross-project refusal path |
| Ticket consumption | #715, SEC-07 S1 (`consumeTerminalTicket` now commits through `audit.RecordAndCommit`, `internal/machines/terminal_ticket.go:213-215`; preview session audit) | An audit-write failure now fails the attach |
| Guest desktop bridge | #761, BRW-34 (the epoch changes on every recreation) | Guest-side code: needs a new desktop candidate |
| Parser hardening | #660 and #728, SEC-14 (fuzzed decoders in the desktop, file-stream, preview and terminal relays and in `terminalDecode`) | Low risk, but on the path |
| Preview | #631/#634 (SEC-10/SEC-60), #703 (SEC-08, SEC-71–73), #708/#712 (SEC-74), #728 (SEC-77/78) | Preview never ran on lab02, and its last integrated run is the 14 Nov `service-split-21bf958c9fd1` at `3c6c24bb` |
| Auth | #711 (INS-02 MFA/disable), #750 and #811 (SEC-07 producers) | Session and login paths |

Rerun 9 also passed only once, after eight failed or unstarted attempts. The
rerun-8 `terminal_persistence` failure has no established root cause (the most
likely path is a node relay lock plus helper generation validation inside the
8 s call bound). #473's relay-timeout handling is the related fix, and it is not
in `85718976`.

## M3 task acceptance map

| Task | Criterion | Evidence | Verdict / gap |
|---|---|---|---|
| M3-01 terminal | xterm.js, guest PTYs, resize, reconnect, exit status | [Browser terminal](m3-browser-terminal-2026-11-13.md) (PR #57); [end state](m3-terminal-end-state-2026-11-13.md) run `182c6da4c02c` at `c882a24` (exit 23, natural exit 17 ×5); rerun 9 `terminal_authenticated` (both phases) | Evidenced (local service-split plus installed rerun 9) |
| | bounded output/backpressure, connection limits | [WebSocket relay](m3-terminal-websocket-relay-2026-11-13.md) (source); stream pools in `docs/operator/request-limits.md:120` | Source only. BRW-24 (stress), fault-matrix S1 MISSING |
| | broader failure/lifetime gates | Gateway, node and guest crash reports of 13 Nov (local) | BRW-07, BRW-19 (helper/browser crash; H1, B1 MISSING), BRW-25 (UNKNOWN; U1 MISSING), BRW-26 (absolute lifetime; T2 MISSING), BRW-21 PTY (L3 MISSING), BRW-03 (reconnect race, unconfirmed) |
| M3-02 files | bounded guest-mediated streaming, persistent `/data` | CLI `005db5f2129f`, UI `1936fa4b0bbc`, faults `cbac2a138f0a`, replay `a4254f0a3994`, retention `e3ce80d9526f`, `eed1f280b89e` (all 14 Nov, local); rerun 9 CLI and browser 64 KiB plus cold persistence | Evidenced, bounded |
| | membership removal, guest parser, fault/retention, container-layer placement | — | BRW-04, BRW-22 (A3 exists), BRW-20 (P1 MISSING), BRW-18 (J1 exists, J2 MISSING; reboot part is LW13), BRW-21 files (L2 exists). No document or evidence found for **container-layer placement** |
| M3-03 desktop | noVNC with gateway-enforced view-only | Desktop integration `4443c0b7f898` at `e3edbf12` (local); rerun 9 `viewer_input_refused`, `revocation_closed` | Evidenced |
| | separate control/data transport resource pools | Source: node relay control/data pools 64/16 and per-relay stream pools (`docs/operator/request-limits.md:131-144`) | Source only. No installed load evidence (S1 MISSING) |
| | (implied) qualified desktop image | `candidate-tdhzf2wX` at `85718976` | BRW-06 is effectively met for `85718976` but reopens for release N (BRW-34 changed the bridge). BRW-27 cold Firefox: rerun 9's `cold_restart` `firefox_launched` observes a content process, not a page navigation, so a reviewer must judge it. BRW-02 reproducibility is outside M3's criteria |
| M3-04 tickets/preview | one-use, generation-bound tickets; attach-time authz; origin/CSRF | Terminal and desktop tickets in local runs and rerun 9 (`stale_generation_refused`, `deleted_machine_attach_denied`, cross-project); source suite `ticket_adversarial_integration_test.go` | Evidenced for desktop/terminal; others source-only |
| | active revocation | Desktop revoke (rerun 9 `revocation_closed`, 4403); issuer-session revocation for files (`cbac2a138f0a`) | **Live membership removal/demotion not shown** (BRW-16 second half, BRW-22; fault-matrix A2/A3 exist) |
| | private previews on a separate registrable domain | Local HTTPS `service-split-21bf958c9fd1` at `3c6c24bb` (14 Nov) | **Open.** SEC-08 (high), BRW-01, BRW-23 (V1 MISSING, V2 exists), SEC-28 preview limits, SEC-74 renewal drill. The preview source has changed heavily since (see above). Needs LW17 plus H-DNS, or a scope decision |
| M3-05 snapshots/persistence | offline coordinated root/data snapshots | Local paired run `80ec2c1870a1` at `42dbda5`; graceful shutdown `b273ea63c04b` at `8443e20` (13 Nov, local service-split) | Local only, old source. **No lab window covers an installed offline snapshot** (LW2 W1 takes none; LW9 is M4) |
| | visible consistency/durability | Not found as a defined check | Gap: the criterion has no concrete acceptance test |
| | software/files survive disconnect/reconnect and stop/start | Rerun 9 | Evidenced at `85718976` |

## Register rows (M3-related)

Status and severity are as they stand in the register; severities are its
proposals.

### Rows that block M3 sign-off

| Row | Status / severity | Why it blocks | What closes it |
|---|---|---|---|
| [BRW-17](../security/findings-register.md#brw-17) combined workflow | needs-lab-evidence / high | Exit gate. **Evidence exists (rerun 9) but is not recorded** | Register update citing #469; then W1 at release N if the sign-off must cover current source |
| [BRW-16](../security/findings-register.md#brw-16) installed cross-project denial and membership revocation | needs-lab-evidence / blocker | Its first half is evidenced for desktop in rerun 9; live membership revocation (M3-04) is not | Register update for the first half; LW3 A1 (all route classes) plus A2 |
| [BRW-22](../security/findings-register.md#brw-22) membership removal during file I/O | needs-lab-evidence / medium | M3-02 and M3-04 revocation | LW3 A3 |
| [BRW-04](../security/findings-register.md#brw-04) guest parser, membership removal, retention, container-layer placement | open / medium | M3-02 criteria | A3, P1 (driver missing), J1/J2, plus a container-layer placement document or test |
| [BRW-18](../security/findings-register.md#brw-18), [BRW-20](../security/findings-register.md#brw-20), [BRW-21](../security/findings-register.md#brw-21) | needs-lab-evidence / medium | M3-02 fault criteria | LW2 J1, J2*, P1*, L1, L2, L3* (* = driver MISSING) |
| [BRW-07](../security/findings-register.md#brw-07), [BRW-19](../security/findings-register.md#brw-19), [BRW-24](../security/findings-register.md#brw-24), [BRW-25](../security/findings-register.md#brw-25), [BRW-26](../security/findings-register.md#brw-26) | open or needs-lab-evidence / medium–low | M3-01 "broader failure and lifetime gates" | LW2 H1*, B1*, S1*, U1*, T2* (all MISSING; H1 also needs FM-H1) |
| [BRW-03](../security/findings-register.md#brw-03) early reconnect race | open / medium | M3-01 reconnect | Reproduce in LW2 or accept with a reason |
| [BRW-23](../security/findings-register.md#brw-23) preview hostile guest and revocation | needs-lab-evidence / medium | M3-04 | LW3 V2 (install with the preview listener), V1* |
| [SEC-08](../security/findings-register.md#sec-08) preview domain, DNS, certificate | open (partial #703) / high | M3-04 "separate registrable domain" | D-04/H-DNS, then LW17, or a scope revision moving it to beta |
| [BRW-01](../security/findings-register.md#brw-01) no preview-domain deployment | open / medium | Same as SEC-08 | Same |
| [BRW-27](../security/findings-register.md#brw-27) cold Firefox navigation | needs-lab-evidence / low | M3-03 desktop use | Reviewer judges whether rerun 9's `firefox_launched` is enough; otherwise a W1 change |
| [LAB-21](../security/findings-register.md#lab-21) agent and release pair | needs-lab-evidence / medium | Runtime identity of the signed evidence | Rerun 9's `85718976` candidate already pairs agent `656c6a33…` with the release, so record it; release N repeats it |

### Rows that do not block M3 (scope, beta or M7 items)

- **Fixed in source after rerun 9.** They need only inclusion in the release that
  is signed off: SEC-58, SEC-10, SEC-60, SEC-71, SEC-72, SEC-73, SEC-74 (its
  renewal drill is part of SEC-08/LW17), SEC-77, SEC-78, SEC-14, BRW-10, BRW-14,
  BRW-34 and BRW-40.
- **`accepted-risk-proposed`.** BRW-28 to BRW-33, BRW-35 to BRW-39, BRW-41,
  SEC-36 and SEC-55. The [decisions brief](../decisions-brief.md) (G3 and the
  table at `:357-363`) recommends accepting them, except BRW-31, which it
  recommends fixing with cgroup cleanup (#772 is a draft). They do not block M3,
  but the sign-off should either record the human acceptance or list them as
  carried.
- **Beta or M7 items outside M3's criteria:**
  - BRW-02 (desktop reproducibility, M7-05);
  - BRW-05 (identity caps without GC);
  - BRW-08 (multi-gateway HA);
  - BRW-09, BRW-11, BRW-12 and BRW-13 (low);
  - BRW-15 (preview suspend/wake, M5);
  - SEC-07 (audit log, a conditional beta blocker);
  - SEC-22;
  - SEC-28 (except the preview rate-limit choice, if previews stay in M3 scope);
  - SEC-01, REL-02 and GOV-01 (beta blockers).

  GOV-01 does matter to the "exact reviewed commit" line: the integration branch
  is reviewed per PR but never as a whole.
- **M1 rows that rerun 9 also evidences.** INS-17 (rediscovery after CP and node
  restarts and node revocation passed in rerun 9 phase F) is M1. Its "clean
  revoked-node stop" part is #472, in source only, and LW14 tests it.

## (a) What remains to close M3

1. **Fix the record. Docs only, no lab, about half a day.**
   - Update BRW-17, the first half of BRW-16, INS-17, LAB-21 and beta-blocker
     row 2 to cite rerun 9 (#469).
   - Fill in the M3-01 to M3-05 statuses with the evidence above.
   - Add the explicit allowance for foreign-project parent deltas that the #469
     coordinator comment promised for the fresh-cycle runbook.
2. **A human decides the scope.** Choose one:
   - **(i) "Exit gate at `85718976`".** Sign the gate clauses on rerun 9 and
     keep M3 open for the task remainders.
   - **(ii) "Full M3".** Every task is `DONE`, as the tracker rule requires.
   - **(iii) "Revise scope".** For example, move M3-04's public preview domain
     (SEC-08, LW17) to the beta, since preview is opt-in and off by default.
3. **Build the missing drivers. Source work, can start now, in parallel with the
   M5 lab track.** Committed and pinned drivers for:
   - G1 (adapter, plus a browser-side `stale_epoch` reader);
   - T1, T2, B1, L3, U1, J2, P1, S1, V1 and N1;
   - H1, after FM-H1.

   Also add an **installed offline snapshot and fork readback** to the release-N
   workflow, or decide that M3-05 accepts the 13 Nov local evidence. Also define
   what "visible consistency/durability" and "container-layer placement" mean as
   checks.
4. **Re-run on release N. Lab, after M5 frees lab02.** The order is:
   1. The M5 track ends: M-C, W1‴ C.2, step 6b, W2‴–W5‴, W6 and the M5-H9
      purge. The 28 Nov state is M-C stopped at M-C.4, with the r4 fix pending.
   2. **LW1**: release N built from one reviewed commit of this branch, with a
      new desktop candidate carrying the release-N agent (needed for BRW-34).
   3. **LW2**: W1, which repeats rerun 9 on current source; then R1, R2, the
      second W1 for LAB-23, L1, L2, J1 and every driver that exists by then.
   4. **LW3**: A1 for every route class, A2, A3, and V2 on an install with the
      loopback preview listener.

   Under option (ii) without a scope revision, **LW17** follows once H-DNS
   exists. Under option (i), none of step 4 is needed to sign the narrow gate,
   but the sign-off then covers only `85718976`.
5. **Review and sign.** A named human reviews the evidence: rerun 9's
   screenshots and receipts are only in the operator's private directory. They
   then fill in the template below.

## (b) Draft sign-off (tracker template), M3

Items marked **[UNEVIDENCED]** or **[HUMAN]** are not satisfied yet.

- **Milestone and named reviewer:** M3, browser access and persistent storage.
  Reviewer: **[HUMAN: not named]**. Only an agent coordinator commented on
  #469.
- **Exact commits, report and compatibility fingerprint:**
  - Release `857189761865eae23ecc9a50c13922cac2c59feb` (`v0.0.0-lab+m3.85718976`,
    archive `dd4c5b2a…`, manifest `a1a07484…`, lab test key `550783d8…`).
  - Harness `e38e5bd0`.
  - Desktop candidate `candidate-tdhzf2wX`, agent `656c6a33…`.
  - Policy `efe4472c09d115782541baedc70976e4`.
  - Report: [rerun 9](m3-lab02-step3-rerun9-2026-11-19.md) (#469).
  - **Compatibility fingerprint [UNEVIDENCED]:** `compat.json` did not exist at
    this release.
  - **Current-source evidence [UNEVIDENCED]:** release N.
- **Required tasks and exit assertions verified:**
  - Exit gate:
    - create, install, desktop use, reconnect and stop/start retention: yes, at
      `85718976`;
    - cross-project attach and ticket reuse: yes, desktop route class;
      **[UNEVIDENCED] installed** for terminal, file, exec and preview;
    - no live disk consistency claim: source and docs consistent, **[HUMAN]
      confirm**.
  - Tasks:
    - M3-01: **[UNEVIDENCED]** failure, lifetime and stress;
    - M3-02: **[UNEVIDENCED]** membership removal, guest parser, journal
      faults and container-layer placement;
    - M3-03: **[UNEVIDENCED]** separate-pool load evidence; cold navigation
      **[HUMAN]** judge;
    - M3-04: **[UNEVIDENCED]** live membership revocation and the
      separate-domain preview deployment;
    - M3-05: **[UNEVIDENCED]** installed offline snapshot and a defined
      consistency/durability check.
- **Commands, run IDs and observed results:**
  - Rerun 9 run `f97f74f545cf6c09a120627e53f0be1c`, machine `9b5e5415…`,
    `run.sh` rc 0, `result.json` `101855ca…`.
  - Receipts: `initial` `e84f4bd4…` 16/16, `cold_restart` `f0e5e0ca…` 17/17,
    `deleted` `e6955d18…` 3/3.
  - Persistent M1 B: `b.result` `pass`. Revocation C: `Revoked`,
    `heartbeats_accepted_since=0`.
  - Earlier bounded local runs as listed in the task map.
  - **[HUMAN]:** visual review of screenshots `4115da41…` and `18df874b…`.
- **Open findings, severity, owner and disposition:** the blocking table above.
  Owner and disposition for each row: **[HUMAN]**. The accepted-risk rows need
  acceptance recorded or must be carried. The rerun 9 deviation (parent stop
  rule overridden) was accepted only by the agent coordinator: **[HUMAN]
  confirm**.
- **Decision:** **[HUMAN]**. Recommendation: *revise scope / fail for now.*
  - Record the exit-gate clauses as passed at `85718976`.
  - Keep M3 open until LW2, LW3 and release N W1 pass and the task remainders
    close.
  - Decide explicitly whether the public preview domain (SEC-08, LW17) stays in
    M3 or moves to the beta.
- **Next authorized scope and re-estimate:**
  - Missing drivers and the docs sync now.
  - LW1 to LW3 after W6 and the M5-H9 purge.
  - LW17 after H-DNS, if it stays in scope.
  - Estimate below.

## (c) Estimate of remaining work

| Work | Effort | Waits on |
|---|---|---|
| Register and tracker sync; evidence package for the reviewer | ~0.5 day | nothing |
| Human evidence review and sign-off decision (narrow gate) | 1–2 h of human time | step 1 |
| Missing fault-matrix drivers (11 cases plus H1) and the M3-05 snapshot step, each reviewed and pinned | ~6–10 agent-days; parallel with M5 | FM-H1 for H1 only |
| Wait for lab02 (M5: M-C, W1‴ C.2, 6b, W2‴–W5‴, W6, M5-H9) | Unknown. M5 step 5 has run since 19 Nov with several stops; 1–2+ weeks is plausible, not a commitment | M5 lab outcomes, operator power rule |
| LW1, LW2, LW3 (plan estimates 5–7 h, 1–1.5 days, 4–6 h, plus ~1 h each for gates and parent checks) | ~3 lab days, plus ~2 days of reports and reviews | lab02 free; release N commit reviewed |
| LW17 public preview | 4–6 h after DNS and certificate | H-DNS (D-04); indefinite |

In short: the **narrow exit-gate sign-off** takes about a day of work plus the
human review. **Full M3** is roughly 2–4 weeks of calendar time after lab02 is
released, and it cannot finish without H-DNS unless the scope is revised. The
tracker's ~80% is reasonable for "the gate workflow passed"; measured against
"every task `DONE`" it overstates.

## (d) What needs a human

1. **Name the M3 reviewer** and review the rerun 9 evidence, including the
   private screenshots and receipts, which agents may not open.
2. **Decide the scope:** option (i), (ii) or (iii) above, in particular whether
   the separate-registrable-domain preview (SEC-08) is an M3 requirement or a
   beta item.
3. **Decide whether the sign-off must cover current source.** If yes, it must
   wait for release N W1.
4. **Confirm the #469 deviation:** continuing past a non-equal parent comparison
   attributed to another project.
5. **FM-H1:** whether the helper may be restarted while a VMM runs (needed for
   H1 / BRW-19).
6. **H-DNS / D-04,** if preview stays in M3.
7. **Accept or carry the accepted-risk-proposed BRW rows,** and decide BRW-03
   and BRW-27.
8. **Decide on M2:** M3 depends on M2 in the dashboard, and M2's two-host exit is
   open (H-HOST). Should M3 be signed before M2?
9. **Standing operator rule for the lab windows:** Mac on AC with the lid open.

## What this audit does not establish

- It reran nothing and opened no private evidence. Every verdict rests on the
  merged reports and on the source at `58c56a62`.
- "Evidenced" means a merged report records the check as passing. It does not
  mean an independent reviewer verified the underlying receipts.
- The list of later PRs comes from first-parent merges that touch the M3 runtime
  paths named above, and may omit indirect changes (for example in node-agent or
  helper code).
