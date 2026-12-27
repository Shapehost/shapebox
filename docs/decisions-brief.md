# Owner decisions brief (27 November 2026, updated 26 December)

Status: **advice only.** This page decides nothing and changes no code. It gathers
every owner decision that is still pending from the
[tracker's human-only blockers](implementation-tracker.md#decisions-and-blockers),
the [findings register](security/findings-register.md#human-only-decisions-blocking-closure)
(the Human column and the `accepted-risk-proposed` rows), the open-question sections of the
design docs in [`docs/design/`](design/), and the owner checklists in the
[preview domain](runbooks/preview-domain.md) and
[node CA replacement](runbooks/node-ca-replacement.md) runbooks. Each decision appears
once, with every source ID it covers. Record each answer in the tracker and in the
source row. Then this page can be dropped or regenerated.

**5 December 2026:** the owner answered most entries in four batches (A: the cheap items; B: the
accepted-risk table; C: the register's batch of residuals; D: the rest, one by one). Each answer is
quoted in [Decided since the 27 Nov brief](#decided-since-the-27-nov-brief), and each entry below is
marked **Decided** in place with what it decided. What stays open is listed in
[Still open after 5 December](#still-open-after-5-december).

Severities are the register's **proposals**. "Ready work" means slices that are designed
or fully specified and wait only on the answer.

Key: **[SEC]** marks a security-design decision. **Cheap** means reversible and low risk:
decide it now, revisit later. **Costly** means expensive or irreversible: it changes a wire
format, on-disk record, policy fingerprint, install path or key trust root, or a published
promise.

## M5 track status (refreshed 6 Dec)

**The M5 lab track is complete.** The `REV_S5` cycle closed it:

- **W6 passed** on 6 Dec ([#935](https://github.com/Shapehost/shapebox/pull/935), merged `f0728e1f`, [report](reports/m5-lab02-w6-2026-12-04.md)). It stopped at M.3 on 4 Dec after its one M5-H7 revoke of node `4ba417f7…`: r4's drain verifier refused the transition-cleaned store (diagnosis [#937](https://github.com/Shapehost/shapebox/pull/937), fixed by [#940](https://github.com/Shapehost/shapebox/pull/940)). It resumed with r4 `ba8a55d6…` and a staged, pinned vmctl `512132de…` ([#939](https://github.com/Shapehost/shapebox/pull/939), pins [#962](https://github.com/Shapehost/shapebox/pull/962)), with no second revoke. Manifest `c2154589…`, receipt `56f17533…`, M.6 `absent_failures=0`.
- **The final purge (step 15) passed** on 6 Dec ([#972](https://github.com/Shapehost/shapebox/pull/972), merged `4b79667b`). The `w6` binding is [#967](https://github.com/Shapehost/shapebox/pull/967) and its pins [#971](https://github.com/Shapehost/shapebox/pull/971) (`PURGE_SHA` `84ba2c5e…`). Part L on lab02: plan `a7e1bc94…`, receipt `99d18b11…`, [report](reports/m5-lab02-purge-l-w6-2026-12-06.md). Part M on the Mac: plan `ea37d82d…`, receipt `8715d5a4…`, [report](reports/m5-lab02-mac-purge-m-w6-2026-12-06.md). Both read `secret_matches=0`.
- lab02 stays torn down and lab01 stays off. The M5 runbook and its pinned scripts are now historical records.
- Next, as decided: the G2 integration-branch review ("after W6"), and the soak and the DR and CA drills, only in a slot the owner agrees (O2, M6).
- **Still the user's to do:** run `sudo pmset -a disablesleep 0`. The last lab window ended on 6 Dec (W6 and step 15), and the coordinator reminded the user on 2026-12-06. It stays listed here until the user confirms it is done.

Earlier (30 Nov), the REV_S4 cycle ([#785](https://github.com/Shapehost/shapebox/pull/785), merged `c177c6b3`):

- **W1‴ passed** ([#794](https://github.com/Shapehost/shapebox/pull/794),
  [report](reports/m5-lab02-w1ppp-2026-11-27.md)). B.2 passed on the Mac on 27 Nov. C.2 passed on lab02 on
  30 Nov, on the coordinator-accepted boot `c1613882…`. A4 `bin/node-agent` = `HELPER_A4` `e126d95e…`, and B4
  `bin/node-agent` = `HELPER_B4` `189d7110…`.
- **M-C done, through MC-R r4** ([#798](https://github.com/Shapehost/shapebox/pull/798),
  [report](reports/m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november)).
  M-C r1 and r2 and MC-R r1 to r3 stopped. MC-R r4 passed MC-R.1–MC-R.7 on 30 Nov, on the accept-loss
  route ([decided](#decided-since-the-27-nov-brief), item 4).
- **m-c part L passed** ([#826](https://github.com/Shapehost/shapebox/pull/826),
  [report](reports/m5-lab02-purge-l-mc-2026-11-30.md)): plan `e485c54e…`, receipt `c773b181…`,
  `secret_matches=0`.
- **W2‴ passed** ([#827](https://github.com/Shapehost/shapebox/pull/827),
  [report](reports/m5-lab02-w2ppp-2026-11-30.md)). It was a fresh A4 install on lab02. Node `e3165992…` was Ready at 2026-11-30T15:39:45Z. A.P passed
  under the extended M5-H5 lab01 exclusion, with an approved margin of 198.56 GiB.
- **W3‴ is running.** There is no report yet.

Earlier (27 Nov):

- **W1″ passed** ([#768](https://github.com/Shapehost/shapebox/pull/768),
  [report](reports/m5-lab02-w1pp-2026-11-27.md)). C.2 passed in re-run r3 on lab02 boot `462f4777…`.
- **Step 6b merged.** The G3 value re-pins for release A3 are
  [#623](https://github.com/Shapehost/shapebox/pull/623), and its pins PR is
  [#776](https://github.com/Shapehost/shapebox/pull/776).
- **W2″ passed** ([#777](https://github.com/Shapehost/shapebox/pull/777),
  [report](reports/m5-lab02-w2pp-2026-11-27.md)). It was a fresh REV_S3 install from A3. Node `0eabb6ed…`
  was Ready at 2026-11-27T16:14:37Z. A.P passed under the M5-H5 lab01-exclusion approval (approved margin
  41.6 GiB).
- **Step 8b part M passed** ([#781](https://github.com/Shapehost/shapebox/pull/781),
  [report](reports/m5-lab02-mac-purge-m-b-2026-11-27.md)). It was the Mac purge of the W2′ install's
  `private` folder: plan `6b7c10db…`, receipt `4b0d405c…`, `secret_matches=0`.
- **W3″ stopped at E.4 with a product bug** ([#782](https://github.com/Shapehost/shapebox/pull/782),
  [report](reports/m5-lab02-w3pp-2026-11-27.md)). The suspend of checkpoint `1189de3d…` stayed
  `suspending`. The cause is the 2 s Firecracker per-call bound, which cut `PUT /snapshot/create` after
  Pause ([CKP-105](security/findings-register.md#ckp-105)). The fix is
  [#784](https://github.com/Shapehost/shapebox/pull/784), merged into the integration branch.
- **Diagnosis confirmed.** In the read-only window m5-obs-e4,
  [`observe-suspend.sh`](reports/m5-lab02-w3pp-2026-11-27.md#read-only-diagnosis-window-m5-obs-e4) matched
  all six predicted values, and lab02's boot was unchanged.
- **Lab host power.** The lab host lost power twice on 2026-11-28 (its journal ends at 12:10:28Z and at
  17:28:26Z). The user confirmed that both were power outages
  ([M-C report](reports/m5-lab02-mc-2026-11-28.md#the-boot-acceptance-mc-r1)). lab02 has been on boot
  `c1613882…` since the coordinator started it at 08:16Z on 29 Nov.

## Decided since the 27 Nov brief

Each row is the user's choice, quoted verbatim, and where it is recorded. Record it in the tracker as well.

| Decision | Date | The user's choice | Recorded in |
|---|---|---|---|
| M5-H5 lab01 exclusion at A.P, for W2″ and for the A.P before W3″ | 2026-11-27 | "Approve lab01 exclusion (Recommended)". The option text was: "One-off approval for W2″, and for the check before W3″: lab01 stays off and its disks are left out of the growth count, the flag for the off VM is accepted, and the 30 GiB threshold stays. The operator checks that lab01 is still off with autostart disabled at the start and end of the window. Nothing is deleted. If the disk fills anyway, lab02 pauses rather than corrupting data, but that ends the window." | [W2″ report](reports/m5-lab02-w2pp-2026-11-27.md#approval-for-r3-m5-h5-lab01-exclusion-at-ap-verbatim) (#777); also used at the W3″ A.P ([report](reports/m5-lab02-w3pp-2026-11-27.md)) |
| Re-freeze to REV_S4 after the W3″ E.4 stop | 2026-11-27 | "Re-freeze REV_S4 with fix (Recommended)" | [W3″ report, conclusion](reports/m5-lab02-w3pp-2026-11-27.md#conclusion-confirmed-cause-and-next-steps) (#782); the "Re-freeze revision (27 November)" section of [#785](https://github.com/Shapehost/shapebox/pull/785) (merged `c177c6b3`) |
| D4: REV_S4 as a backport onto REV_S3 | 2026-11-27 | "Backport onto REV_S3 (Recommended)". REV_S4 = `3cadf7d1` plus the minimal snapshot-create timeout fix, on its own release branch. REV_T4 = that plus the marker-only commit. #784 stays on the integration branch for later releases | [#785](https://github.com/Shapehost/shapebox/pull/785), its owner-decisions table (merged `c177c6b3`); [W3″ report, conclusion](reports/m5-lab02-w3pp-2026-11-27.md#conclusion-confirmed-cause-and-next-steps) |
| A.1 deviation for the 27 Nov windows | 2026-11-27 | The user ran `sudo pmset -a disablesleep 1`, the alternative the runbook leaves to the user. A.1 then requires SleepDisabled = 1. Extended to the REV_S4 windows by D6 (next rows). **Still the user's to do:** run `sudo pmset -a disablesleep 0` to revert it after the last lab window. No delegate runs it. The last window ended on 6 Dec; the coordinator reminded the user on 2026-12-06, and it stays listed until the user confirms | [W1″ report](reports/m5-lab02-w1pp-2026-11-27.md) r3, [W2″ report](reports/m5-lab02-w2pp-2026-11-27.md) r3, [W3″ report](reports/m5-lab02-w3pp-2026-11-27.md) (each quotes it) |
| D2: M5-H5 lab01 exclusion at A.P, extended to M-C, W2‴ and W3‴ (REV_S4 approvals item 1; M2 below) | 2026-11-28 (recorded by the coordinator at 07:07:49Z) | "Extend to M-C, W2‴, W3‴ (Recommended)". The option text: "The same approval text and conditions as W2″/W3″, for these three windows' A.P checks. Nothing is deleted. If lab01's state changes, or the margin falls below 30 GiB even with lab01 excluded, the window stops before changing anything." The conditions (a)–(f) and the disk-monitoring rule of the W2″/W3″ approval (first row) apply unchanged | [M-C report](reports/m5-lab02-mc-2026-11-28.md#m5-h5-window-approval-including-ap) (#798); [W2‴ report](reports/m5-lab02-w2ppp-2026-11-30.md#m5-h5-for-ap-d2-the-lab01-exclusion-extended-revs4-user-approvalstxt-item-1-verbatim) (#827) |
| D6: the A.1 `disablesleep` deviation, kept for the REV_S4 windows (approvals item 2; M5 below) | 2026-11-28 (recorded by the coordinator at 07:07:49Z) | "Yes, keep disablesleep (Recommended)". The option text: "Use the same A.1 deviation for the REV_S4 windows. You turn it back off (`sudo pmset -a disablesleep 0`) after the last lab window; I won't." The windows covered: M-C, W1‴ C.2, W2‴, W3‴–W5‴ (and W6). **Still the user's to do:** `sudo pmset -a disablesleep 0` after the last window (reminded 2026-12-06; listed until the user confirms) | [M-C report](reports/m5-lab02-mc-2026-11-28.md#a1-the-users-d6-deviation) (#798); [W1‴ report](reports/m5-lab02-w1ppp-2026-11-27.md) (#794) |
| D1: M5-H2 for the REV_S4 pair (approvals item 3; M1 below) | 2026-11-28 (recorded by the coordinator at 07:19:42Z) | "Approve M5-H2". The option text: "Approve the pair, the audit hash 7f7d3c99…, and the E.4 rule exactly as stated in audit section A4.4. Your answer will be quoted word for word in the W1‴ report, and the W5‴ I.1 policy uses this hash." It covers `REV_T4` `98d28e2b…`, `HELPER_A4` `e126d95e…`, `HELPER_B4` `189d7110…`, the REV_S4 helper-pair audit (#795, `064a90c6`) with `audit_evidence_sha256` `7f7d3c99…`, and the runbook's "E.4 under REV_S4" stop rule for W3‴–W6 | [W1‴ report](reports/m5-lab02-w1ppp-2026-11-27.md#approvals-and-decisions-for-c2-30-november) (#794), with the question and the full values |
| The lab-XFS image of the stuck W2″ install: ACCEPT LOSS (approvals item 4) | 2026-11-30 (recorded by the coordinator at 06:45:34Z) | "Accept losing it (Recommended)". The option text: "A reviewed decision: r4 removes the 64 GiB image without mounting it or archiving from it. It still dumps and drops the database, keeps all evidence outside the image, and gets the detach-timing fix. This is the simplest r4 revision and the fastest path to the A4 reinstall." It answers the runbook's "or a separate reviewed decision accepts losing it" | [M-C report](reports/m5-lab02-mc-2026-11-28.md#the-loss-decision-approvals-item-4) (#798), with the question; [runbook, accept-loss route](runbooks/m5-lab02-installed-transition.md#the-accept-loss-route-of-w3pp-e4-cold) |
| The lab-host resets of 2026-11-28 were power outages; resume | 2026-11-29 | "we hade power outage, resume the tasks" (verbatim). The reports record it as "The user confirmed both were power outages." The boot acceptance that followed is the coordinator's, not the user's | [M-C report](reports/m5-lab02-mc-2026-11-28.md#the-boot-acceptance-mc-r1) (#798); the runbook's "Accepted-boot revision (29 November, after the second power loss)" |
| Batch A: the cheap items G1, G5, O1, K3, K4, K5, K9, S2 (with SNP-06/13 Q3 and Q6), S3, S4 (with CKP-101), S6, S7, N2, N5, U1, U2, U3, A2, O4 | 2026-12-05 | "Accept all (Recommended)": every recommendation as written in this brief (base `ce07c76e` plus `d5f993d2`) | Each entry below; [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-04, D-05, alert channel, SSH gateway rows; GOV-01, GOV-02, CKP-10, CKP-101, CKP-103, CKP-104 rows); [tracker](implementation-tracker.md#decisions-and-blockers) |
| Batch B: the 51 `accepted-risk-proposed` rows, as grouped in the [table below](#accepted-risk-proposals-awaiting-acceptance) | 2026-12-05 | "Accept all (Recommended)". BRW-31 is fixed through [#772](https://github.com/Shapehost/shapebox/pull/772) instead; CKP-37 needs a lab acceptance, not a decision | Register: 49 rows now `accepted-risk` ("accepted by the owner 2026-12-05"); BRW-31 is `fixed` (#772); CKP-37 stays `accepted-risk-proposed` |
| Batch C: the register residuals | 2026-12-05 | "Accept all (Recommended)": SEC-87/SEC-88 document one CP process for beta, revisit with HA; SEC-89 accept (members-visible); CKP-116 accept as not reachable; SNP-56(a) typed terminal failure only for `integrity_mismatch`/`store_missing` after about 5 attempts, released through the abort path; CKP-104 option B (accept and document the holds for beta, no CP release on a node-root claim; deletes on a revoked node stay admitted); BRW-80 an uncertain PUT holds only its own transfer, plus an operator repair command; #913 Q1 yes (collect host evidence on a D1 integrity abort); CKP-10 Q6 no old-boot recovery until the reboot contract review; CKP-103 abandon (a) teardown-only as an accepted risk for beta, (b) a fenced abandon with a 30-day hold and two administrators before GA; close as recorded TST-024, LAB-10, LAB-19, TST-016, TST-026, TST-028; CKP-11 closed, superseded by managed forwarding (`87db3d46`); LAB-24 scheduled into a lab window | Register: each named row |
| Batch D: the rest | 2026-12-05 | "Ask me one by one now (Recommended)". The answers are the next rows | — |
| K1 release signing key | 2026-12-05 | "Offline token/air-gapped (Recommended)": an Ed25519 key on a hardware token or air-gapped host held by the owner, one sealed backup, never on the CP or in CI | [K1](#keys-and-custody); [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-04, release-key row) |
| S1 object store | 2026-12-05 | "MinIO now, Hetzner later; trust stmt (Recommended)": a MinIO VM now, Hetzner Object Storage later; versioning required; a published trust statement for beta disk publications; client-side encryption before GA. **14 December 2026, M5-06 Q3:** "Require encryption before any real guest memory upload. Keep remote suspend off until key management is ready." Q4 assigns each deployment its own external key manager, separate from storage. | [S1](#storage-and-retention); [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-05) |
| N1 guest egress | 2026-12-05 | "Open with limits, capped beta (Recommended)": accept 1.1.1.1:53 and open 80/443 under the per-guest limits with an abuse procedure; choose an allowlist proxy before an open beta | [N1](#networking); register blocker 3 |
| G4 name and licence | 2026-12-05 | "bothy, Apache-2.0, public (Recommended)" | [G4](#process-and-governance); [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-03, licence row) |
| K2 authority keys | 2026-12-05 | "Files on CP, bundle off-host (Recommended)": files on the CP host for beta, the wrapped bundle and the audit public key held off-host by the owner, old bundles destroyed with their key; keep Ed25519; a separate signer or HSM before production | [K2](#keys-and-custody); [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-04) |
| A1 IdP | 2026-12-05 | "IdP you already use + MFA (Recommended)": the owner's existing IdP, MFA `amr` required for platform administrators, `password_sessions=allow` until the IdP is qualified, then `refuse_platform_admin`. **13 December clarification** — no shared login provider exists yet. Keep local sign-in enabled pending provider selection and MFA qualification. | [A1](#authentication-and-idp); [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-04) |
| N3 interrupted-create rules | 2026-12-05 | "Both (a)+(b) (Recommended)": LNX-18 (a) a pinned identity before the first kernel object for new creates, and (b) by-name removal under the owner lock with the dead-helper proof and an operator evidence record for existing hosts; LNX-19: accept the candidate rule | [N3](#networking); [register](security/findings-register.md#human-only-decisions-blocking-closure) (interrupted-create row) |
| LNX-21 recovered `stopped.json` rule (#865) | 2026-12-06 | "Accept the rule (Recommended)": a zero-length `stopped.json` left by a killed recovery may be deleted and rewritten only when a durable receipt for the same recovery fixes its exact contents; otherwise it stays refused | [register](security/findings-register.md#lnx-21) (LNX-21); [LNX-01 doc](lnx-01-interrupted-create.md#repairs-found-by-the-n3-crash-at-each-step-tests) |
| M4 typed recovery after Pause | 2026-12-05 | "Accept design proposals (Recommended)". The option text paraphrased the design. Coordinator correction: design §8 proposes only Q1 (a project writer) and Q3 (cgroup `io.max`, fallback `-tags ckp105fault`). Q2 (a tenant-visible reason), the Q3 evidence rule (a fault build counts only for S0), Q4 (R3 roll-forward yes; R2 goes to the CKP-10 disposal), Q5 (the tenant re-issues) and Q6 (R4 disposal by the platform operator only) were the coordinator's recommendations, accepted by the user as worded; the user was told and may override | [M4](#m5-lab-track) |
| K6, K7, K8 and U4 | 2026-12-05 | "Accept all (Recommended)", as in this brief. K8 Q3b was reserved for legal review on 5 December. The owner confirmed approval on 14 December for pseudonymous audit events after account deletion | [K6–K8](#keys-and-custody), [U4](#upgrade-and-release); [register](security/findings-register.md#human-only-decisions-blocking-closure) (memory overcommit row) |
| G3 security review | 2026-12-05 | "I review it myself": the owner is reviewer and signer for beta. Recorded as a limitation (a self-review, not an independent one) | [G3](#process-and-governance); [register](security/findings-register.md#human-only-decisions-blocking-closure) (security review row) |
| N4 preview domain | 2026-12-05 | "In scope; I'll pick a domain": previews are in the beta; the owner registers the domain and starts the PSL entry, following the brief's checklist. **13 December clarification** — each deployment chooses its own dashboard and optional preview base. Verify [site separation](runbooks/preview-domain.md) per installation. | [N4](#networking); [register](security/findings-register.md#human-only-decisions-blocking-closure) (D-04) |
| G2 integration-branch review | 2026-12-05 | "Yes, after W6 (Recommended)": freeze a candidate SHA after W6, review it by area against the register, the owner approves the final merge to `main`; prune the stale bootstrap ref | [G2](#process-and-governance); register GOV-01 |
| Soak and the DR and CA drills (O2) | 2026-12-05 | "Right after W6 (Recommended)", but see M6: the user must be told in advance, and it cannot happen now | [O2](#operations-and-on-call); [register](security/findings-register.md#human-only-decisions-blocking-closure) (soak row) |
| M6 UPS | 2026-12-05 | Verbatim: "when the 72 windows is needed, you need to inform me, right now we ca not do this, this lab is a dual boot, so i need to also boot in windows for different task". The lab host is dual-boot. Never book a long window without asking first. **The UPS itself is not decided** | [M6](#m5-lab-track) |
| M7 lab01 | 2026-12-05 | "Keep it off as is (Recommended)" | [M7](#m5-lab-track) |
| A new OPS defect: the `artifacts.json` 64 MiB read cap against the 100k-reference backup limit | 2026-12-05 | "Align the caps + warn (Recommended)": raise the read cap to fit the backup limit's worst case (recovery tool memory only), and the backup self-verifies the `artifacts.json` it wrote, failing loudly if it is unreadable | Register [OPS-40](security/findings-register.md#ops-40) (added by [#953](https://github.com/Shapehost/shapebox/pull/953)); its next step records this choice |
| Follow-up: #913 Q1 | 2026-12-05 | "(a) Collect it (Recommended)": collect a D1-integrity-abort owner like any checkpoint-deleted owner; the CP's immutable rows are the retained evidence. This settles the batch C answer "yes (collect host evidence on D1 integrity abort)" as option (a) of [the design's](design/reboot-checkpoint-deleted-owner.md) §9 Q1 | [Register CKP-102](security/findings-register.md#ckp-102) |
| Follow-up: CKP-104 revoke gate | 2026-12-05 | "Gate with override (Recommended)": `node-revoke` refuses while checkpoint holds remain unless an explicit, recorded override flag is passed (for example `--accept-checkpoint-hold-leak`); a compromised-node revoke is exempt. This is build work; built in [#957](https://github.com/Shapehost/shapebox/pull/957) | [S6](#storage-and-retention); [register CKP-104](security/findings-register.md#ckp-104) |
| Follow-up: M4 Q6, second part | 2026-12-05 | "Delete only (Recommended)": after the R4 residue disposal, the `recovery_required` machine leaves service only by delete (the tenant recreates it) | [M4](#m5-lab-track); [register CKP-105](security/findings-register.md#ckp-105) |
| Follow-up: SEC-87 and SEC-88 | 2026-12-05 | "Accepted-risk (Recommended)" for the single-CP beta; reopen when HA is planned. Confirms the batch C reading | [Register](security/findings-register.md#sec-87) (SEC-87, SEC-88) |
| G2 rule for the merge into `main` | 2026-12-06 | "Don't block main (Recommended)": merge the integration branch into `main` after the 8-area review passes; open beta blockers stay tracked for the beta and GA gates, not for `main` | [G2](#process-and-governance); register GOV-01 |
| Release manifest format 3 default (#959) | 2026-12-06 | "After M5 closes (Recommended)": the bootstrap helper change and its re-pin come in the first release after M5; no M5 pins now. [#959](https://github.com/Shapehost/shapebox/pull/959) kept format 1 as the producer default because the M5-pinned `verify-bootstrap.py` accepts only format 1. Built after the M5 lab track closed: [#975](https://github.com/Shapehost/shapebox/pull/975) (merged `7b3b1bce`) makes format 3 the default and adds `verify-bootstrap-v3.py`; the M5-pinned `verify-bootstrap.py` is unchanged | REL-04; [#959](https://github.com/Shapehost/shapebox/pull/959), [#975](https://github.com/Shapehost/shapebox/pull/975) |
| CKP-10 S5 security questions (Q3, Q5, Q8) | 2026-12-06 | "Accept all three (Recommended)": Q3 a second administrator must confirm the destructive D4/D7 actions; Q5 a damaged checkpoint opens an incident with maintenance mode, but a cold restart from the source pair is still allowed; Q8 a content match is enough for existing checkpoints, a disk-seal digest for new ones in a later slice | [S5](#storage-and-retention); [design §6](design/checkpoint-damaged-recovery.md#6-questions-for-the-human-owner); [register](security/findings-register.md#ckp-10) (CKP-10, CKP-101) |
| CKP-10 D5 persistence (Q4e) | 2026-12-06 | "3 diagnoses, 10 min apart (Recommended)"; also the configuration default | [S4](#storage-and-retention); [design §6](design/checkpoint-damaged-recovery.md#6-questions-for-the-human-owner); [checkpoint damage](operator/checkpoint-damage.md#configuration) |
| G4 name superseded: Shape Kiln (itself replaced by Shapebox the same day, two rows down) | 2026-12-07 | Relayed by the coordinator: the project is rebranded to **Shape Kiln** (a Shape.host project): product name "Shape Kiln", CLI `kiln`, Go module and repository under the Shape.host GitHub organisation, renamed before the repository goes public. Supersedes `bothy`; Apache-2.0 and public GitHub source stand. The M5 runbooks, pinned lab scripts and dated reports stay as historical records | [G6](#shapebox-rename-7-dec); [rename design](design/rename-shapebox.md) |
| G6 rename Q1–Q8 (Q1, Q2 and Q4 replaced by the next row) | 2026-12-07 | Q1 "github.com/shapehost/shape-kiln" (organisation `shapehost`, repository `shape-kiln`, module path = the GitHub path); Q2+Q4 "Rename to kiln (Recommended)"; Q3 "Yes, reinstall (Recommended)"; Q5–Q8 "Accept all (Recommended)" (freeze the 119 internal `agents-cloud/<name>/vN` identifiers with a guard; manifest format 4 changes the product and the signature domain; daemons keep their names, `vmctl` becomes `kiln`; guest-visible names at the next image rebuild). Q9 (trademark, domain and organisation checks) stays an owner action before the module-path PR | [G6](#shapebox-rename-7-dec); [rename design §8](design/rename-shapebox.md#8-owner-questions-human) |
| Name changed to Shapebox (G6 Q1, Q2, Q4) | 2026-12-07 | Verbatim: "we are not going to use Shape Klin  as domain, but if you did not changed already we can change to Shape Box". Follow-up answers: name form "Shapebox / shapehost/shapebox"; CLI and prefix "shapebox (Recommended)". Product **Shapebox**, repository and module `github.com/shapehost/shapebox`, CLI `shapebox` (`vmctl` → `shapebox`), on-host prefix `shapebox` (`shapebox-node.service`, `/opt/shapebox-node`, `SHAPEBOX_*`, `shapebox_*` metrics, account `shapebox-cp`), new signed formats `shapebox/<name>/vN`. Supersedes Shape Kiln before anything was renamed; every other G6 answer stands | [G6](#shapebox-rename-7-dec); [rename design](design/rename-shapebox.md) |

Resolved without a decision: **D3, the lab host disk** (M3 below). Space was recovered on the lab host: the
coordinator's [step 7 gate](reports/m5-lab02-w2ppp-2026-11-30.md#step-7-gate-the-coordinators-record-step7-gate-revs4txt-verbatim)
before W2‴ records "about 265 GiB available", and the
[W2‴ A.P](reports/m5-lab02-w2ppp-2026-11-30.md#ap-153538z-passed-under-the-approval) observer read
`avail_gib=269.5` (#827). W2‴'s A.P passed
under the extended lab01 exclusion with an approved margin of 198.56 GiB, against the 30 GiB threshold.
D3 no longer blocks anything.

## Decide these first

Ranked by unblocking value: the severity of what each decision blocks, times the ready work
that waits on it. **All ten were decided on 2026-12-05**, each as recommended except item 8,
which the owner reviews and signs (a self-review). Item 7 still needs the lab02 measurements (D-06),
and its soak waits for a slot the owner agrees (W6 is done, 6 Dec).

| # | Decision (IDs) | Blocks | Recommended | Cost |
|---|---|---|---|---|
| 1 | Release signing-key custody (REL-02; D-04; INS-01 Q7; REL-05 Q1) **[SEC]** | Blocker 6; every production upgrade (INS-01 U4); REL-05 | Offline Ed25519 key on a hardware token or air-gapped host held by the owner, with one sealed backup; never on the CP host or in CI | Costly |
| 2 | Authority key custody: node CA, execution, audit and wrapping keys (D-04; OPS-05 Q1/Q2; SEC-07 Q1; OPS-03; CKP-02 Q1) **[SEC]** | OPS-05 K2b+, SEC-07 S2, OPS-36 drill, OPS-19/blocker 9 | Files on the CP host for beta, wrapped bundle held off-host by the owner; keep Ed25519; separate signer or HSM before production | Cheap now |
| 3 | Object store, encryption and versioning (D-05; SEC-03; SEC-04; SNP-02; SNP-06 Q1; OPS-03) **[SEC]** | Blocker 5; SEC-04, SNP-02 (high); OPS-19 | MinIO in a VM now, Hetzner Object Storage later; versioning required; beta trust statement for disk publications, encryption before GA. Encrypt guest memory before upload and keep remote suspend off pending key management | Mixed |
| 4 | Node upgrade policy core (INS-01 Q1, Q2, Q3, Q5) **[SEC]** | Blocker 8; slices U2–U5 (only U0/U1 built) | Take the design's proposals: CP-signed authorization for classes (ii)–(iv), automatic rollback only before admission reopens, never restart running machines, N/N−1 skew | Cheap |
| 5 | Hosted CI and branch protection (GOV-01; PR #697) | GOV-01 (high); release provenance | Merge #697; require the fast jobs; protect `main` and the integration branch with a recorded owner bypass | Cheap |
| 6 | Guest egress model: DNS and TCP 80/443 (SEC-06; SEC-25) **[SEC]** | Blocker 3; SEC-06 (high) | For a capped beta, accept 1.1.1.1:53 and open 80/443 under the per-guest limits, with an abuse procedure; revisit after the lab run | Cheap now |
| 7 | Capacity, SLO and recovery objectives, plus the soak window (D-06; OPS-01; OPS-02; OPS-06; OPS-19) | Blockers 9, 10, 11; OPS-06 (high) | "You generate, I confirm": the coordinator measures on lab02 and proposes; book a 72 h soak window after M5 W6 | Cheap |
| 8 | Commission the human security review (SEC-01; reboot contract Q1–Q11; CKP-10 Q3/Q5/Q6/Q8/Q10, since decided by the owner, for a second look) **[SEC]** | Blocker 1; reboot contract steps 3+; CKP-10 slices | Name a reviewer and a date; give them the threat model §8 checklist and the two designs | Cheap |
| 9 | Product name, module path, CLI name and licence (D-03; REL-04; REL-06) | M7-05 notices; first real release | Pick the name now (`bothy` was recommended), Apache-2.0, public GitHub source | Costly later |
| 10 | Vulnerability-reporting channel and support window (REL-01; REL-07) | Blocker 7; any external user | GitHub private vulnerability reporting, 5 business-day acknowledgement, 90-day disclosure | Cheap |

Why this order: items 1–3 are trust roots that many designs reference but cannot fix later
without re-keying or migrating data. Items 4–7 each unblock ready slices or lab runs. Items
8–10 are short owner acts that clear beta blockers outright.

## Entries

Each entry gives: the question, what it blocks, the options with their trade-off, and the
**recommendation** with its reason.

### Keys and custody

**K1. Release signing-key custody** (REL-02, D-03/D-04, INS-01 Q7, REL-05 Q1) **[SEC]**, top 1, costly. **Decided 2026-12-05: (b), as recommended.**
How is the production release key held, distributed, rotated and revoked?
Blocks: blocker 6 (REL-02); production upgrades (INS-01 U4); the REL-05 epoch authority.
- (a) Key file on the owner's laptop: simple, but the laptop becomes the trust root.
- (b) Offline hardware token or air-gapped host, with a sealed backup: a small ceremony per release, and strong custody.
- (c) Cloud KMS or HSM: auditable, but it must produce raw Ed25519 or the format changes.
- (d) Keyless signing (Sigstore): no key to hold, but a different trust model and verifier.
- **Recommend (b).** The verifier pins one raw Ed25519 key and a 64-byte signature
  (`docs/signed-release-archives.md:17`), so (b) needs no format change. Keep it distinct
  from every CP key (SEC-07 Q1). Release-key rotation (INS-01 Q7): defer past beta. A
  rename release is a reinstall: confirm.

**K2. Authority key custody** (D-04, OPS-05 Q1/Q2, SEC-07 Q1, OPS-03, CKP-02 Q1, node CA runbook §2.1) **[SEC]**, top 2. **Decided 2026-12-05: (i) for beta, as recommended.**
Where do the node CA key, execution key, audit key and MAC secret, and the wrapped bundles live, and who may run a rotation?
Blocks: OPS-05 slices past K2a; SEC-07 S2; OPS-36 drill; OPS-03 (manual `export-keys`); DR (blocker 9).
- (i) Files on the CP host: works today, but a CP root compromise takes everything.
- (ii) A separate signer process or host: smaller blast radius, and new code.
- (iii) HSM or KMS: strongest, and the execution grant is Ed25519 only (OPS-05 Q2), so it is a wire change for every helper.
- **Recommend (i) for beta,** with the wrapped bundle and the audit public key held off-host by
  the owner, and old bundles destroyed with their key (the proposal in authority key
  rotation §4.4). Plan (ii) for production. The design works with (i)
  (`docs/design/authority-key-rotation.md` §8 Q1). Keep Ed25519 (Q2).

**K3. Node CA lifetime and OPS-36 interim path** (OPS-05 Q3, OPS-36) **[SEC]**, cheap. **Decided 2026-12-05: the interim procedure, owner as tracker (batch A). The three-year default is built** ([#974](https://github.com/Shapehost/shapebox/pull/974)): new CAs from `shapebox node-ca-init` (`--validity-years` 1 to 3), a fenced restore and the Compose initializer last three years; existing CAs keep their date; the 60/14-day alerts are unchanged. The lab drill of the runbook's host half is still to book.
Is the one-year CA, followed by a new CA, revoke and re-enrollment before expiry, the accepted interim procedure? Who tracks each installation's expiry date?
Blocks: OPS-36 (high).
- Accept the interim procedure and name a tracker: no code, and an outage at the switch (capacity reaches zero).
- Raise the default lifetime now: helps only new CAs.
- Wait for K2b/K3 rotation: no interim path in the meantime.
- **Recommend accepting the interim procedure.** Name the owner as the tracker, keep the 60/14-day alerts (#696), book the
  [runbook](runbooks/node-ca-replacement.md) lab drill, and raise the default lifetime to 3
  years in a later slice.

**K4. Rotation mechanics** (OPS-05 Q4, Q6, Q7) **[SEC]** Q4/Q6, cheap. **Decided 2026-12-05: as recommended (batch A). Q4 and Q7 are built for the node CA** ([#1000](https://github.com/Shapehost/shapebox/pull/1000)): `shapebox node trust-stage` delivers a new CA to a node, and `node-ca-rotation cutover` refuses until every non-revoked node reports it, except `--exclude` nodes recorded with the cut-over. Q6 has an [advisory takeover warning](runbooks/alerts.md#shapeboxauthorityrotationdue). Verified rotation across restart remains open.
- Q4, new CA delivery: node-local operator command (proposed), or CP-delivered signed by the old CA. **Recommend node-local.** It keeps "never fetch trust roots".
- Q6, takeover follow-up: enforced deadline, or alert only. **Recommend alert only** for beta (proposed).
- Q7, laggards: refuse cut-over until every node reports, or sign per node. **Recommend refuse, with named exclusions** (proposed).

**K5. Fenced restore key disposition** (OPS-05 Q5, Q5a, Q5b) **[SEC]**, cheap. **Decided 2026-12-05: as recommended (batch A). Q5a is built** ([#974](https://github.com/Shapehost/shapebox/pull/974)): `restore --mode fenced` refuses without `--source-execution-key retained|compromised` and names both choices. Q5b has an [offline receipt procedure](runbooks/disaster-recovery.md#suspected-source-signer-after-fenced-restore).
- Q5 base: verify the bundle in custody (`verify-key-bundle`) instead of opening it on the target. **Recommend accept.** #698 already does this.
- Q5a: `--source-execution-key` defaults to `retained`. Options: default `compromised`, or require the flag. **Recommend requiring the flag.** Forgetting it after a compromise silently keeps the old key as verify-only.
- Q5b: a supported way to change the disposition later. **Decided yes, as a later slice.** The command prepares a separate receipt for review when a retained signer becomes suspect.

**K6. K7 successor key in beta** (OPS-05 Q8) **[SEC]**, costly. **Decided 2026-12-05: no K7 in beta.**
Have a dormant fleet-wide trust-replacement key, or visit every node as root after an execution-key compromise?
- With K7: faster recovery, and a new key that outranks K1 and must be held.
- Without K7: slow recovery for a small fleet, with no extra trust root.
- **Recommend no K7 in beta.** The fleet is small, and every new root key adds custody work under K2.

**K7. Anti-rollback policy** (REL-05 Q1–Q6) **[SEC]** Q1–Q3, cheap. **Decided 2026-12-05: as recommended.**
- Q1, epoch bumps: signed by the release key, and each must name a published advisory once REL-01 exists. No second approval for beta.
- Q2, override: node root may lower the floor, typed and recorded host-local, to the target's epoch (proposed).
- Q3, fleet enforcement: report only for beta (proposed), with artifact-policy revocation as the lever.
- Q4: exempt `REV_S3` and older nodes while the M5 sequence uses them. This now includes `REV_S4`, which is a backport onto `REV_S3` (#785).
- Q5/Q6: no node memory of CP epochs and no signed freshness statement in beta; REL-05 stays partial.
- Reason: everything above report-only needs INS-01 U2 and the K1 key, which do not exist yet (`docs/design/release-anti-rollback.md` §6).

**K8. Audit log security design** (SEC-07 Q1b, Q2, Q3, Q3b, Q5, Q8, Q11, Q12) **[SEC]**, rank 11. **K8 decided on 5 December 2026. The owner confirmed legal approval for Q3b on 14 December 2026.**
Blocks: SEC-07 (high, conditional blocker), slices S2, S5, S6.
- Q8, implement or accept: implement S1–S4 (S1 and the first producers are built by #715), accept as "auditable, not tamper-evident", or accept SEC-07. **Recommend implementing.** Most of the cost is already paid.
- Q11, fail closed (built) or open. **Recommend closed.** It keeps "no action without its event" (`docs/design/audit-log.md` §8).
- Q12, database role split. **Recommend yes.** Without it the S1 triggers stop only bugs.
- Q2, anchor target. **Recommend a WORM bucket with a put-only credential,** decided with K3/D-05. No full sink in beta.
- Q3 sets 400 days for audit events and a separate 90-day policy for planned side-table values. Under [Q3b](design/audit-log.md#44-personal-data-and-gdpr-style-deletion), pseudonymous audit events may remain after account deletion until 400 days after each event occurred. Deleting the account does not restart the clock. The approval covers only those events.
- Q5: owners and admins read their own project's events, with operator-only fields (proposed direction; slice S5).
- Q1b: a new epoch and key after a DR restore (proposed).

**K9. Audit log operational** (SEC-07 Q4, Q6, Q7, Q9, Q10, and OPS-12 Q4), cheap. **Decided 2026-12-05: the proposals (batch A).**
**Recommend the proposals:** checkpoints every 5 min or 10,000 events; no read auditing; the §4.2 refusal list with 60 s suppression; no host-local receipts in the chain; no two-person approval in beta. For outbox prunes (OPS-12 Q4), use the counter until SEC-07 S6.

### Storage and retention

**S1. Object store contract** (D-05, SEC-03, SEC-04, SNP-02, SNP-04, SNP-06/13 Q1, SNP-55, OPS-03) **[SEC]**, top 3. **Decided 2026-12-05: as recommended.**
Blocks: blocker 5 (SEC-03); SEC-04, SNP-02, SNP-04 (high); OPS-03 off-site copy; OPS-19.
- Provider: MinIO in a VM (lab now) or Hetzner Object Storage (later). **Recommend both,** as the 23 Nov proposal says. Qualify each with `TestContractMultipartCleanupOwnedOnlyOnRealS3`, and keep MinIO's `stale_uploads_expiry` on (#707).
- SEC-03 covers disk publications under the beta trust statement, with client-side encryption required before GA. **14 December 2026, [M5-06 Q3](design/m5-06-durable-suspend-fenced-recovery.md#25-encryption-and-key-custody).** Encrypt real guest memory before any upload, including lab runs. Keep remote suspend disabled until key management is ready. Each deployment controls its own external key manager, separate from object storage (Q4). Provider integration, rotation, revocation and recovery still require implementation and verification.
- SEC-04: **recommend requiring versioning** (`require_bucket_versioning`, #702). Object lock only for the audit anchor bucket. Narrow node credentials once collectors are recorded.
- Costly part: encryption, once chosen, is a stored-format commitment.

**S2. Publication credential holders** (SNP-06/SNP-13 Q2–Q6), cheap. **Decided 2026-12-05: as recommended (batch A).**
**Recommend:** Q2 option A (the default); Q3, the operator rotates a revoked node's credential within 24 h, and `credential_rotation_due` only alerts; Q4, report the access-key-ID digest; Q5, no automatic reassignment (moves stay an administrator's act); Q6, `"enforce"` becomes the default only after S3 has lab evidence.

**S3. Recovery objectives and retention** (D-06, OPS-03, OPS-06, OPS-12 Q2/Q3/Q5, OPS-14), top 7. **Decided 2026-12-05: "you generate, I confirm" (batch A); the measurements and the proposal are still to do, so D-06 stays open.**
**Recommend "you generate, I confirm":** the coordinator proposes the RPO/RTO, the backup retention (the job has no defaults), the runtime-event and terminal-operation windows, and the outbox alert size from lab02 measurements. OPS-12 Q1: no outbox consumer in beta (proposed). Confirm also that node state is re-enrolled or lost, not backed up (OPS-03).

**S4. Damaged checkpoint product questions** (CKP-10 Q1, Q2, Q4, Q7), cheap. **Decided 2026-12-05: as recommended (batch A); Q4e (D5 persistence) on 2026-12-06: "3 diagnoses, 10 min apart (Recommended)".** Q2 drops the reset slice S7 for beta. The Q4 periods are configuration with these defaults, built in the CKP-10 S1 slice ([checkpoint damage](operator/checkpoint-damage.md#configuration)).
**Recommend:** Q1, the tenant sees a class-level reason and the disposal receipt hash; Q2, no reset in beta (delete is the only exit; reset can be added later); Q4, the proposed periods (7 days for operator disposal, 30-day forensic hold, 15-minute plans, at least 1 year for receipts); Q7, charge a platform account while the checkpoint awaits an operator, so tenants do not pay for an operator queue.

**S5. Damaged checkpoint security questions** (CKP-10 Q3, Q5, Q6, Q8, Q10) **[SEC]**; part of top 8 (reviewer). **Decided: Q6 on 2026-12-05 (batch C: no old-boot recovery until the reboot contract review); Q3, Q5 and Q8 on 2026-12-06: "Accept all three (Recommended)", as recommended below.** On 2026-12-27 the owner chose a separate operator-only hold for a damaged ownership journal (Q10). No automated disposal, record deletion or storage release is authorized.
**Recommend:** Q3, a second administrator for D4 and D7 (proposed); Q5, open an incident with maintenance mode, but allow a cold restart from the source pair (proposed); Q6, no old-boot recovery (S6b) until the reboot contract review; Q8, a content match is enough for existing checkpoints, and a disk-seal digest for new ones in a later slice (costly: a new on-disk record).

**S6. Checkpoint accounting residuals** (CKP-38, CKP-104, CKP-02 Q6, CKP-103, CKP-29), cheap. **Decided 2026-12-05: as recommended (batches A, B, C): CKP-104 option B, CKP-103 abandon (a) for beta and (b) before GA.**
- CKP-38: **option 1** (#601). The completed delete receipt is the storage release, and `disk_released_at` stays NULL.
- CKP-104 and CKP-02 Q6: **accept and document for beta.** Holds stay counted. A CP release based on a node-root claim is new authority. **Follow-up decided 2026-12-05: gate the revoke; built in [#957](https://github.com/Shapehost/shapebox/pull/957).** `shapebox user node-revoke` refuses (`checkpoint_holds_remain`, naming the count) while the node holds checkpoint storage, unless `--accept-checkpoint-hold-leak` is passed, which is recorded with the revoke and in `node.revoke`; `--reason compromised` is never refused. Deletes on a revoked node stay admitted ([nodes](operator/nodes.md#checkpoint-holds-block-the-revoke), [design §6](design/checkpoint-revoked-node-release.md#6-decided-option-b-with-a-revoke-gate-5-december-2026)).
- CKP-103: no helper-refusal settlement once an execution row exists (it rests on the CP's never-granted fact). No destructive abandon for beta. The [abandon design](design/checkpoint-resume-retirement-abandon.md) (Proposed, Q1–Q8) found that typing the listed permanent failures gives them no exit. A refusal only settles back to `resuming`. Every retirement of the same attempt then fails the same way, because the cause is the helper's configuration or build, or the immutable resume command (compatibility, which includes a reboot, or network residue). The one exception is a wrong version 2 provenance digest. **So the real question is the abandon** (Q2: recommend (a), teardown-only as an accepted risk for beta, and (b), a fenced abandon with a 30-day forensic hold and two administrators, before GA). Type only that digest case (Q8).
- CKP-29: **accept the bounded 409 residual.** Nothing is lost or applied twice.

**S7. Storage decisions for beta.** On 5 December 2026 the owner chose explicit deletion (SNP-24), accepted the SNP-33 caps and agreed to document the accepted SNP-34 and BRW-30 limits for tenants and in the backup and WAL retention note.
**14 December 2026, [SNP-25](security/findings-register.md#snp-25).** This replaces the earlier restriction on offline capture. “Allow snapshots of cleanly stopped machines only. Keep both disks together on the source host. Exclude running memory, live capture and application consistency guarantees.” See the [operator guidance](operator/snapshot-storage-trust-statement.md#beta-snapshot-scope).

**S8. Restore of a corrupt publication** (SNP-56 (a), LW9 Q4), cheap. **Decided 2026-12-05** (batch C): a
typed terminal failure only for `integrity_mismatch` and `store_missing`, after about 5 attempts, released
through the abort path. **Built** ([#963](https://github.com/Shapehost/shapebox/pull/963), see [SNP-56](security/findings-register.md#snp-56)): the node reports
each failed import; the control plane counts consecutive terminal-class failures (other classes neither count
nor reset) in `publication_restore_failures` (migration 0089); the fifth requests the ordinary publication
restore abort, whose drain, helper receipt and completion release the holds, and the restore operation ends
`failed` with the class. No new release authority. Lab evidence is still A6 on a node with this change.
**Decided 2026-12-06:** LW9 A8b holds its restore past grace with a class that never counts (a store partition of
the node agent alone, `backend_unavailable`/`store_unreadable`/`timeout`) instead of the A6 tamper; its driver is
written and pinned, not yet run on lab02 (runbook prerequisite F-6, `lw9-store-partition.sh`).

### Networking

**N1. Guest egress model** (SEC-06, SEC-25), top 6 **[SEC]**. **Decided 2026-12-05: (a)/(a) for a capped beta, as recommended.**
- DNS: (a) accept 1.1.1.1:53 as is; (b) a forced per-node resolver with logging; (c) a per-project domain allowlist; (d) nft-only rate and size bounds.
- 80/443: (a) open with limits and abuse handling; (b) an allowlist through an SNI/Host proxy; (c) closed by default; (d) a forced logging proxy.
- **Recommend (a)/(a) for a capped beta.** Per-guest packet and flow limits already bound tunnel bandwidth (#410, #705). Choose (b) before an open beta. Changing it later changes policy fingerprints, so that later change is costly.

**N2. Smoke and limiter residuals** (SEC-59, SEC-75), cheap if accepted. **Decided 2026-12-05: as recommended (batch A).**
- SEC-59: **decided (coordinator, 3 December 2026): option B, no policy change.** Fixed in source on the integration branch by [#894](https://github.com/Shapehost/shapebox/pull/894): each deny probe also proves its own flow reached the claim chain that drops it, counted by a deny-phase-only table; policy fingerprints are unchanged and `icmp_error_drops` is not needed (threat model §5 item 19). A release built from a base with the fix may set `qualification_allow_probe_retry`. REV_S5 does not contain the fix: there, keep the opt-in off.
- SEC-75: **keep one-way UDP held to `new_connections_per_second`** for beta. First-packet charging changes every `namespace_policy_sha256` and needs a migration (costly).

**N3. Interrupted-create safety rules** (LNX-18, LNX-19, CKP-02 Q2) **[SEC]**, rank 12. **Decided 2026-12-05: both (a) and (b), and the LNX-19 candidate rule.**
Blocks: LNX-18 (high; a host stays fenced, with no supported action), LNX-19, CKP-02 T-slices.
- LNX-18 (a): pin an identity before the first kernel object. A clean fix, but it does not help hosts that already have the window.
- LNX-18 (b): a by-name removal rule (owner lock, dead-helper proof, no helper child). Works on existing hosts, and rests on an attestation.
- **Recommend both:** (a) for new creates, and (b) with an operator evidence record for existing hosts, which is the CKP-02 §5 path.
- LNX-19: **accept the candidate rule.** A zero-length start intent may be unlinked under the owner lock; a zero-length started record stays refused.

**N4. Preview domain checklist** (SEC-08, D-04, BRW-01, [runbook](runbooks/preview-domain.md)) **[SEC]**. The 5 December decision includes previews in beta scope. As clarified on 13 December, each installation chooses its own dashboard address and can leave previews disabled. An operator enabling previews chooses a separate registered domain for tenant apps and completes this checklist. No domain is a project-wide default.
**Recommend:**
- a dedicated registrable domain on a multi-year registration with auto-renew and a registrar lock;
- PSL private-section registration started now, since it is slow to reach browsers;
- one wildcard A/AAAA record and nothing else under the base;
- DNSSEC, CAA (`issue`, `issuewild`, `iodef`) and CT monitoring;
- DNS-01 issuance with a credential scoped to that zone only;
- a certbot deploy hook that copies the key with `install -m 0600`;
- alerts to the on-call channel (O1);
- no HSTS preload;
- reissue to the same project after a restore (acceptable, because hosts are derived).
Cost: the domain choice is costly later, because cookies and links bind to it.

**N5. Direct SSH gateway** (GOV-02, M7-06), cheap. **Decided 2026-12-05: no gateway for beta (batch A).**
**Recommend no gateway for beta.** Terminal, exec and files already go through the API, and a gateway adds an SSH CA (D-04) and a new boundary (register "Questions a human must answer").

### Upgrade and release

**U1. Node upgrade policy core** (INS-01 Q1, Q2, Q3, Q5) **[SEC]** Q1/Q2, top 4. **Decided 2026-12-05: the design's proposals (batch A).**
**Recommend the design's proposals** (`docs/design/node-service-upgrade.md` §6):
- Q1: a CP-signed authorization under the online execution key, class (i) exempt, no online re-check at apply;
- Q2: automatic rollback only before admission reopens, and the CP also records the floor (cheap to add with U2);
- Q3: never restart running machines;
- Q5: N/N−1, with N−1 allowed until the next release.

**U2. Upgrade scope extras** (INS-01 Q3b, Q4, Q6, Q8, Q9) **[SEC]** Q3b/Q4/Q6. **Decided 2026-12-05: as recommended (batch A); the Q8 reboot window needs a slot the owner agrees (M6).**
**Recommend:** Q3b, allow a cold boot under a new helper on the same boot with a completed authorization, but not across a reboot until the reboot contract review; Q4, no suspended carry in beta (proposed); Q6, insert-only templates (proposed); Q8, a U5 reboot window after M5 W6; Q9, keep all old releases until an explicit prune, and no CP authorization for prune.

**U3. Failed installation teardown** (CKP-02 Q1, Q3, Q4, Q5, Q7; Q2 is in N3, Q6 in S6) **[SEC]** Q4. **Decided 2026-12-05: the proposals (batch A).**
**Recommend the proposals:** Q1, always archive, purge only under a retention period, and the owner holds the key and ticket; Q3, retain the 61002 account; Q4, a reviewed record with `cp_unverified`, and revoke after the host teardown (T3 waits on this); Q5, `--plan-sha256` plus `--confirm HOSTNAME`; Q7, yes, the same tool becomes the healthy-node uninstall later.

**U4. OOM and runtime-loss policy** (INS-04, INS-37, INS-40), mixed. **Decided 2026-12-05: as recommended.**
**Recommend:**
- keep overcommit at 1.0 and manual restart for beta;
- render `OOMPolicy=continue` by default in the next upgrade slice (it invalidates plans anyway);
- no compute release before a stop proof (INS-40), so `runtime_lost` waits for a design;
- size H from the OOM drill before `helper_memory_limit` leaves the lab.
Cost: an `exit_class` wire change is costly.

**U5. Beta release policy** (REL-03, REL-07, REL-08). **Decided 14 December 2026.**
- Ship the control plane and node together in the signed release archive.
- Only the latest beta receives fixes. No backports to earlier betas.
- Initially support one qualified Linux distribution and kernel combination. The observations in [supported versions](supported-versions.md) do not select or qualify the release pair.
- Give operators 30 days’ notice before a planned end of Linux or Firecracker version support. For urgent security changes, give immediate notice. This does not extend the earlier beta’s fix window.

### Authentication and IdP

**A1. IdP, MFA strength and password sessions** (INS-02, INS-05, INS-13, D-04) **[SEC]**. **Decided 2026-12-05: as recommended; on 13 December the owner clarified that no shared login provider is in use.**
Blocks: INS-02 and INS-05 (high).
- Choose the organizational IdP and its `acr`/`amr` values (candidates in `docs/operator/authentication-policy.md`).
- `password_sessions`: `allow`, `refuse_platform_admin` or `refuse`. The refuse modes stop `shapebox user` administration and local-recovery login.
- **Recommend:** pick the IdP the owner already uses; require MFA `amr` for platform administrators; keep `allow` until the IdP is qualified, then `refuse_platform_admin`. CLI OIDC login and invitations follow, and reactivation needs an administrator. INS-13: revoke sessions on the next IdP check.

**A2. Membership and operator capabilities** (SEC-24, SEC-76, the K2b retire note from #725, BRW-28), cheap. **Decided 2026-12-05: as recommended (batch A).**
**Recommend:**
- SEC-24: yes, owners and admins may revoke another member's desktop;
- SEC-76: accept the operator stop path as a helper-socket capability (availability only);
- K2b retire note: accept as documented;
- BRW-28: trust the signed issuer, with no extra scalar comparison.

### Operations and on-call

**O1. Alert channel and on-call** (OPS-04), cheap. **Decided 2026-12-05: as recommended (batch A).**
Blocks: OPS-04 (high, conditional blocker).
**Recommend one Alertmanager receiver** (email plus a push app) to the owner as sole on-call for beta, paging on critical only. Tracing (#695): no exporter in beta; logs keep the trace context.

**O2. Lab windows and physical acts** (OPS-19 DR drill, OPS-36 CA drill, INS-01 U5 reboot, D-01 Hetzner token, TST-027), cheap. **Decided 2026-12-05: in part:** the DR and CA drills and the soak go right after W6, only in a slot the owner agrees in advance (M6). **The Hetzner token and TST-027 stay open.**
**Recommend** booking the DR and CA drills together after M5 W6. Send the Hetzner API token through a secret prompt, not chat. Use a dedicated Colima profile for TST-027.
Closed: the W1″ C.2 Mac lid. C.2 passed under the user's `disablesleep 1` deviation
([#768](https://github.com/Shapehost/shapebox/pull/768); see [decided](#decided-since-the-27-nov-brief)).
The ‴ windows are M5 below.

### M5 lab track

These come from the owner-decisions list of the REV_S4 plan,
[#785](https://github.com/Shapehost/shapebox/pull/785) (merged `c177c6b3`; its D1–D6). D1, D2, D4 and D6
are [decided](#decided-since-the-27-nov-brief). D3 was resolved by the recovered free space, not by a
decision. D5 (M4) was decided on 2026-12-05. M6 and M7 are lab-infrastructure items that are not in #785.

**M1. M5-H2 for the `REV_S4`/`REV_T4` helper pair** (#785 D1; step 5). **Decided** on 28 Nov: "Approve M5-H2"
([decided](#decided-since-the-27-nov-brief)). W1‴ C.2 then passed (#794).

**M2. M5-H5 lab01-exclusion approval for the A.P of the REV_S4 windows** (#785 D2). **Decided** on 28 Nov:
"Extend to M-C, W2‴, W3‴ (Recommended)" ([decided](#decided-since-the-27-nov-brief)). M-C's MC-R r4 and W2‴
passed A.P under it. The approval names only M-C, W2‴ and W3‴. It does not cover the A.P of W4‴, W5‴ or W6.

**M3. Lab host disk** (#785 D3). **Resolved, not decided.** About 265 GiB is free now (the coordinator's
step 7 gate before W2‴; [decided](#decided-since-the-27-nov-brief)). On 27 Nov it was about 109 GB, held
there by other tenants, mostly fiscal-central-pilot's postgres. No owner decision was taken, and none is
needed now.

**M4. Typed recovery for a suspend that fails after Pause** (#785 D5; [CKP-105](security/findings-register.md#ckp-105) follow-up), costly: CP state and wire. **Decided 2026-12-05: "Accept design proposals (Recommended)".** The design proposes Q1 and Q3; the answers to Q2, the Q3 evidence rule, Q4, Q5 and Q6 are the coordinator's recommendations, accepted as worded (the user was told and may override): Q1 a project writer; Q2 a tenant-visible reason; Q3 cgroup `io.max`, fallback `-tags ckp105fault`, with fault-build evidence counting only for S0; Q4 R3 rolls forward, R2 goes to the CKP-10 disposal; Q5 the tenant re-issues; Q6 the R4 disposal is the platform operator's only. Q6, second part (follow-up, 2026-12-05): "Delete only (Recommended)": after the R4 disposal the `recovery_required` machine leaves service only by delete, and the tenant recreates it.
The design is [`checkpoint-post-pause-recovery.md`](design/checkpoint-post-pause-recovery.md)
([#791](https://github.com/Shapehost/shapebox/pull/791), merged, status Proposed). It proposes option B (a typed
abort commanded by the CP) carried out as A (the helper resumes from paused), with D (`recovery_required`)
as the fallback. Slices S0–S5 need no human decision except Q3, and Q6 for S5. S6 is human only.
Blocks: nothing in `REV_S4`. Until it ships, an S3 stop means an abandon teardown and a reinstall, as M-C did.
The open questions, from the design's §8:
- **Q1. Who may admit the abort?** The S4 default is a project writer, as for the resume abort. The
  alternatives are the platform operator only, or automatic once the observation is R0/R1.
- **Q2. What is the tenant told?** The guest resumes with a clock jump. Should the failed suspend carry a
  tenant-visible reason, or a separate event?
- **Q3. Lab fault method for S0–S5.** The proposal is a cgroup v2 `io.max` write limit with a lab-only `io`
  delegation override, with a lab-only `-tags ckp105fault` build as the fallback. The owner also decides
  whether evidence from a fault build counts for S1–S5, or only for S0.
- **Q4. R2 and R3.** For R3, may the helper roll forward and rebuild the receipt? For R2, is typed
  collection of the partial publication allowed, or does it go to the CKP-10 operator disposal?
- **Q5. Who re-issues the suspend after an abort?** The tenant, or the CP once (with a new checkpoint ID
  and operation)?
- **Q6. Who may admit the R4 residue disposal (S5)?** It is irreversible. A project writer, or the platform
  operator only? And which existing path then returns the `recovery_required` machine to service?

**M5. The `disablesleep` deviation for the ‴ windows** (#785 D6). **Decided** on 28 Nov: "Yes, keep
disablesleep (Recommended)", for M-C, W1‴ C.2, W2‴, W3‴–W5‴ (and W6)
([decided](#decided-since-the-27-nov-brief)). **Still the user's to do:** run `sudo pmset -a disablesleep 0`. The last lab window ended on 6 Dec (W6 and step 15), and the coordinator reminded the user on 2026-12-06. It stays listed here until the user confirms it is done.

**M6. A UPS for the lab host**, cheap (money). Lab infrastructure.
The lab host lost power twice on 2026-11-28. Each outage changed lab02's boot, which ends every boot-pinned
route: each one cost a full revision and pins cycle
([runbook](runbooks/m5-lab02-installed-transition.md), "Accepted-boot revision (29 November, after the second
power loss)"). The outages shut off lab02, and the coordinator started it again at 08:16Z on 29 Nov.
Blocks: nothing directly. It lowers the risk to every remaining window (W3‴ to W6) and to the later soak.
**Decide** whether to put the lab host on a UPS. **Not decided (2026-12-05).** The owner said the lab host is dual-boot and is also used for Windows: a long window (the 72 h soak) must be agreed with the owner in advance, and cannot happen now.

**M7. Archive and retire lab01** (`agents-cloud-m0-01`), **optional**. **Decided 2026-12-05: keep it off as is.**
lab01 holds about 148 GiB allocated and carries about 36 GiB of growth commitment
([lab-host survey](reports/lab-host-docker-cleanup-and-virsh-survey-2026-11-19.md)). It has been shut off
since 2026-11-24. It is retained evidence under the runbooks, so retiring it needs its own archive or
retirement review, with an archive copy elsewhere first.
Blocks: nothing. The lab01 exclusion (M2) works around it at A.P.

**O3. Hardware and pins** (D-01, D-02, INS-03, LNX-17, SNP-04, CKP-08), costly (money). **Not asked on 2026-12-05; the 23 Nov answer (VMs only) stands.**
**Recommend keeping VMs only** (the 23 Nov decision). Rent one Hetzner dedicated host only when the two-host gates are the last beta blockers.

**O4. Control-plane HA** (OPS-22), cheap. **Decided 2026-12-05: a single CP for beta (batch A).**
**Recommend accepting a single CP for beta,** with a scheduled backup and the restore check (OPS-03).

### Process and governance

**G1. CI and branch protection** (GOV-01, #697), top 5. **Decided 2026-12-05: as recommended (batch A).**
At decision time #697 was open and `main` was unprotected. [G1 took effect on 14 December](ci.md#enabling-required-checks-and-branch-protection-human-step).
**Recommend:**
- merge #697;
- make the fast jobs required (`gofmt, vet, docscheck`, `unit tests`, `hostruntime source guards`, `promtool check/test rules`, the PostgreSQL `migrations` job) and keep the long jobs optional to save minutes (`unit tests (internal/checkpoint)` takes about 37 minutes, and `machines` about 15);
- protect `main` and `codex/network-retention-integration`, require PRs, and use a recorded owner bypass, because one maintainer cannot approve their own PRs.
All of this can be reversed in minutes.

**G2. Integration-branch review** (GOV-01 second half, #138, GOV-03), cheap to decide. **Decided 2026-12-05: yes, after W6.**
**Recommend:** freeze an M5 candidate SHA, review it by area against the register, then merge into `main` with a merge commit. Prune the stale bootstrap ref (GOV-03).

**G3. Security review and sign-offs** (SEC-01, reboot contract Q1–Q11, milestone sign-off template), top 8. **Decided 2026-12-05: the owner reviews and signs ("I review it myself"). Recorded as a limitation: a self-review, not an independent one.**
**Recommend:** name one external or second reviewer for the threat model §8 checklist and the reboot contract Q1–Q11 (most have a stated proposal). The owner signs each milestone exit with the template in the tracker.

**G4. Name and licence** (D-03, REL-04, REL-06), top 9. **Decided 2026-12-05: `bothy`, Apache-2.0, public GitHub.** **Name superseded 2026-12-07: Shapebox (first Shape Kiln, changed the same day; see [G6](#shapebox-rename-7-dec)); the licence and public-source parts stand.** **Recommend `bothy`** (or any pick, made now), Apache-2.0, with source on public GitHub (this meets the noVNC MPL-2.0 obligation). Costly later, because a rename is a reinstall (INS-01 Q7).

**G5. Disclosure** (REL-01), top 10. **Decided 2026-12-05: as recommended (batch A).** **Recommend** GitHub private vulnerability reporting, a 5 business-day acknowledgement and a 90-day window, entered in `SECURITY.md`.

### Shapebox rename (7 Dec)

**G6. Rename to Shapebox: how far the rename reaches** (D-03, INS-01 Q7), costly. The name is
decided (2026-12-07, above): first Shape Kiln, then, the same day and before anything was renamed,
Shapebox. The owner's words: "we are not going to use Shape Klin  as domain, but if you did not
changed already we can change to Shape Box" (verbatim), then "Shapebox / shapehost/shapebox" and
"shapebox (Recommended)". The [rename design](design/rename-shapebox.md) inventories every use
of the old name by class and plans 12 PRs. **Decided 2026-12-07: Q1–Q8 as below; Q9 done
2026-12-09 (owner confirmation).** Each answer is quoted verbatim.

1. **Q1 organisation, repository and module path.** **Decided: "Shapebox / shapehost/shapebox"**
   (first "github.com/shapehost/shape-kiln"). Organisation `shapehost`, repository `shapebox`,
   module path `github.com/shapehost/shapebox` = the GitHub path (no vanity domain).
2. **Q2 on-host prefix.** **Decided (with Q4): "shapebox (Recommended)"** (first "Rename to kiln
   (Recommended)"). `shapebox-node.service`, `/opt/shapebox-node`, `SHAPEBOX_*` variables,
   `shapebox_*` metrics, account `shapebox-cp`.
3. **Q3 no install carries over.** **Decided: "Yes, reinstall (Recommended)".** The rename
   release is a fresh reinstall for nodes and the control plane: no compatibility shims, dual names
   or migrations (lab01 is off, lab02 torn down, no production install exists).
4. **Q4 on-host names: rename or keep as internal names.** **Decided (with Q2): rename**, with the
   `shapebox` prefix. Operators see them in `systemctl`, paths, the journal, metrics and alerts.
5. **Q5 signed-format domain separators.** **Decided (Q5–Q8 together): "Accept all
   (Recommended)".** The 119 internal `agents-cloud/<name>/vN` constants stay frozen as opaque
   protocol identifiers with a guard that lists them; new formats use `shapebox/<name>/vN`. The guard
   also lists the other hashed separators in [design §4.3.3](design/rename-shapebox.md#433-signed-and-hashed-domain-separators-format).
6. **Q6 release manifest.** **Decided: "Accept all (Recommended)".** Manifest format 4 changes the
   signed product (`shapebox`) and the signature domain (`shapebox/release-manifest/v1`) together,
   with a new bootstrap verifier; the pinned verifiers stay as they are.
7. **Q7 daemon binary names.** **Decided: "Accept all (Recommended)".** `control-plane`,
   `control-plane-recovery`, `node-agent` and `guest-agent` keep their names; only `vmctl` becomes
   `shapebox`.
8. **Q8 guest-visible names** (the workspace journal directory, the guest PTY slice, the image
   banners). **Decided: "Accept all (Recommended)".** Renamed at the next planned image rebuild,
   which needs a lab boot qualification.
9. **Q9 name clearance.** **Done.** The owner confirmed the trademark, domain and organisation
   checks for "Shapebox" on 2026-12-09; transferred to `Shapehost/shapebox` and public 2026-12-10.

Owner actions, all done: Q9 (2026-12-09); the `Shapehost` organisation and `shapebox`; the
transfer and going public (2026-12-10, before R8–R10, the owner's choice; see the
[rename plan](design/rename-shapebox.md) §6).

### Accepted-risk proposals awaiting acceptance

51 rows were `accepted-risk-proposed`. **Decided 2026-12-05 (batches B and C): accept all as recommended.**
49 rows are now `accepted-risk` in the register ("accepted by the owner 2026-12-05"); BRW-31 is fixed through
[#772](https://github.com/Shapehost/shapebox/pull/772) instead, and CKP-37 is not an acceptance item. SEC-89
is accepted as is (members-visible) and CKP-116 as not reachable. Each can be reopened. The G3 review
(the owner's) can still reopen any of them.

| Group | Rows | Recommendation |
|---|---|---|
| Bounded abuse, capped beta | SEC-29, SEC-30, SEC-31 (loopback default), SEC-32, SEC-38, SEC-39, SEC-40, SEC-55 | Accept for a capped beta. Revisit with real load (SEC-28) |
| Trusted-node model | SEC-33, INS-20, BRW-29, LAB-27, INS-19, LNX-08 | Accept. It matches the threat model's trusted-enrolled-node assumption. Record it as a beta limitation |
| Revocation latency | SEC-34 | Accept the bounded intervals, and do not shorten them until soak data exists |
| Design confirmations | SEC-35, SEC-36, SEC-37, BRW-41, REL-13, LNX-06, LNX-07, SNP-36, SNP-37, AND-05, OPS-23, OPS-24, INS-21 (dev only), INS-22 | Confirm as designed |
| Tenant-visible residuals | BRW-30, SNP-34, BRW-32, BRW-33, BRW-35, BRW-36, BRW-37, BRW-38, BRW-39 | Accept and add one tenant-facing limitations page |
| Needs a small action, not acceptance | BRW-31 (escaped PTY descendants) | Fix BRW-31 with cgroup cleanup. Done in [#772](https://github.com/Shapehost/shapebox/pull/772): each PTY session runs in its own transient systemd scope (`agents-cloud-pty.slice`), killed through `cgroup.kill` on close, natural exit and agent restart. The coordinator chose a scope over the draft's `Delegate=yes` unit change (2026-12-06), so no rootfs builder or frozen builder pin changes; the guest-root residual stays under BRW-38. BRW-34 (epoch rotation on recreation, [#761](https://github.com/Shapehost/shapebox/pull/761)) and BRW-40 (archive packages, [#762](https://github.com/Shapehost/shapebox/pull/762)) were fixed instead of accepted and left this table |
| Other | SNP-33, SNP-35, CKP-29, CKP-38, BRW-28, OPS-22, LAB-26, LAB-28, LAB-29, SEC-89, CKP-116 | See S6, S7, A2 and O4. SNP-35 needs a product node-lost state later. The LAB rows are lab-only: accept. SEC-89 (member-visible collector pick under `"enforce"`): accept, or restrict to platform administrators; the register row gives both. CKP-116 (the drain refuses an ordinary-cleaned owner's shutdown records, a shape the product cannot produce): accept as not reachable, or add the verifier dispatch now |
| Not an acceptance item | CKP-37 | Needs a fresh installed transition acceptance, not a decision |

## Cheap now vs costly later

- **Cheap and reversible, decide this week:** G1, G5, O1, K3, K4, K5, K9, S2–S4, S6, S7, N2
  (accept), N5, U1, U2, U3, A2, O4, the accepted-risk table, and the soak and lab windows. M1, M2 and M5
  are decided, and M3 is resolved. All of these were decided on 2026-12-05, except U5 and the parts of O2
  listed below.
- **Costly or irreversible, decide deliberately:** K1 (the release trust root), K2 when it
  moves beyond files, K6 (a new root key), G4 (install paths and module path), S1 encryption
  (stored format), N1 if tightened later and SEC-75 (policy fingerprints and migrations),
  S5 Q8, U4 `exit_class` and M4 (on-disk, CP state and wire formats), the N4 domain, and O3 and M6
  (money). M7 is optional.

## Owner decisions on 26 December 2026

- **M6-02.** The signed native RFB viewer may qualify for beta after
  [installed acceptance](runbooks/android-managed-acceptance.md#beta-viewer-acceptance).
  Measure frame rate and interaction on the installed system. Disclose
  the two-second minimum capture interval, separate typing action and
  absence of audio, clipboard and multi-touch.
- **Test capacity.** The operator may provision disposable Scaleway
  servers for testing and delete them afterward. Keep existing lab holds,
  retained artifacts, installation checks and fencing restrictions in force.
  Record deadlines, costs and cleanup for each allocation.
- **S08.** A separate operator coordinator uses existing administrator
  authentication. Keep administrator credentials off the node and apply
  offline. For resource envelopes, check the stopped stack and resource
  continuity together, then verify the full running generation before
  release. For modern rollback, keep the pending marker absent and require
  [independent control-plane proof](design/upgrade-report.md#operator-coordination-on-26-december)
  of the restored source generation and restart.

## Still open after 5 December

- **A1 IdP name.** The owner confirmed on 13 December that there is no shared login provider. Choose one and verify MFA claims before requiring it.
- **G6 Q9 name clearance: done** ([Shapebox rename](#shapebox-rename-7-dec)): the owner confirmed the checks for "Shapebox" on 2026-12-09; the repository was transferred to `Shapehost/shapebox` and made public on 2026-12-10.
- **N4 domain name.** Each operator supplies their own domain. Verify site separation before DNS or public exposure.
- **K8 Q3b resolved on 14 December 2026.** The [approved scope](#keys-and-custody) is limited to pseudonymous audit events after account deletion. [S6 enforcement](design/audit-log.md#8-implementation-status) remains open.
- **M6 UPS.** Not decided. The lab host is dual-boot, so every long window (the 72 h soak, the U5 reboot window) needs the owner's agreement first.
- **Soak and the DR and CA drills.** M5 W6 is done (6 Dec); they wait only for a slot the owner agrees in advance.
- **`sudo pmset -a disablesleep 0`** on the Mac, the user's own step after the last lab window (6 Dec). The coordinator reminded the user on 2026-12-06; listed until the user confirms.
- **D-06 (S3).** The coordinator measures on lab02 and proposes; the owner confirms.
- **O2:** the Hetzner API token (through a secret prompt) and TST-027. **O3:** not asked; the 23 Nov answer (VMs only) stands. **U5:** decided on 14 December above.
