# Security reviewer packet (threat model, G3)

Status: **packet only. Nothing here is a review, an acceptance or a sign-off.**
Its purpose is that the reviewer named under decisions brief G3 can start on
day one without having to find their way around the repository first. It
gathers what the review needs and links to where each item is kept. Record
outcomes in the [findings register](findings-register.md), the
[threat model](threat-model.md) and the
[tracker](../implementation-tracker.md), not here.

- Base: `origin/codex/network-retention-integration` at `4e7d8ff5` (PR #828
  merged, 30 Nov 2026). This is not `main`.
- Why a review: the M7 exit gate requires a "reviewed threat model"
  (`docs/implementation-tracker.md:558`). Proposed beta blocker 1 is
  [SEC-01](findings-register.md#sec-01), "Human security review of threat
  model not done" ([register row](findings-register.md#sec-01)). The threat model
  says it "must not be cited as a completed security review"
  (`docs/security/threat-model.md:3-7`).
- Who: the owner. On 2026-12-05 the owner answered G3 with "I review it
  myself": the owner is reviewer and signer for beta. This is recorded as a
  limitation, a self-review rather than an independent one. Decisions brief
  item 8 had recommended "Name a reviewer and a date; give them the threat
  model §8 checklist and the two designs" (`docs/decisions-brief.md:155`), and
  G3 "one external or second reviewer" (`docs/decisions-brief.md:449-450`).

## 1. What the review is asked to produce

1. A pass over the [threat model](threat-model.md) against its §8 checklist
   (`docs/security/threat-model.md:330-338`). §9.5 maps each checklist line to
   its evidence and to what is still open.
2. Answers to the security-design questions that wait on a reviewer:
   - the multi-generation reboot contract, Q1–Q11
     (`docs/design/multi-generation-reboot-contract.md:1115-1133`). Its steps 3
     and later must not merge without them (`:3`);
   - damaged-checkpoint recovery, CKP-10 Q3, Q5, Q6, Q8 and Q10
     (`docs/design/checkpoint-damaged-recovery.md:522-625`; brief S5): the
     owner decided all five (Q6 on 5 December 2026, Q3, Q5 and Q8 on 6 December, Q10 on 27 December),
     so the reviewer confirms or reopens each answer. Q3: a second, distinct
     platform administrator confirms the destructive D4 and D7 disposals.
     Q5: a D4 or D7 opens a security incident and puts the node into
     maintenance mode, while a cold restart from the source owner's pair
     stays allowed. Q6: no old-boot cold recovery until the reboot contract
     review. Q8: a content match authenticates existing checkpoints; a
     disk-seal digest for new ones is a later slice. Q10 requires a separate operator-only hold
     for a damaged ownership journal with no automated disposal. Preserve existing records and holds.
   - the audit log's security questions (brief K8, `docs/decisions-brief.md:227`;
     [design](../design/audit-log.md)).
3. A second look at all accepted risks in the live register (§6 below),
   reopening any that the review does not support (M7-06).
4. New findings. Add each one to the register with a proposed severity.
5. The sign-off record (§8 below).

## 2. Scope

**In scope.** The threat model's boundaries B1–B11
(`docs/security/threat-model.md:65-77`), the M5 checkpoint, transition and
reboot-recovery surfaces (threat model §9.2), and the code the threat model
names: the control plane, node agent, root helper, guest agent, relays and
gateways, the snapshot object store, the audit chain, control-plane recovery
and the Android runtime (`docs/security/threat-model.md:9-15`).

**Assumptions to confirm, not to test.** The host operator is trusted, and
the platform is not confidential computing (`docs/security/threat-model.md:45`).
An enrolled node is trusted only for its own assignments
(`docs/security/threat-model.md:42`). A platform admin is trusted for cluster
administration but is scoped by project membership
(`docs/security/threat-model.md:41`).

**Out of scope.** Production deployment, which needs a separate assessment
after beta (`docs/implementation-tracker.md:558`); the lab hosts and lab-only
tools (`cmd/lab-*`, `scripts/lab`); and the owner decisions in §5 below, on
which the review gives input but does not decide.

**Entry points.**

| Surface | Where it starts | Tests that cover it |
| --- | --- | --- |
| Browser API, CSRF, Origin, request limits | `internal/httpapi/server.go:139` (`ServeHTTP`) | `TestAuthzMatrixCoversEveryDispatcherRoute` (`internal/httpapi/authz_matrix_test.go:683`); `TestAuthorizationMatrixEveryBrowserAndNodeRoute` (`internal/httpapi/authz_matrix_integration_test.go:679`, PostgreSQL) |
| Node mTLS routes | `internal/httpapi/nodes.go:21` (`machineRequest`) | `TestAuthorizationMatrixCrossNode` (`internal/httpapi/authz_node_matrix_integration_test.go:339`); `TestAuthzNodeMatrixCoversEveryNodeRoute` (`internal/httpapi/authz_node_matrix_test.go:459`) |
| Node agent to root helper | `internal/localhelper/peer_linux.go:13` (peer UID); `internal/executiongrant/grant.go:205` (`Verify`) | SEC-15 restart-replay suites ([report](../reports/sec-15-grant-replay-restart-2026-11-27.md)) |
| Guest (untrusted) to host | `internal/guestprotocol/README.md`; the host network policy `internal/hostruntime/network_policy.go` | `docs/testing/fuzzing.md` (SEC-14); `internal/hostruntime/network_policy_adversarial_test.go` |
| Preview origin | `internal/previewgateway/gateway.go:156` (`ServeHTTP`) | B8 rows of the threat model |
| Metrics listeners | `internal/metrics/http.go:48` (`ValidateListen`) | B11 rows |
| Host paths built by the helper | [host path inventory](host-path-inventory.md) | `TestHostPathInventoryGuard` (`internal/hostpath`) |

## 3. Suggested first day

1. Read the threat model §1–§3 (assets, actors, boundaries), then §5 (the
   explicit list of open threats) and §9 (the 30 Nov refresh).
2. Read the [register's beta blockers](findings-register.md#beta-blockers-proposed)
   (`docs/security/findings-register.md:116-137`) and the conditional blockers
   after them.
3. Skim the two designs that wait on you: the
   [multi-generation reboot contract](../design/multi-generation-reboot-contract.md)
   (§4 authority model, §6 threat analysis at `docs/design/multi-generation-reboot-contract.md:877`, §9 questions at `:1115`)
   and [damaged-checkpoint recovery](../design/checkpoint-damaged-recovery.md)
   (§5 safety rules, §6 questions at `docs/design/checkpoint-damaged-recovery.md:520`).
4. Choose the boundaries you want to test yourself first. The authorization
   matrix and its guards are the broadest single check of B1–B3.
5. Book the lab dependencies in §7 with the coordinator, if you want to watch
   them or have them rerun.

## 4. Changes since the last review

No human security review has taken place, so there is no reviewed baseline.
The closest baseline is the threat model's last source sync, PR
[#732](https://github.com/Shapehost/shapebox/pull/732) (`2470503b`,
28 Nov 2026). The changes since then are in threat model §9.1. In short:

- **Audit** ([SEC-07](findings-register.md#sec-07), partial): new audit events
  for certificate rotation and recovery and for artifact-policy create
  ([#807](https://github.com/Shapehost/shapebox/pull/807)), and for password
  change, OIDC unbind, session revoke-all, transition policies and template
  registration ([#811](https://github.com/Shapehost/shapebox/pull/811)).
  Threat model §5 item 11 is rewritten.
- **Key custody** ([OPS-05](findings-register.md#ops-05), partial): a public
  custody identity for exported key bundles, checked by the scheduled backup
  ([#804](https://github.com/Shapehost/shapebox/pull/804)). §5 item 4 is
  rewritten.
- **Reboot inventory** ([CKP-06](findings-register.md#ckp-06), partial): four more
  record families are accepted in their writers' closed forms
  ([#806](https://github.com/Shapehost/shapebox/pull/806),
  [#813](https://github.com/Shapehost/shapebox/pull/813),
  [#817](https://github.com/Shapehost/shapebox/pull/817),
  [#821](https://github.com/Shapehost/shapebox/pull/821), which fixes CKP-99 and
  records the follow-up CKP-106). These are in the new §9.2.
- **Test strength**: SEC-15 part 4 mutants R06, R08 and R10 are killed
  ([#809](https://github.com/Shapehost/shapebox/pull/809)), and the host-path
  inventory classifies the `cprecovery` `.git` probe joins
  ([#808](https://github.com/Shapehost/shapebox/pull/808)).
- **Lab tooling only**: the M5 lab teardown routes (#802, #810, #814, #816,
  #820) and purge binding (#823). #802 adds two read-only helpers to product
  packages whose only caller is the lab teardown
  (`internal/m3teardown/m5_host_linux.go:411`).
- **Register**: no SEC or BRW row changed status in this window. CKP-99 was
  fixed and CKP-106 added.

Two changes are pending in other PRs:

- **Privileged Android container.** Audit slice M6-S4 adds the B10 threat-model
  row, the register row SEC-84 and the `M6-05.privilege_inside_microvm` checks
  in open PR [#852](https://github.com/Shapehost/shapebox/pull/852). Until it is
  merged, read threat model §9.3, #852's B10 row and audit G6.4
  ([audit](../reports/m6-m7-exit-gate-audit-2026-11-30.md)).
- **Open security PRs** at the base: SEC-07 S4, audit events for suspend and
  resume ([#836](https://github.com/Shapehost/shapebox/pull/836)).
  BRW-31 is fixed in source by a per-session systemd scope that kills escaped
  PTY descendants ([#772](https://github.com/Shapehost/shapebox/pull/772)).

For the full history before the sync, the register keeps every fix found in
review ([Findings fixed during review](findings-register.md#findings-fixed-during-review)).
Threat model §9.4 maps each fixed SEC and BRW row that §1–§8 do not name to the
place it backs.

## 5. Blockers and decisions the review touches

**Proposed beta blockers** with a security part
(`docs/security/findings-register.md:125-137`). The original 11 include two with
recorded dispositions. As of 14 December, five remain open and four
need lab evidence. See [the nine outstanding assignments](../plans/completion/README.md#proposed-blocker-routing)
and the [owner review handoff](../plans/completion/human-review.md).
Blockers 9–11 (DR, soak, capacity) are operational. The owner excluded a
direct SSH gateway from beta under [N5](findings-register.md#gov-02).
That decision resolves only the separate gateway clause of M7-06.

| # | Register | State | What the review contributes |
| --- | --- | --- | --- |
| 1 | [SEC-01](findings-register.md#sec-01) | open | This review |
| 2 | [BRW-16](findings-register.md#brw-16) | needs-lab-evidence (LW3) | Confirm the installed check is the right one |
| 3 | [SEC-25](findings-register.md#sec-25) | needs-lab-evidence (LW6) | §5 item 1; review the LW6 checklist |
| 4 | [SEC-02](findings-register.md#sec-02) | needs-lab-evidence (LW6) | §5 item 3; the limit defaults |
| 5 | [SEC-03](findings-register.md#sec-03) | accepted-risk for beta disk publications only | Confirm the scope of the [trust statement](../operator/snapshot-storage-trust-statement.md) and the separate [guest memory decision](../design/m5-06-durable-suspend-fenced-recovery.md#25-encryption-and-key-custody) |
| 6 | [REL-02](findings-register.md#rel-02) | open (K1 decided 2026-12-05; no key yet) | Custody review (brief K1) |
| 7 | [REL-01](findings-register.md#rel-01) | fixed (G5 policy in `SECURITY.md`; private vulnerability reporting enabled on the public repository 2026-12-10) | None beyond checking `SECURITY.md` |
| 8 | [INS-01](findings-register.md#ins-01) | open (brief #4, U1 decided 2026-12-05) | The upgrade authorization questions (brief U1) |

**[SEC] decisions in the decisions brief.** The owner decides them. Reviewer
input is requested where a design asks for it. On 2026-12-05 the owner decided
all of them as the brief recommends, and S5 Q3, Q5 and Q8 on 2026-12-06
("Accept all three (Recommended)"). The owner decided S5 Q10 on 2026-12-27. No shared sign-in provider has been chosen. Confirm the preview
site separately for each deployment that enables previews.

| Brief entry | IDs | Line |
| --- | --- | --- |
| K1 Release signing-key custody | REL-02, D-03/D-04, INS-01 Q7, REL-05 Q1 | `docs/decisions-brief.md:170` |
| K2 Authority key custody | D-04, OPS-05 Q1/Q2, SEC-07 Q1, OPS-03, CKP-02 Q1 | `docs/decisions-brief.md:182` |
| K3 Node CA lifetime and the OPS-36 interim path | OPS-05 Q3, OPS-36 | `docs/decisions-brief.md:193` |
| K4 Rotation mechanics | OPS-05 Q4, Q6, Q7 | `docs/decisions-brief.md:203` |
| K5 Fenced restore key disposition | OPS-05 Q5, Q5a, Q5b | `docs/decisions-brief.md:208` |
| K6 K7 successor key in beta | OPS-05 Q8 | `docs/decisions-brief.md:213` |
| K7 Anti-rollback policy | REL-05 Q1–Q6 | `docs/decisions-brief.md:219` |
| K8 Audit log security design ([Q3b scope confirmed on 14 December 2026](../design/audit-log.md#44-personal-data-and-gdpr-style-deletion)) | SEC-07 Q1b, Q2, Q3, Q3b, Q5, Q8, Q11, Q12 | `docs/decisions-brief.md:227` |
| S1 Object store contract | D-05, SEC-03, SEC-04, SNP-02, SNP-04, SNP-06/13 Q1 | `docs/decisions-brief.md:242` |
| S5 Damaged checkpoint security questions (decided 5, 6 and 27 December 2026) | CKP-10 Q3, Q5, Q6, Q8, Q10 | `docs/decisions-brief.md:258` |
| N1 Guest egress model | SEC-06, SEC-25 | `docs/decisions-brief.md:283` |
| N3 Interrupted-create safety rules | LNX-18, LNX-19, CKP-02 Q2 | `docs/decisions-brief.md:292` |
| N4 Preview domain checklist | SEC-08, D-04, BRW-01 | `docs/decisions-brief.md:299` |
| U1 Node upgrade policy core | INS-01 Q1, Q2, Q3, Q5 | `docs/decisions-brief.md:317` |
| U2 Upgrade scope extras | INS-01 Q3b, Q4, Q6, Q8, Q9 | `docs/decisions-brief.md:324` |
| U3 Failed installation teardown | CKP-02 Q1, Q3, Q4, Q5, Q7 | `docs/decisions-brief.md:327` |
| A1 IdP, MFA strength and password sessions | INS-02, INS-05, INS-13, D-04 | `docs/decisions-brief.md:346` |

The brief's N2 (SEC-59, SEC-75; `docs/decisions-brief.md:288-290`) is not marked [SEC], but it
changes deny-probe evidence and guest flow limits. The threat model lists
SEC-59 as §5 item 19. SEC-59 no longer waits on an accept-or-`icmp_error_drops`
decision: the coordinator chose option B on 3 December 2026 and
[#894](https://github.com/Shapehost/shapebox/pull/894) fixed it in source on
the integration branch without a policy or fingerprint change. REV_S5 does not
contain the fix and keeps the earlier guidance (the allow-probe retry opt-in
stays off).

## 6. Accepted risks

The 14 December register has 55 accepted risks
(`docs/security/findings-register.md:92`). The owner accepted
49 of the 51 original proposals in batches B and C on 5 December
(`docs/decisions-brief.md:497-514`, `docs/security/findings-register.md:207`).
Six further rows cover a single
control-plane process, disk publication, capped beta egress and
checkpoint accounting plus stopped-disk capture. The table includes each accepted ID once.

Two original proposals are outside the table. [BRW-31](findings-register.md#brw-31)
was fixed by [#772](https://github.com/Shapehost/shapebox/pull/772)
with an in-guest check pending. [CKP-37](findings-register.md#ckp-37)
remains the only proposed exception. It needs fresh installed transition
evidence. The owner cannot replace that evidence with a risk acceptance.

| Group (brief) | Rows | Brief recommendation (accepted 2026-12-05 unless noted) |
| --- | --- | --- |
| Bounded abuse, capped beta | [SEC-29](findings-register.md#sec-29), [SEC-30](findings-register.md#sec-30), [SEC-31](findings-register.md#sec-31), [SEC-32](findings-register.md#sec-32), [SEC-38](findings-register.md#sec-38), [SEC-39](findings-register.md#sec-39), [SEC-40](findings-register.md#sec-40), [SEC-55](findings-register.md#sec-55) | Accept for a capped beta; revisit with real load (SEC-28) |
| Trusted-node model | [SEC-33](findings-register.md#sec-33), [INS-20](findings-register.md#ins-20), [BRW-29](findings-register.md#brw-29), [LAB-27](findings-register.md#lab-27), [INS-19](findings-register.md#ins-19), [LNX-08](findings-register.md#lnx-08) | Accept as a beta limitation |
| Revocation latency | [SEC-34](findings-register.md#sec-34) | Accept the bounded intervals |
| Design confirmations | [SEC-35](findings-register.md#sec-35), [SEC-36](findings-register.md#sec-36), [SEC-37](findings-register.md#sec-37), [BRW-41](findings-register.md#brw-41), [REL-13](findings-register.md#rel-13), [LNX-06](findings-register.md#lnx-06), [LNX-07](findings-register.md#lnx-07), [SNP-36](findings-register.md#snp-36), [SNP-37](findings-register.md#snp-37), [AND-05](findings-register.md#and-05), [OPS-23](findings-register.md#ops-23), [OPS-24](findings-register.md#ops-24), [INS-21](findings-register.md#ins-21), [INS-22](findings-register.md#ins-22) | Confirm as designed |
| Tenant-visible residuals | [BRW-30](findings-register.md#brw-30), [SNP-34](findings-register.md#snp-34), [BRW-32](findings-register.md#brw-32), [BRW-33](findings-register.md#brw-33), [BRW-35](findings-register.md#brw-35), [BRW-36](findings-register.md#brw-36), [BRW-37](findings-register.md#brw-37), [BRW-38](findings-register.md#brw-38), [BRW-39](findings-register.md#brw-39) | Accept and add a tenant-facing limitations page |
| Single control plane | [SEC-87](findings-register.md#sec-87), [SEC-88](findings-register.md#sec-88) | Revisit before running more than one control-plane process |
| Stopped snapshots | [SNP-25](findings-register.md#snp-25) | On 14 December the owner limited beta capture to paired disks from a cleanly stopped machine on the source host. No live capture, RAM or application-consistency guarantee. |
| Published disks | [SEC-03](findings-register.md#sec-03) | S1 requires client-side encryption before GA. Keep remote suspend off until key management is ready and encrypt real guest memory before any upload. |
| Capped beta egress | [SEC-06](findings-register.md#sec-06) | N1 requires per-guest limits and abuse handling. Reassess before open beta. |
| Checkpoint accounting | [CKP-104](findings-register.md#ckp-104) | S6 keeps holds counted after revocation. Review the documented override and its accounting impact. |
| Other | [SNP-33](findings-register.md#snp-33), [SNP-35](findings-register.md#snp-35), [CKP-29](findings-register.md#ckp-29), [CKP-38](findings-register.md#ckp-38), [BRW-28](findings-register.md#brw-28), [OPS-22](findings-register.md#ops-22), [LAB-26](findings-register.md#lab-26), [LAB-28](findings-register.md#lab-28), [LAB-29](findings-register.md#lab-29), [SEC-89](findings-register.md#sec-89), [CKP-116](findings-register.md#ckp-116) | Per brief S6, S7, A2 and O4; the LAB rows are lab-only; SEC-89 accepted as is (members-visible); CKP-116 accepted as not reachable |

## 7. Lab runs the review depends on

§8 of the threat model names §5 items 1, 3 and 4 as needing lab hosts
(`docs/security/threat-model.md:334`). Two lab windows cover most of them,
LW6 and LW10. Neither has run. Both come after the current M5 lab cycle: the
lab plan starts every LW window after M5 W6 ([lab evidence plan](../lab-evidence-plan.md),
"Inputs and assumptions"). Item 4's node CA part, the drill of the interim
[node CA replacement runbook](../runbooks/node-ca-replacement.md)
([OPS-36](findings-register.md#ops-36)), is LW12, not LW10. LW12 needs LW11
(the 72 h soak), H-KEY and H-VM2 (`docs/lab-evidence-plan.md:177`).

| Window | Rows | What it shows | Procedure | Prerequisites and blockers |
| --- | --- | --- | --- | --- |
| **LW6** Hostile guest network (`docs/lab-evidence-plan.md:171`) | [SEC-25](findings-register.md#sec-25), [SEC-02](findings-register.md#sec-02) part, LNX-03 part | A real Firecracker guest on lab02 tries ARP, IP and MAC spoofing, fragments, IPv4 options, IPv6 and neighbour discovery, metadata, inter-tenant and host access, and pushes the per-guest limits. Each attempt has an expected drop and counter, and a second tenant must be unaffected. Threat model §5 items 1–3 | [LW6 runbook](../runbooks/lw6-hostile-guest-network.md): **NOT DRILLED** (`docs/runbooks/lw6-hostile-guest-network.md:3`). It needs a reviewed guest probe binary for the raw-frame cases (gap G1) and a pinned host-side probe payload for B11, inbound from the host (`docs/runbooks/lw6-hostile-guest-network.md:238-241`) | LW1 (release N installed). The N1 egress decision comes **after** this run (brief N1). 5–7 h on lab02 |
| **LW10** Resilience drills, no reboot (`docs/lab-evidence-plan.md:175`) | [SEC-27](findings-register.md#sec-27), OPS-21, OPS-20 part | Execution-key rotation and node certificate rotation on an installed node, plus partition, database outage, object-store outage and node drain, with the original signer preserved across key replacement. Threat model §5 item 4 | [Resilience drills](../runbooks/resilience-drills.md) with `cmd/lab-resilience-drill`: specification ready, no drill run on an installed host (`docs/runbooks/resilience-drills.md:5`) | LW9; **H-KEY** (key custody for the drills, `docs/lab-evidence-plan.md:116`) and **H-OBJ** (a lab object store, `:112`); **H-VM2** for the drain (`:59`). 1–1.5 days |

Other lab windows touch security rows but are not prerequisites for the
threat-model review: LW3 for [BRW-16](findings-register.md#brw-16) and the
SEC-28 part (`docs/lab-evidence-plan.md:168`), and LW15 for
[SEC-26](findings-register.md#sec-26), managed Android ADB
(`docs/lab-evidence-plan.md:191`).

A review can sign off on the source and design before LW6, LW10 and LW12 run.
In that case it should list §5 items 1, 3 and 4 as conditions, and the rows
stay `needs-lab-evidence` until a merged lab report cites them.

## 8. Sign-off template

This extends the tracker's milestone sign-off template
(`docs/implementation-tracker.md:741-749`). Copy it into a new report under
`docs/reports/` and fill in every line. Leave nothing implied.

```markdown
# Threat-model security review: sign-off (DATE)

- Reviewer (name, affiliation, independence from the authors; for beta the
  owner reviews, recorded as a self-review limitation):
- Named by (owner) and date (decisions brief G3):
- Exact commit reviewed (base branch and SHA):
- Documents reviewed (threat model at SHA, register at SHA, designs):
- Boundaries reviewed in depth (B1–B11, threat model §9.2) and method for each
  (code reading, tests run, tests written, lab observation):
- Commands, test names and run IDs, and the observed results:
- §8 checklist, one line per item: confirmed / changed / rejected, with reason:
- Reboot contract Q1–Q11: answer for each, or "deferred" with the blocked step:
- CKP-10 Q3, Q5, Q6, Q8, Q10 (decided by the owner): confirm or reopen each:
- Audit log security questions (brief K8): answer for each:
- Accepted risks (all IDs in §6, reconciled against the reviewed register):
  confirm / reopen per row, or per group with the exceptions listed:
- New findings (register IDs, proposed severity):
- Lab dependencies: LW6, LW10 and LW12 (OPS-36 part) observed / not yet run;
  conditions attached:
- Severity changes proposed for existing rows:
- Decision: pass / pass with conditions / fail (with rationale):
- Conditions and their owners:
- What this sign-off does not cover (at least: production deployment, which
  needs a separate assessment; lab-only tools):
- Signature (reviewer) and acknowledgement (owner):
```

SEC-01 closes only when this record is merged and the owner has recorded the
decision in the tracker and the register.
