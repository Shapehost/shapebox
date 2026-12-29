# S41 · Owner review for capped beta

**Updated 27 December 2026. [SEC-01](../../security/findings-register.md#sec-01) remains open.** The [owner chose self-review](../../decisions-brief.md#process-and-governance) on 5 December. Record the lack of independence. This handoff grants no approval, exception or lab access.

## Start here

If you have not done a review yet, there is no document to find. Read the
seven questions below for the limited beta. For each, say what you accept
and why, what should change, or what evidence you need first. For example,
“I want to see one customer hit their limit while another can still log in
before I accept the defaults.” That leaves the decision open.

This worksheet uses the [threat model](../../security/threat-model.md) and
its test inventory (§9.2 and §9.5). These are source checks and prior
observations. The exact build, review date and verdict are still unset.

1. **Who can see customer data?** Project access requires membership even
   for a platform administrator. Browser requests and live sessions check
   identity and project rights (B1–B2). The service checks node certificates
   and the privileged helper checks signed commands (B3–B4). Host operators
   remain trusted. Is that division of responsibility clear to customers?
2. **What can a stranger learn?** Route tests expect access denied (403),
   a hidden operation (404), or a denied connection. A denial must not
   reveal another project's data. Are these different replies acceptable?
3. **Which safeguards must be demonstrated first?** The VM boundary
   protects the host from untrusted guests, including privileged Android
   containers (B5–B7, B10). Rule tests alone cannot establish IPv4 and
   IPv6 isolation or resource limits on installed machines. Require those
   checks and a signing key replacement drill. Also check preview domain
   control (B8) and who can read stored disks (B9). The beta trusts disk
   storage operators under S1. Keep remote suspend off and require encryption
   before any real guest memory upload. Keep unauthenticated metrics local
   or protected (B11). Which remaining risks would make you stop the beta?
4. **Can a new feature bypass access checks?** In the PostgreSQL 16
   integration (httpapi) job, open “Verify browser and node authorization
   coverage”. Compare its first revision with the candidate under review.
   A pull request may test a temporary merge. Look for both route counts,
   the browser and node coverage tests, and `methods-match-dispatcher`.
   They check that the tests cover the routes and HTTP methods the server
   handles. The project and cross-node cases exercise access decisions.
   Check any missing or skipped result before deciding. Are the access
   rules themselves right for your customers?
5. **Can one customer crowd out another?** Defaults allocate up to 25% of
   stream capacity per user and 50% per project. Desktop and file transfers
   each allow two simultaneous streams per user. Login attempts also have
   per-address, per-account and shared limits. Local load tests leave real
   shared-office login and installed capacity tests open. Do these limits
   fit the customers you expect?
6. **What if only one server is available?** A node gets half the relay
   capacity by default. Requests claiming a forwarded address from an
   untrusted proxy are refused. Check the [limits](../../operator/request-limits.md)
   against the actual proxy and server count. Is that trade-off acceptable?
7. **Can previews or login behavior leak information?** Previews need a
   separate browser site and count connections by direct peer. Test real
   applications behind the intended proxy. The anonymous client burst is
   120. When login capacity runs out, reserved access can reveal whether
   someone at a shared address logged in within 30 days. Is that acceptable?

## What the owner needs to decide

Use the [reviewer packet](../../security/reviewer-packet.md) for methods and its §8 report template. Its November base predates the [December installation evidence](../../runbooks/r8-fresh-install-drill.md). Pin the candidate branch, commit and artifacts, then reconcile changes since the packet against the [current register](../../security/findings-register.md#register). Identify any tests run on different builds.

| Decision | Evidence, residual impact and next action |
|---|---|
| Threat model | Review B1–B11 and §9.2 of the [draft](../../security/threat-model.md). Answer all seven [§8 checks](../../security/threat-model.md#8-review-checklist-for-the-human-reviewer) using §9.5, including F1 disclosure behavior and tenant limits. Record untested guest isolation and key recovery as conditions pending [L06](delegation.md#l06), [L10](delegation.md#l10) and [L12](delegation.md#l12). |
| Recovery authority | Answer [reboot Q1–Q11](../../design/multi-generation-reboot-contract.md#9-open-questions-for-the-security-reviewer) before steps 3+ or old-boot recovery. Confirm or reopen [CKP-10 Q3, Q5, Q6, Q8 and Q10](../../design/checkpoint-damaged-recovery.md#6-questions-for-the-human-owner). On 27 December the owner chose a separate operator-only hold for Q10. No automated disposal or deletion of existing records is authorized. Uncertain ownership risks destructive disposal. |
| Audit retention | Check the [K8 decisions](../../decisions-brief.md#keys-and-custody) against [audit implementation](../../design/audit-log.md#8-implementation-status). On 14 December 2026 the owner confirmed [Q3b legal approval](../../design/audit-log.md#44-personal-data-and-gdpr-style-deletion) only for pseudonymous audit events after account deletion, up to 400 days from each event. Verify expiry and erasure before claiming enforcement. Review other data separately. |
| Beta scope | [N4 and N5](../../decisions-brief.md#networking) include previews and exclude a direct SSH gateway. For [L17](delegation.md#l17), each operator enabling previews needs a separate browser site and a public suffix plan. For [L03](delegation.md#l03), confirm MFA claims after choosing a login provider. Local accounts remain available. Evaluate each [conditional blocker](../../security/findings-register.md#conditional-blockers-depend-on-beta-scope) against actual promises. Review [optional client delegation](consumer-contract.md) separately if enabled. |

## S04 · Teardown inventory decisions for INS-46

[Ordinary teardown](../../operator/node-teardown-plan.md#a-node-that-qualified-or-ran-machines)
can retain verified workspaces without a request. Deleted snapshot pairs still
require inventory. The [four-owner rehearsal](../../reports/joint-inventory-2026-12-16.md#four-owners-in-one-review)
refused swapped stop or deletion evidence and loss of administrator authority.
The preview kept both blockers. It issued no request.

The [final callback checks](execution.md#cold-review-after-the-final-callback)
covered changes to either administrator during local observation.
[Independent reconstruction](execution.md#independent-online-approval-review-on-27-december)
also checks the precommitted digest before online collection. These
fixtures leave installed custody and the final locked check open.

For [INS-46](../../security/findings-register.md#ins-46), review the
[proposed issuer](../../design/teardown-inventory-issuer.md#decisions-and-release-gates)
before enabling output.

- The owner requires [two distinct active platform administrators](../../design/teardown-inventory-issuer.md#two-administrators-for-each-export) to approve each combined export. Scope it to one node and installation and audit every disclosure. Production transfer authentication and installed verification remain open.
- On 16 December the owner [kept installations separate](../../design/teardown-inventory-issuer.md#installation-boundaries-after-reinstall). Verify each original locked DATA directory, independent attribution and two new approvals per export. Unassigned records block teardown. Preserve all 32 retained markers.
- On 16 December the owner required [exact plan binding and a fresh control-plane check](../../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply) under the DATA lock before apply. Verify both administrators and unchanged history. Implementation and installed verification remain open.

[U3](../../decisions-brief.md#upgrade-and-release) retains the reviewed
`cp_unverified` decision. [L14](delegation.md#l14) still needs product-issued
input, an applicable lab plan, check, apply, receipt verification, an unchanged
workspace and reinstall. A hand-built request or loss override cannot qualify.

## Changes to review on 15 December

The two new A1 findings bring the [G2 selection](../../reports/g2-lnx25-2026-12-15.md#register-comparison)
to **227 dispositions** at `fbaa0087b`. This includes the 55 accepted risks
and the proposed exception below. Both new findings are open and high
severity. The earlier review of 225 dispositions remains specific to
its own revision.

| Review owner | Evidence and consequence | Next action |
| --- | --- | --- |
| S13 and owner | [LNX-24](../../reports/g2-lnx24-2026-12-15.md) left a stop unresolved after the VMM exited. The [outbox checks](../../design/authorized-stop-retry.md#existing-stop-checks-verified-offline) reject conflicting shutdown evidence. They cannot recover the missing terminal. | The [sixth run](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md) verified normal stop and deletion. The owner requires [fresh, single-use control-plane approval](../../design/authorized-stop-retry.md#single-use-approval) for one disk verification retry by the original helper. Never repeat shutdown. Keep automatic retries disabled pending an installed interruption drill. |
| S13 and owner | [LNX-25](../../reports/g2-lnx25-2026-12-15.md) failed before launch on a qualified node. Cleanup of that failed create cannot prove a running shutdown. | Compare the failed launch with the [successful create](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md#heartbeat-evidence) using watch, helper and node evidence. Check cancellation separately. |
| S09 and owner | [REL-02](README.md#proposed-blocker-routing) remains a blocker. The owner confirmed the offline key and sealed backup are not set up. | Keep release signing blocked. Record custody and independent verification without disclosing any key material. |
| S23, S29 and owner | [Disk capture](../../design/snapshot-portability.md#capture-and-restore-boundaries) is limited to both disks together after a clean stop on the source host. It provides no memory or application consistency guarantee. | Keep [remote suspend](../../design/m5-06-durable-suspend-fenced-recovery.md) disabled. Require encryption before real memory upload and verify each deployment’s key manager separately from storage. |

## Register comparison on 26 December

At `62fe6a5cc` the [register](../../security/findings-register.md#register)
has 476 fixed findings and **226 dispositions to review**. Of these,
55 are accepted risks and 171 still require action. The latter include
120 open findings, 50 needing lab evidence and CKP-37.

Comparing all 702 finding IDs, severities and statuses with `fbaa0087b`
shows one status change. [SEC-22](../../security/findings-register.md#sec-22)
moved from open to fixed at low severity. The owner selected a one-minute
limit on 25 December. At `c6d8bc49d` a [dashboard hint](../../operator/request-limits.md)
can charge public requests to a user's allowance for up to one minute
after the last successful authentication in that process. S11 still
needs to verify deployed behavior in [L03](delegation.md#l03).
The earlier review counts remain tied to their respective revisions.

## G2 selection on 27 December

Between `87927b25b` and `798a26df5`, 75 register rows changed text.
The 702 IDs and severities stayed the same. Only SEC-22 changed status.
The [selection rules](../../../scripts/ci/g2_review.py) give 39 mandatory
fixes, 90 sampled fixes, 347 fixes outside the sample and 226 dispositions
at `798a26df5`. The selection CSV SHA-256 is
`53c4cee227e08d8710860fcc999813fb43bf3d401df8b648e6ec08db18a968bd`.

A3 still samples 13 fixes. SEC-22 replaces [SEC-50](../../reports/g2-sample-control-2026-12-15.md)
in that sample. The [earlier SEC-22 review](../../reports/g2-open-control-2026-12-15.md)
covered a ten-minute interval. The [limiter](../../../internal/httpapi/request_limits.go#L59)
and [remote revocation test](../../../internal/httpapi/request_limits_test.go#L214)
are unchanged since `c6d8bc49d`. The two in-process limiters share a simulated clock. The test checks charging just before
the one-minute cutoff, refusal to charge at expiry and accounting for
a fresh session. Installed verification remains due in L03.

### Register comparison through 097746714

Since `798a26df5` only the REL-05 and TST-001 register rows changed.
REL-05 remains medium and open. TST-001 remains medium and fixed.
The selection and register parser scripts are unchanged. The two rows
retain their original IDs, severity and status, so the G2 selection
above still applies. This comparison checks the review population only.
Verify release floor behavior and the installed Android leak scan on
the actual candidate.

### Register comparison through 580a0e9ce

All 702 IDs matched `097746714`. Only the source line references for
INS-39, LNX-18 and CKP-105 changed. The selection rules and register
parser were unchanged since `798a26df5`. The 226 dispositions still
include 55 accepted risks and 171 findings requiring action. Of those
171, 120 remain open, 50 need lab evidence and one is a proposed
exception. Severity totals remain 9 blocker, 40 high, 89 medium and 33 low.

At 05:13 UTC on 27 December both branch heads still matched the
[26 December check](../../ci.md#enforcement-through-pr-1292). Both
reported protection. Their four effective rules and parameters matched
active ruleset 29519131, including all five strict checks from app 15368.
The administrator bypass remained limited to pull requests. No new
merge extended the earlier review window. GOV-01 still requires the
retrospective integration review and owner decision.

## Evidence still owed to the owner

- **Severity and scope.** Use the [current severity counts](README.md#proposed-blocker-routing) for open findings, pending lab evidence and proposed exceptions. The [working inventory](findings.csv) preserves the baseline status of each finding. Confirm severity, resolve each [outstanding blocker](README.md#proposed-blocker-routing) against candidate evidence and record any changes with reasons. Require signing custody evidence under K1 and measured capacity, retention and recovery targets for [D-06](../../decisions-brief.md#still-open-after-5-december).
- **Integration review.** The [16 December G1 check](../../ci.md#enforcement-through-pr-1192) covered 58 main merges through #1192. The [26 December check](../../ci.md#enforcement-through-pr-1292) covered both protected branches and the next 82 main merges. Repeat at release. Only citation line numbers changed in the register between `f95adcde2` and `87927b25b`. The selection at `87927b25b` matched the [LNX-25 register comparison](../../reports/g2-lnx25-2026-12-15.md#register-comparison) byte for byte. The [#1067 merge and second parent](../../reports/g2-integration-delta-2026-12-15.md#what-entered-main) share tree `7692ddad0a3eff3c8832c653d0f02a6fe96f2cb6`. For [GOV-01](../../security/findings-register.md#gov-01), reconcile subsequent changes with the [original 225 dispositions](../../reports/g2-integration-delta-2026-12-15.md#dispositions-at-the-same-revision) and regression evidence across all eight areas. Match tests to the release revision, explain failures and repeat the [four scans](../../reports/g2-integration-delta-2026-12-15.md#follow-up-secrets-scan) at freeze. Date the retrospective review and record the owner’s decision and the limits of self-review.
- **Accepted risks.** Reassess all 55 `accepted-risk` rows with [S43](delegation.md#s43). Record confirmations or reopenings by ID, including any exceptions to group decisions. Revisit [SEC-87](../../security/findings-register.md#sec-87) and [SEC-88](../../security/findings-register.md#sec-88) before running multiple control-plane processes. The [beta limitations](../../operator/known-gaps.md#accepted-beta-limitations) require an egress allowlist proxy before open beta and client-side snapshot publication encryption before GA.
- **[CKP-37](../../security/findings-register.md#ckp-37)** is the sole remaining `accepted-risk-proposed` row. The [5 December decision](../../decisions-brief.md#accepted-risk-proposals-awaiting-acceptance) requires a fresh installed transition for [G5](delegation.md#g5). Keep [13345](../../reports/retained-13345-transition-gate-2026-11-16.md) ineligible. A fresh qualification must prove root and lane resource envelopes, protected provenance, upgrade continuity of RAM and processes, cleanup and accounting. Owner approval cannot supply missing history.

The owner records the dated decision, methods, results, findings and conditions with named owners in a signed report under `docs/reports/`. Merge it and update the threat model, register and [tracker](../../implementation-tracker.md) before closing SEC-01. [G7](delegation.md#g7) still requires the other beta evidence. Public production requires a separate assessment of findings.
