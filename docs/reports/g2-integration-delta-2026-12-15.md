# G2 retrospective evidence inventory, 15 December 2026

**[GOV-01](../security/findings-register.md#gov-01) remains open.** This local Git comparison covers merge ancestry, changed paths and register dispositions. No independent reviewer has signed this inventory. It records no owner decision.

## What entered main

On 12 December [#1067](https://github.com/Shapehost/shapebox/pull/1067) produced `eb20ab6049cd81239ccfb30542890b2256d7885f`. Its first parent `1ca5ee0e842c122c6f8e4ec37a3606f59a84641c` was an ancestor of its second parent `33816106943d793c8a633e9948ff77318dec9f99`. The merge and second parent share tree `7692ddad0a3eff3c8832c653d0f02a6fe96f2cb6`. The second parent added 197 commits over the first, with 490 files changed. The [6 December plan](g2-main-merge-plan-2026-12-06.md) started earlier at `b3ae8be2`. Comparing that base to the merged tree covers 4,381 files. Reviewing only the final PR would miss earlier integration work.

The comparison ends at local commit `dbc5407e5568aa645fa89c0e759df9028105ddd7`, tree `d964b5253156ccaf2e5bda0df4e5d727610d1975`. It differs from #1067 in 2,076 files and from its own second parent (#1144, `1fb935705`) in 21 files, including disk verification and heartbeat changes. Check what actually ships at the final release SHA.

## Register changes and remaining review

Counts use the [plan's area assignments](g2-main-merge-plan-2026-12-06.md#3-review-areas) on each anchored finding ID, including new rows by group default. They reproduce the 675-row provisional baseline. At #1067 the register summary understated the total by one. There were 58 SNP rows including fixed SNP-58, giving **697 rows and 456 fixed**. The comparison endpoint has **700 rows and 475 fixed**. The middle column lists every change of status or ID between these two trees. Unchanged statuses still need source review.

| Area and rows at merge → endpoint | [Register](../security/findings-register.md#register) changes | Later evidence or changes and open checks |
|---|---|---|
| A1 runtime and helper 44 → 44 | None | [Paired disk benchmark](profile-disk-verification-2026-12-15.md) covers warm scratch files. Verify installed renewal, grant enforcement, descriptor handling and reboot ownership. |
| A2 checkpoints and snapshots 169 → 171 | CKP-27/30/31 and SNP-21/24 became fixed. SNP-25 became accepted. New SNP-59/60 need lab evidence. | [Checkpoint replay](checkpoint-publication-2026-12-14.md) used synthetic inputs and [offline restore](m4-02-offline-restore-2026-12-14.md) used memory stores. Test starvation, fork admission and both S3 backends. CKP-37 remains proposed. |
| A3 control plane 109 → 109 | None | [Schema](../../migrations/migrate.go) advanced from 98 to 102. Check upgrades, authorization, [audit expiry](../design/audit-log.md#8-implementation-status) and [recovery fencing](s32-restore-evidence-2026-12-15.md). |
| A4 node and enrollment 33 → 34 | New INS-46 is open. | [Rotation across restart](s12-node-rotation-2026-12-14.md) used a fixture. Recheck revocation, signer replacement and retained disk teardown. |
| A5 installation and release 30 → 30 | INS-14 and REL-03/07/08 became fixed. | Repeat [source publication checks](m7-source-publication-2026-12-14.md) on the signed release. Verify custody, reproducibility, licenses and upgrade refusal. |
| A6 browser, guest and Android 97 → 97 | BRW-02/15 became fixed. | [File spool retention](natural-spool-retention-2026-12-14.md) used an isolated engine. Recheck tenant separation, preview origin, terminal crash and managed Android access. |
| A7 CLI and documentation 3 → 3 | None | Review [audit commands](../../cmd/shapebox/audit.go) for authority and disclosure. Reconcile tracker and register with final evidence, including [G1 timing](../ci.md#enabling-required-checks-and-branch-protection-human-step). |
| A8 lab and reports 212 → 212 | LAB-12/17/57 and TST-005/017/019/020/140 became fixed. | [Offline rehearsal](completion-integration-2026-12-14.md) covered a different tree. Check lab imports, script pins, cleanup and evidence redaction again. |

## Follow-up secrets scan

The [December scan](g2-secrets-scan-2026-12-06.md) ended at `cfa584ab`, 711 commits before the second parent by `git rev-list --count cfa584ab..338161069`. The repeat used the same digest-pinned Gitleaks 8.30.1 image, redacted
JSON output, the checked-out configuration and the four commands in §3
of that report. A verified full-history bundle of HEAD was cloned into
temporary storage in an unprivileged, network-disabled container. The
range began after `cfa584ab`. The tree pass used a fresh Git archive.

| Revision | New commits | Merges in range | Reachable commits | Range / merge resolutions / tree / full findings |
| --- | ---: | ---: | ---: | --- |
| `552a700af` | 1,207 | 320 | 6,513 | 1 / 0 / 1 / 1 |
| `f025679d0` | 1,208 | 320 | 6,514 | 0 / 0 / 0 / 0 |
| `93401c9a3` | 1,212 | 322 | 6,518 | 0 / 0 / 0 / 0 |
| `5a56c6901` | 1,241 | 331 | 6,547 | 0 / 0 / 0 / 0 |
| `d11f934e6` | 1,255 | 336 | 6,561 | 0 / 0 / 0 / 0 |
| `85a22a873` | 1,312 | 360 | 6,618 | 0 / 0 / 0 / 0 |

All three reports on the first revision identified the same
`generic-api-key` match in [the desktop comparator](../../scripts/lab/compare_desktop.py#L47),
added in `1ec2d6154`. The [image builder](../../scripts/lab/build-desktop-rootfs.sh#L214)
downloads the public Firefox key file and checks that exact SHA-256
digest. The [exception](../../.gitleaks.toml) matches only that rule,
path and digest. All reported secret fields were redacted.

In isolated negative controls, changing eight hex digits in that value
triggered the tree scanner. Introducing the same change only while
resolving a synthetic merge produced no ordinary commit-patch finding
and triggered the merge-resolution scan. The tests used no credentials.

## Review selection at the qualification change

The [selector](../../scripts/ci/g2_review.py) applies the eight area
assignments in the December plan. On the original `4b79667b` register
it reproduced the area sizes of 42, 163, 108, 29, 30, 97, 3 and 203.
For the [qualification change](https://github.com/Shapehost/shapebox/pull/1148),
the input is `d11f934e688c4ebd7ac2db595e93398d75bc7a4d`. All 700 IDs
matched the [baseline ledger](../plans/completion/findings.csv). Use
the selected register for current status. The ledger deliberately
retains the earlier status, which differs on 18 rows.

Every fixed blocker or high finding is mandatory. For the other fixes
the coordinator ranked each area's IDs by SHA-256 of their exact ASCII
bytes, lowest first, and took one fifth rounded up within that area.
The selection includes all 225 non-fixed entries for disposition,
including 55 accepted risks and one proposed acceptance. No selection
or automated check approves a risk.

| Area | Rows | Mandatory fixes | Sampled fixes | Other fixes | Need disposition |
| --- | ---: | ---: | ---: | ---: | ---: |
| A1 | 44 | 1 | 3 | 9 | 31 |
| A2 | 171 | 22 | 20 | 76 | 53 |
| A3 | 109 | 9 | 13 | 50 | 37 |
| A4 | 34 | 2 | 4 | 16 | 12 |
| A5 | 30 | 2 | 2 | 8 | 18 |
| A6 | 97 | 3 | 11 | 42 | 41 |
| A7 | 3 | 0 | 1 | 1 | 1 |
| A8 | 212 | 0 | 36 | 144 | 32 |
| Total | 700 | 39 | 90 | 346 | 225 |

Generate the review inventory from the repository root. The CSV digest
for this input is `3d58778b49843a0c442261a162b2b9f81b294fb6104abe35a0df7ebae0ceff89`.

```sh
git show d11f934e688c4ebd7ac2db595e93398d75bc7a4d:docs/security/findings-register.md |
  python3 -IB scripts/ci/g2_review.py
```

All 39 mandatory IDs occur in the [runtime, node, release and browser](g2-fixed-a1-a4-a5-a6-2026-12-15.md),
[checkpoint](g2-fixed-a2-checkpoints-2026-12-15.md),
[recovery](g2-fixed-a2-recovery-2026-12-15.md) and
[control-plane](g2-fixed-a3-2026-12-15.md) reviews.
The 90 sampled IDs occur in the [runtime](g2-sample-runtime-2026-12-15.md),
[recovery](g2-sample-recovery-2026-12-15.md),
[control and release](g2-sample-control-2026-12-15.md) and
[lab](g2-sample-lab-2026-12-15.md) reviews. These are source comparisons
and selected test results. Several entries have indirect coverage or
only historical evidence. Recheck those gaps before human sign-off.

## Dispositions at the same revision

The 225 distinct finding IDs in the seven disposition reports exactly
match the non-fixed selection. The [runtime review](g2-open-runtime-2026-12-15.md)
covers A1. The [checkpoint](g2-open-checkpoints-2026-12-15.md) and
[snapshot and storage](g2-open-snapshots-2026-12-15.md) reviews split A2.
See [control plane](g2-open-control-2026-12-15.md) for A3,
[node and release](g2-open-node-release-2026-12-15.md) for A4 and A5,
[browser and Android](g2-open-browser-2026-12-15.md) for A6 and
[lab and governance](g2-open-lab-2026-12-15.md) for A7 and A8.

The reports preserve 170 actionable entries, including one proposed
exception, and 55 existing acceptances. The [LNX-24 review](g2-lnx24-2026-12-15.md)
reconciles the counts against both registers. They flag outdated descriptions alongside
the evidence still needed. For example, installed rediscovery ran on
an earlier release and both Linux image pairs have since reproduced.
Neither observation qualifies the selected release. Matching IDs checks
coverage only. It cannot establish the adequacy of a regression, authorize
an exception or supply the human decision.

## Evidence still required

Repeat at release freeze for changes after `d11f934e6`, including
subsequent merge resolutions and the final delivered tree. These scans
cover Git history and tracked source. They cannot establish signing
custody, inspect untracked files or replace the human review.

For **each area**, record the boundary reads, every fixed blocker and high finding with its regression test, a sample of at least one fifth of other fixes, and a disposition for every remaining row. Attach matching test runs, explain failures and classify new findings. Record subsequent changes separately. The [owner handoff](../plans/completion/human-review.md#evidence-still-owed-to-the-owner) still requires a dated decision disclosing the limits of self-review.
