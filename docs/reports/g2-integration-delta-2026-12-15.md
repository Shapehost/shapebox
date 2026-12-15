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

## Evidence still required

Repeat at release freeze for changes after `f025679d0`, including
subsequent merge resolutions and the final delivered tree. These scans
cover Git history and tracked source. They cannot establish signing
custody, inspect untracked files or replace the human review.

For **each area**, record the boundary reads, every fixed blocker and high finding with its regression test, a sample of at least one fifth of other fixes, and a disposition for every remaining row. Attach matching test runs, explain failures and classify new findings. Record subsequent changes separately. The [owner handoff](../plans/completion/human-review.md#evidence-still-owed-to-the-owner) still requires a dated decision disclosing the limits of self-review.
