# G2 register changes and regression evidence, 27 December 2026

**[GOV-01](../security/findings-register.md#gov-01) remains open.**
This comparison covers register edits through `947a585cb`. It extends
the [earlier review](g2-integration-delta-2026-12-16.md). It cannot
establish that unchanged findings still describe every changed code path.

## Register comparison

Compare the complete anchored rows of the [register](../security/findings-register.md#register)
by ID at `87927b25b` and `947a585cb`. Both have the same 702 IDs.
Of 75 changed rows, 67 match after replacing colon-prefixed line
numbers and ranges just before closing backticks with a common value.
The eight other rows follow. The area assignments use the
[review selector](../../scripts/ci/g2_review.py).

| Area | Citation numbers only | Other changes |
| --- | ---: | --- |
| A1 | 7 | SEC-13 |
| A2 | 11 | None |
| A3 | 29 | SEC-22 |
| A4 | 4 | None |
| A5 | 1 | REL-05 |
| A6 | 6 | SEC-08 and BRW-21 |
| A7 | 0 | None |
| A8 | 9 | CKP-02, LAB-24 and LAB-25 |

Only SEC-22 changed status. The [updated selection](../plans/completion/human-review.md#g2-selection-on-27-december)
moves it into the A3 sample and moves SEC-50 outside that sample.
Retain the earlier SEC-50 review.

## Checks against the changed descriptions

- **SEC-13.** [Linux session inspection](../../internal/hostruntime/persistent_linux.go)
  checks the process descriptor around inspection and calls
  `verifyRuntime` for a running VMM. The [bounded reconciliation batch](../security/threat-model.md#linux-isolation-rechecks)
  leaves the time between checks for an individual VM unbounded.
- **SEC-22.** The [limiter regression](../../internal/httpapi/request_limits_test.go#L214)
  shares a simulated clock across two handlers. A public request can
  charge the remote user bucket one nanosecond before expiry. At expiry
  it leaves the balance unchanged. Fresh login charges resume without
  restoring the old hint. Deployed behavior still needs L03.
- **REL-05.** The [release verifier](../../internal/release/compat.go)
  applies the requested minimum epoch. [TestVerifiedDigests](../../internal/release/compat_test.go)
  expects no verified digests below that floor. At `1ae9daaf3` the
  [node job](https://github.com/Shapehost/shapebox/actions/runs/52029240058/job/160871421707)
  passed all 20 pending-upgrade cases and the late marker case.
  [K7](../decisions-brief.md#keys-and-custody) keeps fleet policy
  report-only for beta. Freshness and service exclusion remain separate.
- **SEC-08.** [Origin policy](../../internal/previeworigin/policy.go)
  rejects a shared browser site or nested origins. [Source fixtures](../../internal/previeworigin/sec08_test.go)
  cannot verify exclusive use of a replacement site, public DNS or
  wildcard certificate handling. Keep [L17](../runbooks/preview-domain.md) held.
- **BRW-21.** The [lost Commit reply](m3-file-stream-faults-2026-11-14.md#actual-fault-acceptance)
  yielded the same receipt and matching guest hash. Exec, PTY and
  other crash windows still require their own evidence.
- **CKP-02.** [Pass A2](r8-fresh-install-drill-2026-12-10.md#5a-pass-a2-second-vm-product-state-install-fails-the-same-way-teardown-passes)
  used a never-enrolled VM with a withdrawn ticket. Its `cp_unverified`
  result leaves the deliberate failed-install drill and enrolled L14 open.
- **LAB-24 and LAB-25.** [Historical recovery](retained-installation-review-2026-12-13.md)
  released source compute and retained disk and checkpoint reservations.
  [Redemption](retained-13345-certificate-preparation-2026-11-16.md#final-database-and-shutdown-verification)
  cleared qualification. The replacement leaf expired that day. No warm
  resume or full cleanup is established. Keep lab01 off.

## Remaining review

Reconcile source changes against all eight areas at release freeze,
including fixes whose register text stayed unchanged. Match each selected
fix to a regression test, review all 226 dispositions, account for every
CI failure and repeat the [four scans](g2-secrets-scan-2026-12-06.md).
Record the owner's dated retrospective decision and the lack of
independence in self-review. This comparison grants no release approval.

## Follow-up through 41f41a2e1

The comparison from `947a585cb` to `41f41a2e1` spans 476 files. It
covers the changed register entries and selected implementation paths.
It is a source review of Git objects, without a frozen installation.
All 702 IDs, leading severity and status fields still match `798a26df5`.
Neither the selector nor its register parser changed. The [selection](../plans/completion/human-review.md#g2-selection-on-27-december)
therefore retains 39 mandatory fixes, 90 sampled fixes, 347 outside
the sample and 226 dispositions. The checks below do not constitute
a fresh review of every selected fix.

Of 25 changed finding rows, 22 differ only in citation numbers under
the comparison above. The three substantive changes are SNP-14,
CKP-10 and REL-05. All three remain open at medium severity.

| Area | Changed IDs through the comparison revision | Source and regression evidence |
| --- | --- | --- |
| A1 | SEC-15, INS-37, INS-40, LNX-18 | [TestHelperPolicyWithoutMemoryLimit](../../internal/serviceinstall/helper_memory_test.go) checks the effective process and cgroup even without a memory cap. An installed OOM drill remains due. |
| A2 | SNP-01, SNP-02, SNP-14, SNP-56, CKP-10, CKP-105 | [TestDamageJournalHold](../../internal/checkpoint/damage_policy_test.go) and [TestCheckpointDamageJournalHoldSurvivesLaterDiagnoses](../../internal/machines/checkpoint_damage_fence_integration_test.go) cover the separate operator hold. Later D1 and D4 observations must leave the hold visible even when the journal entry falls outside the page. No tenant disclosure, automatic disposal or release of reservations is authorized. |
| A3 | SEC-58, OPS-15, OPS-19, OPS-40 | [Ownership before idempotency](../../internal/machines/key_reuse_ownership_integration_test.go) and [artifact size and readback tests](../../internal/cprecovery/artifactsfile_integration_test.go) cover separate boundaries. An independent recovery with a working guest is still required. |
| A4 | INS-39 | [TestPersistentSessionClassifiesVMMExit](../../internal/hostruntime/vmm_exit_linux_test.go) covers exit classification. This cannot establish the installed cause of a lost VMM. |
| A5 | REL-05 | [TestSecurityFloorLateUpgrade](../../internal/nodeclient/security_floor_test.go) and [TestUpgradePlanAcknowledgementCannotBypassFloors](../../internal/serviceinstall/upgrade_plan_authority_test.go) cover a late pending marker and separate upgrade floors. K7 keeps startup report-only. An operator minimum epoch cannot prove freshness. |
| A6 | SEC-84 | [TestPrivilegeVerdictFlagsEachViolation](../../internal/androidacceptance/components_test.go) checks ownership, VM identity and network isolation. Managed Android proof remains due. |
| A7 | None | The [workflow](../../.github/workflows/ci.yml) changed despite unchanged governance rows. Check the named tests and review the effective rules at freeze. |
| A8 | OPS-01, OPS-02, TST-001, TST-002, TST-004, TST-010, TST-047, TST-140 | [Android cancellation and orientation](../../internal/androidacceptance/driver_test.go), [idle baseline leak detection](../../internal/soak/soak_test.go) and [LW9 upload timing](../../scripts/lab/test_lw9_lab02.py) are fixture checks. Physical capacity measurements and the uninterrupted soak remain open. |

### Storage refusal evidence

The following three jobs used test merge `ad5c645` for `4acf6415e`
against `5840dc061`. Their named test files were unchanged through
`41f41a2e1`. No later build or installed outcome is inferred.

- [Node client](https://github.com/Shapehost/shapebox/actions/runs/52084377929/job/161048346533)
  passed `TestPublicationWorkerStorageFullRedactionAndRetry` for v1,
  v2, unavailable and same-text responses, and
  `TestPublicationStorageFullHeartbeatBudget`.
- [Enrollment](https://github.com/Shapehost/shapebox/actions/runs/52084377929/job/161048346566)
  passed `TestPublicationStorageFullHeartbeatInventory`. The maximum
  unsigned count survived. Invalid values left the sequence unchanged.
  A restart can reset the count and an older sender can omit it.
- [HTTP API](https://github.com/Shapehost/shapebox/actions/runs/52084377929/job/161048346527)
  passed `TestNodeAdminAuthorizationAndUntrustedInventory`. The valid
  count of seven remained visible after rejection of a string value.

The count is advisory. HTTP 400 and 500 remain ambiguous. Verify the
node and administrator readings together on a qualified provider and
repeat the capacity and recovery contract before closing SNP-14.
