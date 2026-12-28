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
