# G2 register changes and test evidence, 16 December 2026

**[GOV-01](../security/findings-register.md#gov-01) remains open.**
The owner chose self-review. Record the lack of independence, review
the release tree and document the decision before sign-off. See the
[earlier inventory](g2-integration-delta-2026-12-15.md) for the scope
and limits of the eight-area review.

## Changes since the LNX-25 inventory

From `fbaa0087b` through local candidate `3e5872737`, 31 anchored
[register](../security/findings-register.md#register) rows changed text.
Comparison of the complete lines by finding ID gave these groups.

- [Eight control, storage, release and browser entries](g2-dec16-control.md)
- [Thirteen installation, runtime and operations entries](g2-dec16-runtime.md)
- [Ten lab and test entries](g2-dec16-lab.md)

These groups count changed rows only. The review also covers two
ledger-only changes. Later edits clarified the current holder records
in SNP-06 and SNP-13 and corrected six evidence citations. The
[selector](../../scripts/ci/g2_review.py) still produced the same CSV
SHA-256, `3c7c140d061ba33bb78c502223728a1b396c5e50bb582490321c0ac725207866`.
The selection has 39 mandatory and 90 sampled fixes, 346 other fixes
and 227 dispositions. Identical counts cannot establish unchanged
behavior or approve any risk.

## Further checks

At the same source revision for the packages below, four HTTP route
tests and seven collector and report tests passed with the race detector
on two disposable PostgreSQL 16.16 clusters. The tests included
project-level digest exclusion, collector selection versus revocation,
and withdrawal during paging. Both clusters stopped. Use a separate
disposable database for each package, with the test URL configured.

```sh
go test -tags integration -race -count=1 -run '^TestPublication(Credential(Holder|Digest|Rotation)|HolderPage)Routes$' ./internal/httpapi
go test -tags integration -race -count=1 -run '^TestPublication(CollectorHolders|CredentialKeyReport)' ./internal/machines
```

A separate Linux arm64 container ran seven verified-drain tests and
four purge tests including both crash-resume fixtures. Initial runs
failed at fixture ownership and temporary-directory checks. A private
0700 root tmpfs and CHOWN, DAC_OVERRIDE and FOWNER allowed the required
fixture changes. All eleven tests passed without networking, on a
read-only container root with writable temporary filesystems. This
was a single run without the race detector. Coarse clocks, parallel
load and actual installation teardown remain separate checks.

```sh
go test -count=1 -run '^Test((Apply|Plan)?DrainVerified|CrashResume|RetainedAnchorsAreDiscovered|ChangeAfterVerifyRefuses)' ./internal/nodeteardown ./internal/m3purge ./internal/m5purge
```

The [completion log](../plans/completion/execution.md) records related
release and Android checks. Repeat the [four scans](g2-secrets-scan-2026-12-06.md)
on the final candidate, reconcile subsequent changes and retain the
[human review packet](../plans/completion/human-review.md).
