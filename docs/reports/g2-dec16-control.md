# G2 review of eight changed findings, 16 December 2026

Between `fbaa0087b` and `3e5872737`, eight [register](../security/findings-register.md#register)
rows changed in SEC, SNP, REL, BRW and CKP. The [selector](../../scripts/ci/g2_review.py)
kept the same assignments. CKP-120 is a mandatory fix, REL-04 falls outside
the sample and the other six require dispositions. This retrospective source
review leaves all statuses unchanged. [GOV-01](../security/findings-register.md#gov-01)
still needs test evidence at the release revision and the owner's
self-review decision, including the lack of independence.

| Finding | Evidence at the later revision | Remaining check |
| --- | --- | --- |
| A2 · CKP-120 | The [workspace checks](../../internal/nodeteardown/workspace_linux.go) retain drained owners with verified deletion evidence. The [Linux regressions](../../internal/nodeteardown/drain_verified_linux_test.go) cover changed plans and purge refusal. The reinstall path comparison passed locally. | Repeat the Linux tests on the candidate. Step 10 of the [sixth drill](r8-fresh-install-drill-2026-12-15-sixth.md) exercised ordinary deletion at `9545c0926`. Deleted snapshot pairs remain under INS-46 and the drill decision was `cp_unverified`. |
| A2 · SNP-06 | [Migration 0081](../../migrations/0081_publication_credential_holders.sql) records grants. [Reassignment](../../internal/machines/publication_collection_reassign.go) locks an eligible holder under `enforce`. The mode test passed. | Enforcement defaults to off. Recheck [withdrawal and revocation races](../../internal/machines/publication_collector_holders_integration_test.go) and installed enforcement before changing that default. |
| A2 · SNP-13 | [Reassignment](../../internal/machines/publication_collection_reassign.go) treats `source_declared_lost` as an administrator declaration. [Holder reporting](../../internal/machines/publication_credential_holders.go) reads the latest node digest separately from rotation records. | Verify [rotation at the provider](../operator/publications.md#credential-rotation-report). A digest match cannot prove loss or replacement of a credential. |
| A3 · SEC-31 | [Listener configuration](../../internal/config/metrics.go) requires explicit non-loopback opt-in. The configuration test passed. The register's observability line 738 concerns launch latency. [Metrics listener guidance](../observability.md#L46) covers exposure. | The existing acceptance covers unauthenticated HTTP. Verify scrape network isolation on the deployment. |
| A3 · SEC-89 | [Project members](../operator/publications.md#stranded-tombstones) can see holder reasons and the selected collector. The [digest route regression](../../internal/httpapi/publication_holders_integration_test.go) checks the project owner's retention response for role visibility and digest exclusion. | Re-run the database regression on the candidate. The existing acceptance concerns node selection and reasons. Keep the key ID digest administrator-only. |
| A5 · REL-02 | The [key parser test](../../internal/releasebuild/build_test.go) refused malformed key inputs. [Custody evidence](../plans/completion/human-review.md#changes-to-review-on-15-december) records the offline choice and missing production key and backup. | Verify provisioning, sealed backup and independent distribution of the public key. Parser tests cannot establish custody. |
| A5 · REL-04 | [Repository licence](../../internal/releasebuild/license_test.go) and [tamper rejection](../../internal/release/license_test.go) tests passed. The register's format 3 default describes an earlier producer. The [current builder](../../cmd/release-build/main.go) signs only format 4. | Verify the three [mandatory licence files](../signed-release-archives.md#format-4-the-shapebox-release) and SBOMs in the actual release. |
| A6 · BRW-24 | The [stream driver](../../internal/streamdriver/driver_test.go) passed steady traffic and typed close cases. The [S1 fixture](../../scripts/lab/terminal-stress-client/main_test.go) returned `share_held` with the observer continuing. | Both use fake servers. Installed relay saturation and failure handling remain unverified. |

## Local verification

Go 1.27.3 on Darwin arm64 passed these targeted tests at `3e5872737`.
The Linux teardown suite cross-compiled for amd64. No PostgreSQL or
installed tests ran in this review.

```sh
go test -count=1 ./internal/config -run '^TestMetricsConfigurationOptionalLoopbackAndDistinct$'
go test -count=1 ./internal/httpapi -run '^TestPublicationHolder(RouteClassification|PageQuery)$'
go test -count=1 ./internal/machines -run '^Test(HolderReportStatus|PublicationCollectorHoldersMode)$'
go test -count=1 ./internal/release -run '^TestRefusesTamperedLicense$'
go test -count=1 ./internal/releasebuild -run '^Test(KeyRejectsNonPKCS8AndMultipleBlocks|RepositoryLicenseIsApacheAndNoticeRecordsNoVNC)$'
go test -count=1 ./internal/streamdriver -run '^Test(RunDrivesVerifiedSteadyTraffic|MidStreamTypedClose)$'
go test -count=1 ./internal/serviceinstall -run '^TestTeardownReinstallPathsMatchApply$'
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o /dev/null ./internal/nodeteardown
```

The S1 fixture initially refused input beneath the shared temporary directory.
[Protected](../../scripts/lab/faultclient/faultclient.go#L73) rejects a
group- or world-writable ancestor. Running the compiled test binary in
a private directory with protected ancestors passed both
`TestShareHeldWhileTheObserverContinues` and `TestVerdictRules` without
changing the checks.
