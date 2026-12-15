# G2 sampled fixes in A3, A4, A5 and A7, 2026-12-15

This [G2 review](g2-integration-delta-2026-12-15.md) covers 20 sampled
[register](../security/findings-register.md) rows at `d11f934e6`. The table
identifies implementation and test definitions at that revision. Package
paths start under [internal](../../internal) unless specified. This review
did not run tests, qualify installed systems or establish release approval.

## A3 control plane

| Finding | Implementation or decision | Regression or remaining evidence |
| --- | --- | --- |
| OPS-16 | [Known gaps](../operator/known-gaps.md) distinguishes installed work from node-local upgrade checks, drain mode and helper support for verification-only keys in `localhelper/runtime.go`. | `localhelper/TestRuntimeTrustRetiredKeyCutOverWithoutRestart` and `machines/TestNodeDrainModePermitsBoundResumeAndRefusesPlacement` cover behavior. No dedicated wording check identified. |
| OPS-30 | `machines/node_maintenance.go` identifies checkpoint dependencies and generation incompatibility. `serviceinstall/upgrade_preflight_linux.go` requires a drained workspace for local upgrade. | `machines/TestNodeMaintenancePlanDrainUpgradeAndStranding` and `serviceinstall/TestRuntimeUpgradePreflightRefusesCheckpointDependency`. Installed drill evidence remains separate. |
| OPS-39 | `cprecovery/restoreprivileges.go` directs the full restore list to a private file before filtering, avoiding the tool output cap. | `cprecovery/TestRestoreListIsPrivateCompleteAndRemoved` checks completeness and cleanup. |
| SEC-44 | `httpapi/request_limits.go` excludes credential routes from the general anonymous ceiling. Login retains its own limits. | `httpapi/TestBrowserLimitsRefuseTypedBeforeDatabase` checks login admission and OIDC callback classification. |
| SEC-50 | `httpapi/server.go` and `request_limits.go` route verified machine requests including reboot operations to node limits. | `httpapi/TestRequestLimitClassificationMatchesAuthzMatrix` checks the node route inventory. `httpapi/TestNodeRoutesLimitedPerNodeIdentity` checks isolation. |
| SEC-63 | `httpapi/authz_node_matrix_integration_test.go` exercises node-bound records with seeded cases. `machines/reboot_retirement.go` checks the retirement node and authenticates the registration node. | `httpapi/TestAuthorizationMatrixCrossNode` and `machines/TestRebootAuthorizeBindsRegistrationNode` cover the matrix and the separate registration check. |
| SEC-71 | `previewgateway/gateway.go` checks the route name in certificate selection and connection verification, then matches it to the request host. | `previewgateway/TestSEC08ResumedHandshakeStillNeedsRouteServerName` and `previewgateway/TestSEC08ServerNameMustNameTheRouteHost`. |
| SEC-72 | `cmd/control-plane/main.go` checks preview certificate names against the origin policy and compares the preview and dashboard keys. | `previeworigin/TestSEC08CertificateNamesStayOutOfDashboardSite` and `cmd/control-plane/TestSEC08PreviewKeyIsNotTheDashboardKey`. |
| SEC-73 | `previeworigin/policy.go` permits a dotted private public suffix as a base while excluding ICANN suffixes and checking site separation. | `previeworigin/TestSEC08PublicSuffixBaseAndNesting`. |
| SEC-78 | `previewgateway/gateway.go` clears headers and suppresses informational responses except protocol switching. | `previewgateway/TestBrokerBackedHTTPAndWebSocket` checks that guest Early Hints stay out of the response. |
| SEC-79 | `hostruntime/journal.go` opens records with no-follow and nonblocking flags, checks the opened inode and reapplies metadata and size checks. | `hostruntime/TestSEC65HostileRecordsRefusedByHelperReaders` covers selected readers. The additional coverage tracked by SEC-82 remains separate. |
| SEC-83 | `migrations/0082_retained_history_truncate_guard.sql` adds statement-level refusal triggers to retained history. | `migrations/TestRetainedHistoryTruncateGuardMigration` and `migrations/TestRowRefusalTablesRefuseTruncate` check migration behavior and table coverage. |
| SEC-91 | `audit/schema.go` resolves a permanent schema and qualifies table references. `audit/record.go` uses that binding for writes. | `audit/TestRecordIgnoresTemporaryAuditTables` and `audit/TestRecordIgnoresSearchPathFunctions`. |

## A4 installation

| Finding | Implementation | Regression or remaining evidence |
| --- | --- | --- |
| INS-29 | `serviceinstall/plan.go` explicitly applies requested permissions to freshly created files and directories. | `serviceinstall/TestFreshOwnedModesUnderRestrictiveUmask` checks executable and private modes under umask 077. |
| INS-33 | `packaging/control-plane/Dockerfile` creates the root filesystem directories including `/etc` with mode 0755 and installs the CA bundle with mode 0444. | No dedicated regression identified at the reviewed revision. See the [subsequent offline check](#ins-33-follow-up). The [earlier Compose report](m1-control-plane-compose-2026-11-14.md) covers another revision. |
| INS-38 | `hostruntime/ancestor_capacity_linux.go` reads ancestor memory limits. `ancestor_capacity.go` checks capacity including reservations and returns a busy refusal on insufficient headroom. | `hostruntime/TestQualificationResourceCapacityChecksAncestors` and `hostruntime/TestObserveAncestorMemoryAt`. |
| INS-41 | `cmd/control-plane/dbwait.go` gives transient database startup errors a 30-second readiness budget. | `cmd/control-plane/TestDatabaseWaitStartingUpIsRetried`, `cmd/control-plane/TestDatabaseWaitConfigurationFaultIsNotRetried` and `cmd/control-plane/TestDatabaseWaitIsBounded`. |

## A5 release and A7 governance

| Area and finding | Decision and implementation | Regression or remaining evidence |
| --- | --- | --- |
| A5 REL-03 | The [beta policy](../supported-versions.md) ships control plane and node agent together. `releasebuild/build.go` includes both binaries. | `releasebuild/TestBuildDeterministicArchiveAndCompanion` checks both archive entries. Release signing evidence remains separate. |
| A5 REL-08 | The [support policy](../supported-versions.md) limits initial support to one tested Linux distribution and kernel pair. | Policy decision only. Exact pair selection and qualification still need evidence. |
| A7 GOV-02 | The [N5 decision](../decisions-brief.md) excludes a direct SSH gateway from beta. The terminal API remains available in source. | `httpapi/TestTerminalGatewayTicketAttachReconnectAndRevocation` exercises the terminal path. It does not assert absence of a separate SSH gateway. |

## INS-33 follow-up

After the sample review, [`TestControlPlaneImageResolverPermissions`](../../internal/devcompose/image_test.go)
was added against `fcb84e0c4`. It checks the Dockerfile's directory modes,
CA bundle mode, final copy and runtime identity. On macOS arm64,
`go test -p 1 -race -count=1 ./internal/devcompose` passed. The same test
binary accepted the shipped recipe and rejected four separate temporary
copies with 0444 directory permissions, a final copy forcing 0444, a
0400 CA bundle or a root runtime user. No image was built or run.
The assembled image still needs a resolver check as UID 61003.
