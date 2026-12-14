# Node inventory and readiness, 14 December 2026

**M1-06 remains in progress.** The installed release needs live-machine
rediscovery and an operator view checked against the same node. The
[November audit](m1-exit-gate-audit-2026-11-30.md) and
[December component review](m1-component-review-2026-12-14.md) cover other parts
of M1.

## Node state and inventory

At `36d5a924bd1dda8dd32e5c65df30e30a019bdc8f`, the
[inventory view](../../migrations/0008_qualification_retirement.sql)
requires a valid certificate, heartbeat newer than two minutes, current
unretired qualification bound to node, generation and epoch, preflight
and XFS evidence and an active matching artifact policy for the pool.
The [node list](../../internal/enrollment/node_pages.go) reads that state
and separately returns sequence, heartbeat, certificate expiry, reported
capabilities and readiness scope. Each page is an independent read.

A clean export on macOS ARM64 with Go 1.27.3 and disposable PostgreSQL
16.16 passed 13 top-level tests and nine subtests under the race detector
without skips. Zero fixture schemas remained before shutdown. Reproduce
with `SHAPEBOX_TEST_DATABASE_URL` set to an isolated test database.

```sh
enrollment='UpgradeHeartbeatInvalidation|QualificationEpochReplayExpiryAndRevocation|QualificationRejectsIncompleteAndWrongNode|LegacyQualificationIsNotCurrentAfterPolicyUpgrade|ArtifactPolicyReadinessAndDemotion|ListPagesBeyondLegacyLimit|RotationReplayOverlapAckAndSequence'
api='NodePageQueryIsStrict|OnlyNodeInventoryAcceptsQuery|AdminTicketCancellationAndNodePagination|NodeAdminAuthorizationAndUntrustedInventory|QualificationStatusPrunedShape|QualificationRetentionRefusalsAreTyped'
go test -p 1 -race -count=1 -tags integration -timeout=5m \
  -run "^Test($enrollment|$api)$" ./internal/enrollment ./internal/httpapi
```

- [Policy checks](../../internal/enrollment/artifact_policy_integration_test.go)
  kept a qualified node Validating until the matching artifact approval.
  The Linux microVM scope accompanied Ready. Changes to policy, heartbeat,
  qualification, certificate, generation or legacy evidence removed that
  readiness. Revocation returned Revoked.
- [HTTP inventory checks](../../internal/httpapi/nodes_authorization_integration_test.go)
  confirmed that a heartbeat claiming Ready in capabilities left the node
  Validating. The [pagination tests](../../internal/httpapi/nodes_admin_integration_test.go)
  followed server cursors across pages.
- [Client process recovery](s12-enrollment-process-death-2026-12-14.md)
  separately recovered enrollment and heartbeat after lost replies.

## Dashboard correction

The [dashboard asset tests](../../internal/httpapi/assets_test.mjs)
initially passed all 71 cases on Node 22.22.3. Extending one case and
adding three reproduced four failures. A repeated cursor could display
duplicate hosts as a successful read. A failed refresh could leave a
stale Ready row and its open confirmation on screen. An incomplete
page sequence or a late prior response could also look current.

At `49e1520fe`, [refreshNodes](../../internal/httpapi/assets.go)
clears the previous rows and confirmation when it starts. Only the
latest complete response can populate the list. An unavailable inventory
is distinct from a successful empty result. A further cursor at page 200
reports unavailable. The 500-row request size and server readiness rules
are unchanged. The [9d1808855 build](format4-rebuild-2026-12-14.md#inventory-and-preflight-build) includes the correction.

All 74 asset cases and all 272 tests across `internal/httpapi/*test.mjs`
passed with no skips. The latter count includes the asset cases.
`go test -race -count=1 ./internal/httpapi` and both ordinary and
integration-tagged vet passed. The dashboard tests use a simulated DOM.

## Isolated smoke and journal

On the same `36d5a924b` source, [TestReleaseNSmokeProfile](../../internal/hostruntime/release_n_smoke_test.go)
passed with Python 3.12 and Go race detection. Five other top-level tests
and 19 subtests skipped on macOS because the [journal fixture](../../internal/hostruntime/journal_test.go)
requires a root-owned workspace. Four parent tests reported pass with
skipped children. They receive no credit from that run.

A Linux ARM64 test binary built with Go 1.27.3 and CGO disabled ran on
kernel 6.8.0-100-generic in an offline disposable Alpine 3 container with
a read-only root, private tmpfs and no host mounts. Both binary hashes
matched `06dbaa25b34a330b52bcaa22253b8a3cda671b3963dac2f90e98741cea237335`.
The nine affected tests plus replay and profile conflict passed without
skips or race instrumentation. The fixture uses a fake runner.

```sh
artifacts='ArtifactGenerationEqualityUsesContent|EachArtifactChangeInvalidatesGeneration|ArtifactsRequiredForQualificationButHistoryRemainsReadable|ArtifactDriftDuringSmokeCannotPass'
generation='GenerationChangeRejectsReplayWithoutRelaunch|GenerationDriftDuringSmokeCannotSucceed|GenerationObservationFailureLeavesNoIntent|CorruptGenerationBlocksWorkspace|PolicyChangeDuringSmokeFailsReceipt'
./hostruntime.test -test.count=1 -test.v -test.timeout=90s \
  -test.run "^Test(ReplayAndProfileConflict|$artifacts|$generation)$"
```

## Remaining installed evidence

The [R8 drill](r8-fresh-install-drill-2026-12-13.md#observations-in-utc)
observed Ready before and after a reboot, current smoke and approved
artifacts. Its machine had already been deleted before reboot. The
[Linux runner](../../internal/hostruntime/runner_linux.go) checks guest
readiness, block I/O, network probes and cleanup. An isolated
[Firecracker snapshot test](firecracker-cut-2026-12-14.md) does not
exercise that entire runner.

1. Reconcile all mandatory smoke checks against the installed candidate
   and retain receipt, generation and policy evidence. The earlier failed
   DNS check [left the node Validating](m5-lab02-node-journal-2026-11-23.md).
2. Repeat [R2](../runbooks/m1-follow-on-release-n.md#r2-live-machine-across-restarts-g4)
   on a current installation. Confirm the same VMM identity and accurate
   inventory after separate control-plane and node restarts, fresh
   heartbeats, deletion and settlement. [November evidence](m3-lab02-step3-rerun9-2026-11-19.md)
   applies to `85718976`. The optional helper restart requires a drained
   host. [Classified exits](node-exit-observations-2026-12-14.md) leave
   [INS-40](../security/findings-register.md#ins-40) open.
3. Repeat [R5](../runbooks/m1-follow-on-release-n.md#r5-node-overview-checklist-m1-06-on-the-installed-release)
   with the installed dashboard and matching CLI. Compare advancing
   heartbeat and sequence, capability labels, ticket dismissal, cancelled
   revocation and viewer behavior. Record desktop and 390×844 evidence
   tied to the control-plane digest, without secrets. The [November UI
   report](m1-node-overview-2026-11-06.md) used an older test VM.

All 73 synthetic follow-on and pin checks passed with Python 3.12
using `python3 -B -m unittest discover -s scripts/lab -p 'test_m1_followon*.py'`.
The [format 4 and publication recheck](m1-followon-publication-2026-12-14.md)
verified all five files against the merged pins. Preserve the [retained markers](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check).
No installed host was used for this review.
