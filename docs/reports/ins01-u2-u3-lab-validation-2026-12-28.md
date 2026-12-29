# INS-01 U2 and U3 lab validation · 28 December 2026

This report records two Linux validation runs at merge commit
`3774e350a37e7dac173047964574baa8f969cb4c`.
It supplements the historical [upgrade storage report](upgrade-storage-2026-12-13.md)
with a fresh lab result. No installed Shapebox database, node, or production
service was changed.

## Lab scope

The first run used a disposable lab VM. It runs Ubuntu 24.04,
kernel `6.8.0-155-generic`, systemd 255.4 as PID 1, Docker 29.1.3, and cgroup
v2. The lab has no nested KVM or Firecracker capability, so this run does not
qualify a Firecracker guest, host-stack reboot, or independent-host evidence.

The follow-up ran on Linux amd64 with Go 1.27.3 and PostgreSQL 16.16.
Two independent database clusters used private Unix sockets inside a
container with networking disabled. Each test group got a fresh cluster pair.
The test checkouts, containers, temporary databases and binaries were
removed after validation. Shared Go caches were retained.

## U2 authorization and storage tests

The disposable PostgreSQL 16 service listened only on the lab loopback address.
The first run used this command.

```text
go test -tags integration -count=1 -timeout 45m -v ./internal/machines -run '^TestUpgrade'
```

The command exited successfully in 176.812 seconds. Forty-three top-level `TestUpgrade*`
cases passed. One test was skipped because
`TestUpgradeReconcileFencedBackups` requires PostgreSQL tools and a separate
restore server. The passing cases covered issuer and append authority,
expiry and invalidation, maintenance and placement fences, retry and
reconciliation, report settlement, target policy, and binary-only behavior.

## Recovery and independent issuer checks

The follow-up used the cluster setup, distinct system identifier check and
cleanup from [restore-tests.sh](../../scripts/ci/restore-tests.sh). It built
race-enabled binaries offline in the Go container, then ran them as the
unprivileged PostgreSQL user in their respective package directories with
the source and restore test URLs set to the independent clusters.

```sh
GOMAXPROCS=3 GOTOOLCHAIN=local GOPROXY=off go test -c -tags integration \
  -race -p 2 -o /out/ ./internal/machines ./internal/serviceinstall

# Mount /out read-only at /tests in the PostgreSQL container.
/tests/serviceinstall.test -test.v -test.count=1 -test.timeout=8m \
  -test.run '^TestUpgradeIssuer(CheckpointRestoreDrift|PublicationAcrossClusters)$'
/tests/machines.test -test.v -test.count=1 -test.timeout=8m \
  -test.run '^TestUpgradeReconcile.*$'

# Use a fresh cluster pair for the remaining machine tests.
/tests/machines.test -test.v -test.count=1 -test.timeout=15m \
  -test.run '^TestUpgrade' -test.skip '^TestUpgradeReconcile'
```

All 44 machine upgrade tests (190 subtests) and both issuer tests (22
subtests) passed with zero skips, failures or race reports. The previously
skipped `TestUpgradeReconcileFencedBackups` passed both the before-report
and after-report cases in 2.14 seconds total. The final selector excluded
only the reconciliation cases already run on the first cluster pair.

## U3 service-install source tests

The first run also checked the installer on Linux.

```text
go test -count=1 -timeout 20m -v ./internal/serviceinstall \
  -run '^(TestUpgradePlan|TestUpgradeInterruption|TestUpgradeRollback|TestUpgradeHealth|TestUpgradeCurrent|TestUpgradeIssuer|TestUpgradeNodeHealthAck|TestUpgradeNodeStart|TestRunningUpgradeUnits|TestUpgradeReport)'
go vet ./internal/serviceinstall
```

Both commands succeeded. Eighty-one top-level test cases passed with no skips or
failures, and `go vet` passed. The suite exercised plan projection and
preflight refusal, journal replay, rollback, health acknowledgement, node
startup, running-unit observation, and upgrade reporting.

## What this proves

The [29 December follow-up](ins01-issuer-staging-2026-12-29.md)
adds the session issuer, classified maintenance refusals and signed
two-process staging to the evidence below.

The U2 and U3 internal authorization, journal, replay, rollback, health, and
reporting primitives passed the focused suites at the revision above. The
restore check covers backups on both sides of report settlement. These tests
do not exercise an installed node changing versions or restarting its services.

## What remains open

INS-01 remains open. This revision has no supported production
entry points for `node-upgrade-authorize`, `node upgrade-plan`,
`node upgrade-apply`, `node upgrade-verify`, or `--recover`. The existing issuer
and plan functions require independently authenticated host, release,
generation, maintenance, and runtime evidence, and no production evidence
adapter currently supplies that evidence. Exposing a caller-supplied evidence
wrapper would bypass those checks and is therefore not a valid fix.

The required installed-node U3 systemd drill and the U5 host-stack evidence
also remain outstanding. The [INS-01 finding](../security/findings-register.md#ins-01)
and [operator known gaps](../operator/known-gaps.md#upgrade-and-maintenance)
remain open until those product and evidence paths are implemented and
qualified.
