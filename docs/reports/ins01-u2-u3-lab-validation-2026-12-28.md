# INS-01 U2 and U3 lab validation · 28 December 2026

This report records the focused Linux validation run against the current
`origin/main` merge commit `3774e350a37e7dac173047964574baa8f969cb4`.
It supplements the historical [upgrade storage report](upgrade-storage-2026-12-13.md)
with a fresh lab result. No installed Shapebox database, node, or production
service was changed.

## Lab scope

The run used the disposable `agents-cloud-lab-1` VM. It runs Ubuntu 24.04,
kernel `6.8.0-155-generic`, systemd 255.4 as PID 1, Docker 29.1.3, and cgroup
v2. The lab has no nested KVM or Firecracker capability, so this run does not
qualify a Firecracker guest, host-stack reboot, or independent-host evidence.

The test clones and the PostgreSQL container were removed after validation.
The shared Go module and build caches were retained for later work.

## U2 authorization and storage tests

The disposable PostgreSQL 16 service listened only on the lab loopback address.
The focused command was:

```text
go test -tags integration -count=1 -timeout 45m -v ./internal/machines -run '^TestUpgrade'
```

Result: exit 0 in 176.812 seconds. Forty-three top-level `TestUpgrade*`
cases passed. One test was skipped because
`TestUpgradeReconcileFencedBackups` requires PostgreSQL tools and a separate
restore server. The passing cases covered issuer and append authority,
expiry and invalidation, maintenance and placement fences, retry and
reconciliation, report settlement, target policy, and binary-only behavior.

## U3 service-install source tests

The focused Linux command was:

```text
go test -count=1 -timeout 20m -v ./internal/serviceinstall \
  -run '^(TestUpgradePlan|TestUpgradeInterruption|TestUpgradeRollback|TestUpgradeHealth|TestUpgradeCurrent|TestUpgradeIssuer|TestUpgradeNodeHealthAck|TestUpgradeNodeStart|TestRunningUpgradeUnits|TestUpgradeReport)'
go vet ./internal/serviceinstall
```

Result: exit 0. Eighty-one top-level test cases passed with no skips or
failures, and `go vet` passed. The suite exercised plan projection and
preflight refusal, journal replay, rollback, health acknowledgement, node
startup, running-unit observation, and upgrade reporting.

## What this proves

The U2 and U3 internal authorization, journal, replay, rollback, health, and
reporting primitives are passing their focused Linux and PostgreSQL suites on
the current merge commit. The result is useful regression evidence for the
implementation slices already merged.

## What remains open

This is not an INS-01 closure. The repository still has no supported production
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
