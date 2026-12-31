# INS-01 maintenance refusals and signed staging on 29 December 2026

At `ba13a9c470830437656808b0ae2117e8b9ee5bf6` the session issuer
recorded authenticated maintenance refusals and preserved its replay
rules. The Linux transport tests also exercised staging with real files
and two processes. **INS-01 remains open.** The fixture supplied simulated
service ownership and process observations. No installed service changed
versions or rolled back.

## What ran

The Linux amd64 lab used Go 1.27.3. The first three groups ran integration
test binaries built with `-race -tags integration`. Each group used a
fresh pair of PostgreSQL 16.16 servers, with different system identifiers,
private Unix sockets and networking disabled. Both servers stopped after
each group. The last group used the
[isolated transport harness](../../scripts/ci/stage-transport.sh).

| Group | Top-level tests | Passes including subtests |
| --- | ---: | ---: |
| Session issuer, maintenance and audit refusal | 8 | 36 |
| Cross-cluster issuer and reconciliation | 11 | 64 |
| Remaining machine upgrade tests | 41 | 282 |
| Installed transport, pipe and parent fixtures | 3 | 49 |

The final runs had no skips, failures or race reports. An initial build
needed modules absent from the read-only cache. The build used a private
writable copy and the pinned module versions. The first remaining-machine
run could not inspect the package source. Mounting the same revision's
`internal/machines` read-only as the working directory allowed the full
group, including the template insertion check, to pass.

Use the [cluster setup](../../scripts/ci/restore-tests.sh) with fresh
test databases and the following selectors. The explicit session selector
matters because `TestSessionUpgradeIssuer` falls outside `^TestUpgrade`.

```bash
go test -count=1 -tags integration -race -run '^(TestSessionUpgradeIssuer|TestUpgradeMaintenance.*)$' ./internal/machines
go test -count=1 -tags integration -race -run '^TestUpgradeRefusal.*$' ./internal/audit

go test -count=1 -tags integration -race -run '^TestUpgradeIssuer(CheckpointRestoreDrift|PublicationAcrossClusters)$' ./internal/serviceinstall
go test -count=1 -tags integration -race -run '^TestUpgradeReconcile.*$' ./internal/machines

go test -count=1 -tags integration -race -run '^TestUpgrade' -skip '^TestUpgrade(Maintenance|Reconcile)' ./internal/machines
GITHUB_WORKSPACE="$PWD" bash scripts/ci/stage-transport.sh
```

## Decisions checked

A current generation and a fresh authenticated administrator session
were required for a classified refusal. A second session for the same
administrator shared the suppression window. Invalid witnesses, stale
heartbeats and changes in administrator privileges could not consume the
window. No refusal created a grant. Ambiguous runtime state and mixed
checkpoint blockers stayed unclassified.

The transport cases compared the signed catalog, both agent files, the
journal prefix and read-only interruption diagnosis under the DATA lock.

| Case | Durable result | Next inspection |
| --- | --- | --- |
| `signed_staged` | Both observers confirmed the linked staged record | Admission |
| `signed_stage_sync_failure` | Both agents remained, with only plan and intent recorded | Staging |
| `signed_stage_parent_loss` | Staging was durable but the parent confirmed only intent | Admission |

The last case injects a supervisor refusal after the write. It leaves the
parent alive for diagnosis. Recovery after actual supervisor loss requires
independent evidence. See [issuer deployment work](../design/upgrade-issuer-storage.md#remaining-deployment-work)
and [installed supervision](../design/upgrade-interruption-review.md#parent-supervision-on-27-december).

## Follow-up after a supervisor exit

A separate [reservation and recovery drill](../design/upgrade-interruption-review.md#retaining-the-intent-reservation)
terminated the supervisor after signed staging and after its simulated
writer exited. A new reader recovered the admission classification.
The same reader refused diagnosis when the independent commitment was
withheld. This exercise used disposable identities and simulated service
ownership. Installed recovery with a writer still active remains open.
