# M1-01 component review, 14 December 2026

**Source and build review passed within the scope below.** The
[architecture](../../firecracker-orchestrator-implementation-plan.md#3-system-architecture)
assigns scheduling and desired state to the control plane, local execution
to the node and privileged host operations to the helper. These are
process and service responsibilities. The implementation shares Go
packages across them. Neither a package list nor a symbol table proves
installed isolation.

Reviewed a clean archive of `43808cddbc50d8abfc1436657eacc9ae5dea3123`
using Go 1.27.3 on macOS ARM64. The [root module](../../go.mod)
is `github.com/shapehost/shapebox`. The other tracked module is a
[hostpath test fixture](../../internal/hostpath/testdata/guardfixture/go.mod).

## Linux AMD64 build

The [release builder](../../internal/releasebuild/build.go) names five
commands. The counts below include each command itself in the total.
The internal column counts transitive packages under the project's
`internal/` directory, including direct dependencies.

| Command | Total | Internal | Observed boundary |
| --- | ---: | ---: | --- |
| control-plane | 348 | 60 | Imports the HTTP API, machine store, operations, terminal and preview relays. No localhelper or nodeclient dependency. |
| control-plane-recovery | 399 | 53 | Includes database and object storage packages. No HTTP API dependency. |
| guest-agent | 155 | 19 | Guest protocol and desktop, file and preview bridges. No machines, hostruntime, localhelper, database/sql or pgx dependency. |
| node-agent | 414 | 64 | Includes nodeclient and localhelper. The agent and root helper use separate service units with the same executable. |
| shapebox | 417 | 67 | Combines the user client with administrative installation, migration and host management code. |

None of the five dependency lists contained transitiontest, hostpathtest,
legacylayout, purgeholders or a lab command. Two paths required closer
inspection.

- The control plane imports [enrollment](../../internal/enrollment/artifact_policy.go),
  which uses hostruntime types. The dependency list therefore includes
  the Firecracker adapter. In the control-plane ELF the only text symbol
  with the adapter package prefix was `init`. The node ELF had 16,
  including `(*Client).ConfigureBoot`.
- The [node agent](../../cmd/node-agent/main.go) uses `machines.Command`.
  The machines package also imports database/sql and reaches pgx/stdlib
  through cprecovery. In the node ELF the database/sql text symbols were
  `Drivers`, `Register` and `init`. The sole pgx/stdlib text symbol was
  `init.0`. The control-plane ELF contained database methods including
  `(*DB).BeginTx` and `(*DB).QueryContext`.

These observations count named text symbols of type `T` in the two
unstripped binaries below. Compiler inlining and dead code elimination
affect the counts. No binary was launched. Recheck these paths when
moving shared command or receipt types or changing the toolchain.

| Binary | SHA-256 |
| --- | --- |
| control-plane | `d0690bc8b1faa00242ee9b973389ecdd50381940dbe785279a60b8e3742155af` |
| node-agent | `4798aef222ef6bbd70dc2a53c9d88d213dddcb084e7690864369a256db490c8e` |

## Configuration, state and transactions

[Machine admission](../../internal/machines/admission.go) stores desired
`running` separately from observed `pending`. The operation, machine,
reservation, incarnation and `operation.requested` outbox row share a
transaction. [Runtime observations](../../internal/machines/observations.go)
check prior reports and machine state before advancing the observed
revision. The observed-state update leaves the desired column alone.

The native race tests passed **47 top-level tests without skips**.
Configuration contributed 25, operations seven and historical layout
seven. The eight selected tests in the two focused commands below
covered two fixture import restrictions, four installation checks and
two commit-result checks. The [unit rendering tests](../../internal/serviceinstall/serviceinstall_test.go)
checked UID and GID 61002, systemd credentials, the service-agent bind,
empty agent capabilities and helper-only cgroup delegation. The
[commit guard](../../internal/machines/commit_result_guard_test.go)
covers direct multi-value returns. It cannot verify all rollback paths.

The operations checks inventory outbox readers and guard the absence of
production Claim and Ack callers. See the [PostgreSQL retention tests](outbox-retention-2026-12-14.md)
for separate database evidence. [Release rehearsal](format4-rebuild-2026-12-14.md#retirement-refusal-build)
counted 102 migrations.

## Database verification

On the same revision, the coordinator ran four integration tests three
times each under the race detector against disposable PostgreSQL 16.16
on loopback. All 12 executions passed in 6.329 seconds with no skips.
The [admission cases](../../internal/machines/store_integration_test.go)
covered concurrent capacity, atomic event creation and retry after
outbox failure. The [observation cases](../../internal/machines/observations_integration_test.go)
covered monotonic replay, held reservations and rollback on outbox
failure. The coordinator stopped the temporary server and removed the
cluster. The fixture supplied synthetic machine observations.

No installed services were started. Reconcile integration results and
[installed identity, restart and revocation evidence](../architecture/service-split.md)
against the chosen candidate before G1. The [November audit](m1-exit-gate-audit-2026-11-30.md)
separates OPS-12 retention policy from M1 transactional semantics.
No gate decision follows from this review.

## Full migration and operation checks

At `44d9bbe80a6612312639a908773958247ee64fb5`, the complete migration and
operations packages ran with integration tests enabled on Darwin 27.2.0
ARM64, Go 1.27.3 and a fresh loopback PostgreSQL 16.16 cluster. There
were no changes to the services, migrations, Go dependencies or operations
between the two reviewed revisions. All 110 top-level migration tests
passed in 58.785 seconds and all 23 operations tests passed in 20.462
seconds. There were no skips. The coordinator stopped the temporary
server and removed the cluster.

The migration tests covered fresh creation, replay, upgrade preservation
and schema locks. The [operation tests](../../internal/operations/store_integration_test.go)
checked concurrent idempotency, rollback on outbox failure and expired
lease refusal. [Transition tests](../../internal/operations/transitions_integration_test.go)
covered replay across a store restart, competing updates, cancellation
and rollback of failed writes. Store restart here means recreating
the store against retained database state.

The independent task review and these results support completing M1-01.
Outbox history retention, production upgrades and installed process
recovery remain separately tracked. See [retention limits](outbox-retention-2026-12-14.md).

## Reproduction

Run in a clean source archive with cached dependencies. Keep the
temporary directory outside the tree. The database command requires
a disposable PostgreSQL database with `SHAPEBOX_TEST_DATABASE_URL` set.

```sh
export GOPROXY=off GOTOOLCHAIN=local GOMAXPROCS=2
go test -p 1 -race -v -count=1 -tags integration -timeout=20m -run '^Test' ./migrations ./internal/operations
go test -p 2 -race -v -count=1 ./internal/config ./internal/operations ./internal/legacylayout
go test -p 2 -race -v -count=1 \
  -run '^Test(OnlyTestsImportTransitionFixtures|HostPathTestHarnessImportedOnlyByTests|SplitUnitsKeepCredentialsAndStateBoundaries|CommitResultGuard|CommitResultGuardExamples)$' \
  ./internal/transitiontest ./internal/hostpath ./internal/serviceinstall ./internal/machines
go test -race -v -count=1 \
  -run '^Test(HelperOwnsDelegationAndNodeRemainsUnprivileged|ReviewablePlanRejectsTamperingAndPrivilegeChanges|AccountPolicyRejectsPrivilegeAndIdentityDrift)$' \
  ./internal/serviceinstall
go test -p 1 -race -v -count=3 -tags integration -timeout=20m \
  -run '^Test(AdmissionConcurrentCapacityAndAtomicOutbox|AdmissionRollsBackReservationOnOutboxFailure|RuntimeObservationsMonotonicReplayAndReservations|ObservationOutboxFailureRollsBackEntireTransition)$' \
  ./internal/machines
(
  set -e
  export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOWORK=off GOENV=off
  d=$(mktemp -d)
  trap 'rm -rf "$d"' EXIT
  for name in control-plane control-plane-recovery guest-agent node-agent shapebox
  do
    go list -mod=readonly -deps -f '{{.ImportPath}}' "./cmd/$name" >"$d/$name.deps"
    wc -l "$d/$name.deps"
    grep -c '^github.com/shapehost/shapebox/internal/' "$d/$name.deps"
  done
  for name in control-plane node-agent
  do
    go build -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -o "$d/$name" "./cmd/$name"
    shasum -a 256 "$d/$name"
    go tool nm "$d/$name" | awk '$2 == "T" {print $3}' | grep -E '^(github.com/shapehost/shapebox/internal/vmm/firecracker|database/sql|github.com/jackc/pgx/v5/stdlib)[.]'
  done
)
```
