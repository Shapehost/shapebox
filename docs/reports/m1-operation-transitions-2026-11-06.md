# M1 durable operation transitions — 6 November 2026

Completed focused increment: `feat/m1-operation-transitions`, building on merged admission/outbox/migration foundation [PR7](https://github.com/ccycv/agents-cloud/pull/7), squash commit `ab9b2ea`. Root reviewed the intended contract below. Implementation and combined unit/real-database/race/vet validation passed after gofmt. Exact commit `3117d285d329bae7b035a95d8abebd689b266ad6` was reviewed with no blocking findings; [PR8](https://github.com/ccycv/agents-cloud/pull/8) merged as `0d56292`.

## Contract and scope

Allowed transitions are pending→running/failed/canceled and running→succeeded/failed. Terminal states are immutable. Running cancellation is rejected until a safe runtime cancellation boundary is defined; database status alone cannot prove guest execution stopped.

Transitions use compare-and-swap/version checks and exact request identity, including observed-state JSON bytes. A nil observed-state input preserves the existing value; explicit JSON null is an update. Reusing an idempotency key with a different request conflicts. A successful replay returns its original immutable transition receipt even after later operation advancement.

The durable state change, transition receipt and corresponding outbox event must commit together or roll back together. CAS and outbox lease tokens fence their database operations only; remote node assignment/generation fencing remains separate work. Admission, transition success and event acknowledgement do not prove a machine exists or a command executed.

Migration2 must upgrade existing migration1 databases while preserving migration1's recorded identity. The guest/protocol worker owns operation semantics/tests; the migration worker owns the schema upgrade and migration tests; root integrates and runs the lab. No production migration, public API, authentication or enrollment is delivered by this increment.

## Verified coverage

Root reports the final formatted source passed these checks, including new pre-database invalid-input negatives:

- Allowed graph, forbidden transitions and terminal immutability.
- Competing CAS transitions and defined conflict behavior.
- Exact-key replay versus different-request conflict, including nil versus explicit null.
- Original receipt replay after later state advancement.
- Atomic rollback under transition-event insertion failure.
- Migration1→2 upgrade, checksum drift/unknown future rejection, concurrent application and failure rollback.
- Combined Go unit, real-PostgreSQL integration, race and vet checks on the final source.

The existing disposable PostgreSQL16.15 test environment and Go1.27.3 toolchain remain the intended validation target. Root's latest admission check found no Firecracker processes, approximately15GiB available RAM and43GiB free data disk; recheck before subsequent runtime work. Test credentials remain outside repository evidence.

## Remaining milestone gates

This is bounded M1 foundation while the original M0 exit remains open. After the focused PR, the next runtime task is Android input/app-persistence, followed by authentication/bootstrap work. Android checkpoint/100cycles, broader active-I/O/fault/compatibility testing, independent dedicated hosts and off-host artifacts remain unresolved. No complete M1, release or production readiness claim follows from a passing transition package.

## Final-source commands and results

Inside the isolated Go1.27.3/PostgreSQL16.15 lab, root observed all commands pass after gofmt:

```sh
go test -p 2 ./...
go test -p 2 -race -tags integration -count=1 ./...
go vet -tags integration ./...
```

The combined race run covered the operation package in4.587seconds and migrations in2.915seconds, plus the existing guest/VMM/CLI suites. New operation integration tests cover replay after later advancement and Store reconstruction, concurrent CAS/same-key races, event-insert rollback and terminal/cancellation boundaries. New migration tests cover version1 upgrade preserving existing rows/leases and rollback of only new changes when upgrade fails. Invalid transition inputs are also rejected before database access. The formatted tested source was fetched back to the working tree.

Exact reviewed commit is `3117d285d329bae7b035a95d8abebd689b266ad6`; PR8 merged as `0d56292` after no-blocker review and passing checks. The database DSN remains protected outside repository evidence. Database restart/transport-fault and real remote-runtime execution guarantees are not inferred from Store reconstruction or package tests.
