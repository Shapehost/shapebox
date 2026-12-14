# Metrics and Android result reads, 14 December 2026

Three tests reproduced unconfirmed store results at `22fe38db2`.
On commit error the store returned aggregate counts, recent operations,
step samples and an advanced cursor, or a completed Android installation
refusal. At `09692b62e`, these read errors return no data and keep the
caller's original cursor. The [metrics consumer](../../cmd/control-plane/metrics.go)
already ignored samples on error. The tests establish a store contract.
They do not demonstrate lost metrics in a running deployment.

- The [metrics fixture](../../internal/machines/observability_integration_test.go)
  tests rollback and missing commit acknowledgement during initialization
  and a populated page. A confirmed retry reads all three expected samples
  and a follow-up read returns none. A separate test hides a required column
  on one temporary database connection. The interrupted read discards
  previously collected counts. A retry sees the fixture's four CPUs.
- The [Android fixture](../../internal/machines/android_integration_test.go)
  records a synthetic install refusal. Both failed reads return an empty
  record. A confirmed read still presents the typed refusal in the
  requesting session. No device or APK installation was involved.

On macOS ARM64 with Go 1.27.3 and PostgreSQL 16.16, the changes applied
to a clean export of `9b27566e1` passed 54 top-level race runs in
33.769 seconds. Three additional missing-column runs passed in 3.208
seconds on `e26216b4f` with the final changes. Integration vet and the
audit suite passed. All temporary clusters stopped. Both control-plane
metrics tests passed under race detection at `09692b62e`.

Use an isolated database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(Observability|OperationStepSamples|Android|NodesBelowSecurityFloor|CheckpointStatesMatchConstraint|PublicationRetentionOperationLabels)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
go test -p 1 -race -v -count=1 -run '^TestControlPlane(HTTP)?Metrics' ./cmd/control-plane
```
