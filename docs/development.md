# Development and isolated verification

The repository pins Go 1.27.3 (`go.mod`) and pgx v5.11.0. The Mac checkout is for editing; Go builds and tests run in the `golang:1.27.3` container, either in [hosted CI](ci.md) on GitHub-hosted runners or on the lab-host runner. KVM, guest, kernel and installed-host work needs a lab host and is not part of CI. M0's broader qualification gate remains open despite successful nested experiments.

## Toolchain and dependencies

Use Go 1.27.3: CI uses the digest-pinned `golang:1.27.3` image (`.github/workflows/ci.yml`). Set `GOTOOLCHAIN=local` so the Go command cannot silently select or download another compiler. The first lab installation of the toolchain is recorded in the [M1 report](reports/m1-operations-2026-11-06.md).

`go.mod` and `go.sum` own dependency identity; a dependency change needs review before validation. The typed Firecracker adapter remains a standard-library client; the [decision](architecture/firecracker-adapter.md) rests on bounded API coverage and lifecycle ownership. Hosted CI ([CI](ci.md)) runs the source checks on every pull request.

## Focused commands

Run from the repository with the pinned toolchain selected:

```sh
export GOTOOLCHAIN=local
go version
go test ./...
go test -race ./internal/guestprotocol ./internal/vmm/firecracker ./cmd/lab-runtime
go vet ./...
```

`internal/hostruntime` needs a prepared environment (protected tmpfs `TMPDIR`, `GOTMPDIR` unset, `/etc/machine-id`, root for its root-only fixtures); see [hostruntime test environment](testing/hostruntime-test-environment.md). `internal/nodeclient` is fsync-bound: give it a tmpfs `TMPDIR` (under 10 minutes with `-race`) or `-timeout 60m` on a disk; see [nodeclient test environment](testing/nodeclient-test-environment.md). These commands validate source behavior, not KVM runtime or PostgreSQL integration. For the database suites, supply `SHAPEBOX_TEST_DATABASE_URL` naming an explicitly disposable PostgreSQL 16 database (CI uses a throwaway `postgres:16.16` service container per job). Never paste a real DSN into a report, commit it or enable shell tracing around its loading.

Test and fixture variables use the `SHAPEBOX_` prefix (`SHAPEBOX_TEST_DATABASE_URL`, `SHAPEBOX_TEST_S3_*`, `SHAPEBOX_KNOWN_DEFECTS`, `SHAPEBOX_UPDATE_GOLDEN`, `SHAPEBOX_CHECKPOINT_TEST_PARENT`, …) and the guarded test database is `shapebox_test`. The pre-rename names of these variables are not read any more (rename slice R10, no dual names): a test whose variable is set only under the old name skips. `go test ./internal/docscheck` (`TestTestEnvNamesAreShapebox`) refuses the old names outside the historical records and the pinned lab tools.

```sh
go test -tags integration ./internal/operations ./migrations -count=1
go test -tags integration -race ./internal/operations ./migrations -count=1
go vet -tags integration ./internal/operations ./migrations
```

The tests create random owned schemas and clean up those schemas. Missing DSN makes the integration tests skip; a skipped run is not database acceptance. Do not point them at a shared application or production database. The migration package exposes `Apply(ctx, db)` with embedded checksum-verified migrations, transaction-scoped locking and drift rejection. `control-plane` and `shapebox bootstrap` apply them at start, and with the database role split `shapebox db migrate --config FILE` does ([upgrade](operator/upgrade.md#control-plane)).

The operation store provides atomic admission/outbox insertion and scoped idempotency. Outbox claims are leased with database time and acknowledgement fencing. This is at-least-once delivery; downstream consumers must deduplicate and separately fence remote effects. Neither a successful operation insert nor event acknowledgement proves a microVM exists.

## Runtime evidence and completion

Use the [lab harness documentation](../scripts/lab/README.md), [Android candidate pipeline](architecture/android-kernel-candidate.md) and [tracker](implementation-tracker.md) for actual runtime experiments. They enforce owned paths/resources and preserve failed attempts. Do not infer hardware compatibility, active-write durability or Android checkpoint correctness from ordinary Go/database tests.

For each increment, record the exact reviewed revision, relevant command results, runtime fingerprints and remaining gates. Changes land through pull requests, merged with a merge commit after review and green hosted checks. No production deployment, release signing or host purchase is implied by development work.

Hosted source checks (gofmt, vet, unit, PostgreSQL 16 integration suites, hostruntime source guards, promtool) are in `.github/workflows/ci.yml`; [CI](ci.md) lists what runs, what is excluded and why, and the owner step that makes them required checks (GOV-01).

For the M1 foundation (6 November), root passed the combined lab run `go test -p 2 ./...`, `go test -p 2 -race -tags integration -count=1 ./...` and `go vet -tags integration ./...` after tidy/gofmt. [Recorded results and remaining review gate](reports/m1-operations-2026-11-06.md). Parallelism2 bounds this shared lab workload; no production or host-enrollment claim follows.

The operation-transition/migration2 increment also passed those combined commands after gofmt on Go1.27.3/PostgreSQL16.15: operation race4.587s, migration race2.915s, with existing guest/VMM/CLI suites included. [Transition coverage and pending exact-revision review](reports/m1-operation-transitions-2026-11-06.md).
