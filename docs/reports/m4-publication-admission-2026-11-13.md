# Snapshot publication admission — 13 November 2026

Status: source validation passed on `codex/snapshot-export-admission`, based on PR #67 (`991cabfe4fff757a9a18b3e4c4872afb949c96c9`). This increment adds the database protections needed before an upload worker can read a sealed snapshot. It does not enable an upload endpoint or mark a publication durable.

## Implemented invariants

An admitted publication binds one project, snapshot, exact source manifest, immutable publication ID and trusted backend configuration revision. Admission reserves the full logical remote size and 40 MiB of staging headroom, and creates a transfer reference in the same transaction. The backend receives no credentials or endpoint from a tenant request. Missing quota or disabled operator configuration denies new admission.

Existing project and node disk accounting includes publication staging, so machine creation, restart, snapshot capture/restore and administrative limit changes cannot consume reserved upload headroom. Snapshot deletion checks active transfer references at admission and execution authorization.

Cancellation in this foundation is limited to a publication that has never been dispatched. It atomically records terminal state and releases its reservations and transfer reference. The later worker must introduce an explicit canceling/drain/release protocol; it cannot reuse this fast cancellation after acquiring a helper reference.

Neither `local` nor `independent_unqualified` backend placement labels establish durability. The store has no successful-completion transition in this increment. No HTTP endpoint, worker dispatch or credential installation is added.

## Validation

Tested product revision: `6bb6bf8c98f4cf74d3eb3f8cd2a47460e9e2f11f`. All 521 transferred source files matched; see [source hashes](evidence/m4-publication-admission/source-hashes.json) and [validation receipt](evidence/m4-publication-admission/validation.json).

Go 1.27.3 and PostgreSQL 16.15 checks ran inside the isolated VM using disposable schemas, without installing schema 21 into the persistent service database:

```sh
go test -p 1 -tags=integration -race -count=1 -timeout=6m ./internal/machines -run 'TestPublication|TestSnapshot'
go test -p 1 -tags=integration -race -count=1 -timeout=3m ./migrations
go test -p 1 -tags=integration -race -count=1 -timeout=3m ./internal/machines -run '^TestPublicationNodeBoundsAcrossProjects$' -v
go test -p 1 -tags=integration -race -count=1 -timeout=3m ./internal/machines -run '^TestPublication'
go vet -tags=integration ./internal/machines ./migrations
CGO_ENABLED=0 go build ./cmd/...
```

- Initial publication/snapshot race suite: **18.964 s**; migration race suite: **14.291 s**. The upgrade test preserved schema-20 checksum/history and proved new quota defaults disabled.
- The other **80 lifecycle test functions** passed with the race detector in **116.491 s**, using an explicit generated selector excluding the already checked publication/snapshot functions. This covers existing machine admission, restart, stop/delete, execution, files, terminal and policy/capacity behavior affected by shared accounting.
- Cross-project node-bound tests passed in **3.385 s**: one pending slot cannot be oversubscribed; canceled identities still consume the node-wide 1,024-identity lifetime limit. An earlier misspelled selector ran no tests and receives no credit; the explicit run above is the evidence.
- Final all-publication race suite after the cancellation-history fix: **14.479 s**. Vet and Linux builds of all commands passed.

Admission tests cover disabled/unconfigured storage, remote/pending/staging quotas, current node qualification, backend revision conflict, historical idempotent replay, role/project isolation, source-delete exclusion, and concurrent admission/deletion. Existing capacity consumers cannot spend staging headroom, and administrators cannot lower limits below it. Never-dispatched cancellation restores pending capacity, retains immutable history and rejects a dispatch marker.

Review identified a missing revision-zero request event for the cancellation operation. This was fixed before delivery; replay now preserves exact event revisions 0, 1 and 2, as required by the existing event reader. Injected outbox failures prove both admission and cancellation roll back identities, operation state, charges and references together. Separate remote and staging release timestamps avoid tying retained remote storage charges to temporary worker space.

Exact final product review found no remaining blocking findings. Parent current container identities, running services and normalized firewall hash matched before and after. Older installation-baseline differences remain recorded and are not claimed repaired. No application deployment or runtime upload occurred in this increment.

The already verified local fixture remains separate evidence: [PR #67 acceptance](m4-snapshot-publication-engine-2026-11-13.md). Neither a local upload nor independent-host durability is implied by these database tests.

## Next integration

Connect current node authorization, durable worker intent/result journaling, bounded helper source reads and helper reference release. Then upload and reconstruct an actual paired snapshot, exercising worker death and source-delete races. Off-host qualification and the original milestone gates remain open.
