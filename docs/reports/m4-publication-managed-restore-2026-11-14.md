# Managed publication-backed restore — 14 November 2026

Status: implementation and focused source validation; live managed restore acceptance pending. This report does not close M4 or the independent-host/storage gates.

The increment adds publication restore admission and CLI/API access, schema 24 staging/reference reservations, a dedicated node importer, pinned-manifest reconstruction and root-owned final disk import. The normal runtime starts only after a durable full-hash preparation gate. See the [contract](../publication-managed-restore.md) for authority, recovery and accounting details.

## Source validation

The first Go 1.27.3 pass ran inside the existing isolated Ubuntu 24.04 VM, using real PostgreSQL for integration tests:

- `go test -p 1 -race -count=1 -timeout=5m ./internal/hostruntime ./internal/executiongrant ./internal/localhelper -run 'Publication|RestorePinned'`: passed.
- `go test -p 1 -tags=integration -race -count=1 -timeout=5m ./internal/machines ./migrations -run 'PublicationRestore|Publication.*Restore|RestorePublication'`: passed.
- `go test -p 1 -race -count=1 -timeout=5m ./internal/nodeclient ./internal/userclient ./internal/httpapi ./cmd/node-agent ./cmd/vmctl`: passed.
- The initial engine test selector matched no tests; corrected `go test -p 1 -race -count=1 ./internal/snapshotpublication -run TestPinnedRestore` passed.
- `go test -p 1 -tags=integration -race -count=1 -timeout=5m ./internal/httpapi`: passed in 27.358 seconds.

The PostgreSQL tests simulate a deleted local snapshot and unavailable source node while selecting a qualified second target. That is source-level evidence, not a live two-host restore.

Final source checks also passed: focused node restore race tests, affected vet checks and Linux builds. A root review identified import-seal shutdown ownership drainage; Close now cancels and waits for the seal before releasing locks, with a deterministic regression test. All 583 implementation/harness source hashes match the VM. The guest-agent SHA-256 remains `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`; the existing qualified guest candidate is reused. Python publication and paired-snapshot fixture tests passed (24 checks).

## Live acceptance and limits

Pending: normal API admission/replay, reconstruction after confirmed local source-pair removal, managed boot, preserved root/data markers, fresh identity, stable cold restart, peer preservation and exact cleanup. The user-selected local object store remains inside the same lab VM and is not independent durable storage.

The helper retains uncertain initial allocation without booting or freeing resources. An explicit abort/recovery protocol for that crash window is not implemented. Broader import crash qualification, independent-host restore, remote retention/GC, RAM/session snapshots and full M0–M7 acceptance remain open.
