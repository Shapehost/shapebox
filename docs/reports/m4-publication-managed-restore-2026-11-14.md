# Managed publication-backed restore — 14 November 2026

Status: bounded live local managed restore acceptance passed at `f94039604b87360a489531372adcad5c79615078`. This report does not close M4 or the independent-host/storage gates.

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

Run `service-split-c61e0da5391d` passed in **1890.625409 seconds**, with cleanup verified and 65 guest executions. Normal API admission/replay, reconstruction after confirmed local source-pair removal, managed boot, preserved root/data markers, fresh identity, stable cold restart without reimport, peer preservation and exact cleanup all passed. The source machine, local snapshot and earlier local-restored machine were deleted before publication restore admission. Initial 40 MiB staging/reference holds and successful-runtime reference release were checked.

Publication `f8ba115f5de48c35c98700acbd7cd4c1` restored machine `2c553b6dc63ac278c1c5e5faa80fcb47` through operation `0a5a39db739a818c599b404f55643b46`. The publication manifest digest was `614de9bed59c18f2c3a1a4483892f1d3cfc638b066ef2d858dd9cc786e530da7`. The remote 3072 MiB charge remained held through managed restoration. A later separate scratch reconstruction verified hashes, deleted exactly 41 known disposable objects, and then the fixture explicitly released that charge. Its `boot_tested:false` field describes that separate scratch verifier; the managed restore above did boot and cold-restart. No product GC claim is inferred.

All **583 source hashes** matched before and after the run, with no changes since start. Current parent container identities, running services and firewall digest matched the before-run snapshot. Earlier historical baseline differences remain recorded and are not claimed repaired. See [acceptance receipts and checks](evidence/m4-publication-managed-restore/acceptance.json), [source comparison](evidence/m4-publication-managed-restore/source-verification.json), and [parent before](evidence/m4-publication-managed-restore/parent-before.json)/[after](evidence/m4-publication-managed-restore/parent-after.json). The user-selected local object store remains inside the same lab VM and is not independent durable storage.

The helper retains uncertain initial allocation without booting or freeing resources. An explicit abort/recovery protocol for that crash window is not implemented. Broader import crash qualification, independent-host restore, remote retention/GC, RAM/session snapshots and full M0–M7 acceptance remain open.

## Review and delivery

Final product source review of `f94039604b87360a489531372adcad5c79615078` found no blocking CP/node or helper/hostruntime findings. The shutdown drainage issue identified during root review was fixed and its exact regression passed. [PR #73](https://github.com/ccycv/agents-cloud/pull/73) contains the increment. No new hosted workflow was added.
