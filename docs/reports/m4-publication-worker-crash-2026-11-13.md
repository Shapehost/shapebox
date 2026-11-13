# Managed publication worker crash qualification

Actual run `service-split-5db81b905951` passed in **1219.113580 seconds**, including cleanup. Source `2b60e5ea3b785c63c4bb11c8356d6c43c3d3beba` matched all **550 files** before and after execution. This qualifies one interrupted local publication, not full M4 or off-host durability.

The opt-in `--publication-worker-crash` fixture extends managed local publication. A root-only, fixed-lab observer verifies the first root chunk through the exact S3 key and requires the publication manifest to be absent. The fixture validates the owned node executable, UID, capability set, unit configuration and process start time before opening a pidfd. It freezes that exact process, observes the boundary again, verifies a prepared journal without a result, retained source/staging/remote holds and HTTP 409 deletion fencing, then kills the owned node. Recovery must use the existing automatic service restart, unchanged helper/gateway identities and configuration, and the same immutable publication command. The existing paired fixture must subsequently verify publication/release, delete the local pair, reconstruct and fully hash both disks, and dispose of only its exact remote keys.

A missed interruption boundary fails qualification. Before-kill failures resume the frozen process; post-kill failures restore the owned node service. No parent-host application or service is a signal target.

## Source validation

- Linux Go race tests: `go test -p1 -race -count=1 -timeout=3m ./cmd/lab-publication-observe`, passed in 1.025 seconds.
- `go vet ./cmd/lab-publication-observe` and Linux observer build passed.
- Python compilation and 10 publication plus 5 paired-fixture tests passed.
- Invalid crash-only arguments fail before host actions.
- 550 local and VM source/module/harness hashes matched before the actual run.
- Root and coordinator reviewed exact implementation `2b60e5ea3b785c63c4bb11c8356d6c43c3d3beba` with no blocking findings. The observer also received a focused source review.
- All 550 hashes remained unchanged after the passing live run. Existing control-plane, node-agent and vmctl binary hashes exactly matched PR #70; only the new observer command needed a new binary.

## Performance decision

Fresh export authorization currently revalidates generation and hashes qualification artifacts for each 8 MiB chunk. The preceding managed run measured about 582 seconds between prepared journal and verified publication. Metadata-only caching would weaken byte-integrity checks, so this increment retains the checks and gives only the crash qualifier a bounded 1800-second publication window and 3600-second outer window.

Kernel fs-verity is a possible stronger design primitive, but its supported filesystem requirements do not match the current XFS runtime. The runtime also requires same-filesystem reflinks and has no full-copy fallback. No filesystem migration, metadata-only integrity cache or provider provisioning was performed. Efficient generation validation remains separate work. [Kernel fs-verity documentation](https://www.kernel.org/doc/html/latest/filesystems/fsverity.html).

Independent P0-11 storage, source-unavailable second-host restore, remote GC/retention, dispatched cancellation and full M0–M7 acceptance remain open.

## Actual acceptance

[Final run receipt](evidence/m4-publication-worker-crash/service-split-5db81b905951.json), [durable publication journal](evidence/m4-publication-worker-crash/publication-journal.json), [source checks](evidence/m4-publication-worker-crash/source-validation.json), [post-run source comparison](evidence/m4-publication-worker-crash/source-comparison-after-live.json).

Publication `820aff61764ff49447afd667178bebf8` retained immutable command digest `29480b8e0ad7fbe9092428817ce5870725f5d1cfdbd58c8e55437a0d08a1251f`. Both observations verified the same 8 MiB chunk and absent manifest, including while the node was suspended. At that boundary the journal was prepared without a result, deletion returned conflict, and source/staging/remote holds remained. The exact owned node changed from PID 122461/start 4011659 to PID 122685/start 4013276 through automatic restart; helper/gateway process identities and configuration remained unchanged.

The resumed worker published manifest `aa2fcc6ba9dd4fa65640ee6dd977284be20dea08a2cce1f56ac789b62778df59`. Control-plane verification completed at `2026-11-13T21:30:28.221020Z`; final source release acknowledgement followed at `21:30:28.256640Z`. Completion released source/staging while retaining the 3072 MiB remote charge. The fixture subsequently deleted the source and local snapshot pair, reconstructed the 2 GiB root and 1 GiB data disks from stored objects, fsynced and fully hashed both, removed scratch and verified deletion of exactly 41 fixture objects. Only then did fixture-only SQL release its remote charge. Final `remote_charge_retained=false` reflects this explicit disposal, not product GC. Local machine/snapshot reservations and installation cleanup also passed.

[Parent comparison](evidence/m4-publication-worker-crash/parent-preservation.json) shows equal current containers, running services and normalized firewall digest. Earlier historical-baseline differences remain recorded and are not claimed repaired. No failed live attempt occurred in this increment. The receipt's reused `clean_stop` subobject is not a full standalone graceful-shutdown qualifier; the paired snapshot's positive clean-stop receipts and overall paired acceptance passed.

This test does not boot the remotely reconstructed disks, qualify a second independent host, prove every crash boundary or remove the generation-validation performance limit. Next implementation: dispatched cancellation with verified drainage and retained remote cleanup debt, preserving full hashing. Independent storage remains deferred under the user's local-storage-first direction.
