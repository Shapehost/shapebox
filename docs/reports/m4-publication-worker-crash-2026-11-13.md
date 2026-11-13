# Managed publication worker crash qualification

Status: source checks passed; actual isolated-lab run in progress. This qualifier does not close full M4 or off-host durability.

The opt-in `--publication-worker-crash` fixture extends managed local publication. A root-only, fixed-lab observer verifies the first root chunk through the exact S3 key and requires the publication manifest to be absent. The fixture validates the owned node executable, UID, capability set, unit configuration and process start time before opening a pidfd. It freezes that exact process, observes the boundary again, verifies a prepared journal without a result, retained source/staging/remote holds and HTTP 409 deletion fencing, then kills the owned node. Recovery must use the existing automatic service restart, unchanged helper/gateway identities and configuration, and the same immutable publication command. The existing paired fixture must subsequently verify publication/release, delete the local pair, reconstruct and fully hash both disks, and dispose of only its exact remote keys.

A missed interruption boundary fails qualification. Before-kill failures resume the frozen process; post-kill failures restore the owned node service. No parent-host application or service is a signal target.

## Validation so far

- Linux Go race tests: `go test -p1 -race -count=1 -timeout=3m ./cmd/lab-publication-observe`, passed in 1.025 seconds.
- `go vet ./cmd/lab-publication-observe` and Linux observer build passed.
- Python compilation and 10 publication plus 5 paired-fixture tests passed.
- Invalid crash-only arguments fail before host actions.
- 550 local and VM source/module/harness hashes matched before the actual run.
- Actual run and final immutable-revision review remain pending.

## Performance decision

Fresh export authorization currently revalidates generation and hashes qualification artifacts for each 8 MiB chunk. The preceding managed run measured about 582 seconds between prepared journal and verified publication. Metadata-only caching would weaken byte-integrity checks, so this increment retains the checks and gives only the crash qualifier a bounded 1800-second publication window and 3600-second outer window.

Kernel fs-verity is a possible stronger design primitive, but its supported filesystem requirements do not match the current XFS runtime. The runtime also requires same-filesystem reflinks and has no full-copy fallback. No filesystem migration, metadata-only integrity cache or provider provisioning was performed. Efficient generation validation remains separate work. [Kernel fs-verity documentation](https://www.kernel.org/doc/html/latest/filesystems/fsverity.html).

Independent P0-11 storage, source-unavailable second-host restore, remote GC/retention, dispatched cancellation and full M0–M7 acceptance remain open.
