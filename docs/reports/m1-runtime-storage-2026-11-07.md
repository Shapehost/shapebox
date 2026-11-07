# Product-path runtime storage qualification

Final automatic installed-service run `service-split-9c8d4023b8dd` passed in 20.10197 seconds with verified cleanup. The helper now binds the runtime workspace to the qualified writable XFS mount, exercises actual reflink isolation, boots from reflinked root/data images and verifies the original image digests after guest exit. Node state remains `Validating`; this does not grant Ready or close M0/M1.

## Runtime behavior

The fresh preflight callback requires a clean absolute workspace strictly below the configured data directory, with protected path components, the same device and the same mount ID as the observed data directory. A nested/bind mount is rejected even if it happens to share the device number. Both the preflight observation and workspace check require writable XFS. The checks run through the existing before/after policy observation boundary.

Within the durable operation's exclusively owned work directory, the helper creates and fsyncs a 1 MiB source file, clones it with Linux FICLONE, and verifies its initial contents. It writes distinct bytes to the source and clone, fsyncs both, closes and reopens them, and verifies their complete independent contents. The owned probe files are removed with the operation work directory.

The actual jailed guest root/data images now also use FICLONE into exclusively created files. Each cloned image must match the configured source digest before UID/GID ownership is assigned and the guest starts. There is no silent full-copy fallback: unsupported or failed cloning produces a failed attempt. Binaries and kernel continue to use the existing bounded copy path.

After verified guest process exit, the helper hashes the original root/data templates again. Both must still match their pinned digests. The final `storage` evidence requires clone success, independent writes, reopen verification, actual root/data clones and unchanged source images. Cleanup also fsyncs the parent runs directory after deleting owned work, before recording a clean terminal receipt.

A failed/unsupported clone cannot overwrite an existing destination or be reported as copied success. Partial owned files remain covered by the same operation cleanup and uncertain-cleanup journal rules. No new host mounts, filesystem formatting or source-template writes are performed.

## Evidence acceptance and upgrades

New receipt success requires complete storage evidence. Current control-plane qualification also requires this evidence; stored historical receipts without it no longer count as `linux_smoke_current`. Historical client state remains readable through the existing smoke-history validation and advances through a fresh generation/challenge when safely completed. Unresolved old work is not discarded.

This is capability and write-isolation qualification on the actual runtime path, not a throughput/space-saving benchmark, full-copy fallback policy, power-loss proof or coordinated checkpoint durability proof. Resource headroom under sustained growth, snapshot publication and crash/fault matrices remain separate gates.

## Validation

Go 1.27.3 with PostgreSQL in the isolated Ubuntu 24.04 lab:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/hostruntime ./internal/installer ./internal/localhelper ./internal/nodeclient ./internal/enrollment
go vet -tags=integration ./internal/hostruntime ./internal/installer ./internal/localhelper ./internal/nodeclient ./internal/enrollment
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification
```

All passed. Final package race-test durations were 1.899, 1.255, 6.261, 1.318 and 8.432 seconds. Tests cover no copy fallback on ioctl failure, no destination overwrite, rejection of wrong cloned contents, cancellation without allocation, incomplete storage evidence, invalid workspace ancestry and retirement of historical unqualified storage. Existing identity, policy, journal, network and durable retry checks remained green. Python syntax and diff checks passed.

The [final receipt](evidence/m1-runtime-storage/service-split-9c8d4023b8dd.json) includes all storage flags as true, `mode:xfs_reflink_v1`, `probe_bytes:1048576`, real automatic control-plane acceptance/restart preservation and cleanup. [145 source/module/SQL/harness hashes](evidence/m1-runtime-storage/tested-source-sha256.json) match the final tested VM source. No source edits followed that verification.

An [earlier passing run](evidence/m1-runtime-storage/service-split-8dec3569cd4b.json), 19.697832 seconds with cleanup, is retained before the final post-exit source-template verification requirement. Its result is not relabeled as final-source acceptance.

## Preservation and next work

All runtime changes stayed inside `agents-cloud-m0-01`. The fresh read-only [parent observation](evidence/m1-runtime-storage/parent-observation.json) preserved all eight baseline container ID/name pairs and normalized firewall rules. The previously recorded rtkit-daemon discrepancy persists: 54/55 baseline services running, with uuidd additionally running. Cause remains unknown; no parent service was changed or restarted.

Next are approved artifact/pool policy and a reviewed full Ready transition, plus explicit qualification recovery/retention and runtime reconciliation. Original independent-host/off-host, Android-cycle, active-I/O and remaining M2–M7 gates stay open.
