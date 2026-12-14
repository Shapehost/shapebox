# Offline checkpoint import publication, 14 December 2026

The [Linux fixture](../../internal/checkpointpublication/import_publish_linux_test.go)
extends [scratch staging and seal](checkpoint-import-identity-2026-12-14.md#scratch-staging-and-seal)
through directory publication. It uses synthetic root, data, 128 MiB memory
and state files. The parent locks the private directory containing the stage,
retains independent pins, writes the original manifest and sealed
`import.json` with exclusive creation,
and syncs both files, the staged directory and its parent. A child receives
the parent directory descriptor, a synthetic checkpoint ID and a requested
interruption point.

| Child interrupted by SIGKILL | Observed state | Recovery tested |
| --- | --- | --- |
| Immediately before rename | Only the complete stage existed | Recheck the stage, rename once and sync the parent |
| After rename, before parent sync | Only the final directory existed | Recheck the final directory and repeat the parent sync |
| After parent sync, before acknowledgement | Only the final directory existed | Recheck the final directory and repeat the parent sync |

The parent verified the child signal and boundary, directory and artifact
identities, all four lengths and SHA-256 values, the original manifest
bytes and the exact seal. A second valid seal for the same binding with a
different timestamp failed replay. A same-size edit to the original root
inode also failed.

With an empty directory already occupying the checkpoint ID, Linux
`renameat2` with `RENAME_NOREPLACE` returned `EEXIST`. Both directory
identities survived and the stage remained intact. Rebuilding the test
through a temporary Go overlay with the flag cleared reproduced silent
replacement and failed the collision assertion.

## Verification and limits

Go 1.27.3 built Linux ARM64 binaries on macOS ARM64. Six import tests and
the [ordinary store refusal](../../internal/checkpoint/import_refusal_linux_test.go)
passed three times each as UID 65534 in isolated containers with no
external network or capabilities. The import fixture used a 768 MiB tmpfs.
The store test needed a private mode 0700 home for its scratch directory.
Its first launch defaulted to an unwritable root directory. All three
repeats used a dedicated 320 MiB tmpfs home. Linux ARM64 and amd64 vet
passed for both packages.

```sh
go test -count=3 -run '^TestImport' ./internal/checkpointpublication
go test -count=3 -run '^TestOrdinaryStoreRefusesReservedImportOwnership$' ./internal/checkpoint
go vet ./internal/checkpointpublication ./internal/checkpoint
```

This tests process death with a surviving parent and kernel. The six-file
directory is private to the test. Version 5 ownership exists only as a
synthetic verification input in this experiment. No ordinary store format,
grant, import authorization or launch behavior changed. Physical power loss,
durable import intent, disposal and return exceptions, production helper
publication and L18 second-host recovery still require separate evidence.
