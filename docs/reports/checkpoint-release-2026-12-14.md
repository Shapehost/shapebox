# Collection after planned relinquishment, 14 December 2026

At `4522c493f`, the [store](../../internal/checkpoint/collection_relinquished.go)
can remove a relinquished checkpoint under a distinct release command.
A caller must first authenticate the command and source fence under the
workspace lock. The storage API checks structure and exact identity only.
There is no production caller, control-plane release or installed proof.

## What survives collection

The immutable intent and receipt bind the checkpoint manifest, durable
manifest digest, v4 owner digest, relinquish operation, source fence,
release operation and release command digest. The owner remains
`relinquished`. The store keeps the publication record and ownership
evidence. The new receipt shares the existing collection name, with an
explicit v4 format and a mandatory authority field. The ordinary and
transition collectors reject that history. A lookup never advances a
partial intent and requires a fresh durability barrier before confirmation.

[Deletion](../../internal/checkpoint/collection.go) checks the original
directory and surviving file identities. For v4, each survivor is hashed
before any further deletion and again when selected. The store rechecks
the directory and entry names before removal and confirms directory
absence before reporting completion. The exclusive owner lock is still
required. Checks on names cannot make multiple filesystem calls atomic
against an unrelated privileged writer.

## Recovery tests

The [fixture](../../internal/checkpoint/collection_relinquished_test.go)
used 128 MiB of synthetic memory. It stopped after the durable intent, each
of five unlinks, before directory removal and after directory removal.
Only matching authority completed the operation. Six child processes
died around publication of the two metadata records. Three simulated I/O
errors after sync returned no receipt and a later exact retry succeeded.

[Independent review](../../internal/checkpoint/collection_relinquished_review_test.go)
reproduced deletion after a directory group change and deletion of a
replacement directory at the last removal boundary. After the fix, all
17 review cases passed on isolated Linux ARM64 including the privileged
group change. The macOS ARM64 race run of
`go test -race -v -count=1 -run 'Collect|Relinquish|ExportHold|StoreMutation' ./internal/checkpoint`
passed 43 top-level tests in 74.002 seconds. The group case alone skipped
on macOS. Native and Linux amd64 vet passed. The clean archive passed
default and integration vet, 24 host-runtime guards and the host-path guard.

This proves no remote transfer, admission, quota release, source machine
deletion or requalification. A return must still check a separately
accepted receipt, an unused checkpoint, no live attempt and a new audited
qualification under the same source fence.

## Return after a planned move

At `ecf0daa5a` the [offline return check](../../internal/checkpointpublication/return.go)
compares the source history, accepted relinquishment, independent release
authority and exact lookup receipt. It requires the original node and host,
a matching platform class and pool, a sanctioned stack, eligible capacity
and import support. It also checks that the controller accepted the
collection after the original fence review and recorded an audited
administrator requalification strictly later. The guest and helper clocks
cannot order those events. An existing consumption marker, a consumed
checkpoint or an outstanding attempt prevents return.

The [fixture](../../internal/checkpointpublication/return_test.go) passed
three race runs with 28 refusal cases per run. It also confirmed that the
ordinary cross-host path continued to reject the source host. On the same
revision, 59 top-level tests in `internal/checkpointpublication` passed
with integration tags and the race detector in 23.781 seconds, with no
skips, on macOS ARM64 with PostgreSQL 16.16 and loopback MinIO.

The fixture supplies authenticated facts. Live evidence gathering,
transactional admission, command issuance, import, launch and settlement
still require implementation and an installed exercise.

## Linux package rerun

The full Linux ARM64 checkpoint suite at `d86372617` passed in 611.136
seconds after the method inventory correction. Of 152 top-level tests,
150 passed. Only `TestCheckpointFaultChild` and `TestOwnershipProcessChild`
skipped direct invocation because they are subprocess entry points.
Both separate real-filesystem controls passed and the cgroup reported
zero OOM kills. This supersedes the package failure at `4522c493f`.
It covers the isolated Linux fixture. Installed recovery remains open.
