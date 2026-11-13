# Bounded snapshot publication format — 13 November 2026

The pure `internal/snapshotexport` package implements a deterministic disk-pair artifact format and bounded scan/reconstruction primitives. This is source-tested format code, not an upload service, remote durability or independent-host restore. Local snapshot/fork acceptance merged in [PR #65](https://github.com/ccycv/agents-cloud/pull/65) as `6d677f7faf5885612a850c1f319391c2b6f82849`.

## Contract

Version 1 uses fixed 8 MiB logical chunks, explicit zero extents and raw nonzero objects. The manifest binds project, snapshot and source-manifest identity, disk lengths/full digests and ordered chunk digests. Validation requires exact contiguous root/data coverage and bounds the combined pair to 1 TiB and 131,072 descriptors. JSON input is capped at 32 MiB; missing, unknown, case-changed or duplicate fields, nulls, trailing values, invalid encodings, overlaps and arithmetic overflow are rejected. Canonical serialization and SHA-256 are deterministic.

`Scan` consumes trusted sealed source specifications and two stable readers, checks exact lengths and full disk hashes, emits raw chunks through a synchronous callback and returns a manifest only after both sources verify. One 8 MiB payload buffer is used; manifest metadata has separate bounds. Objects emitted before a failed final check are uncommitted staging data.

`Reconstruct` validates metadata before I/O, bounds fetched bytes, verifies chunk and full-disk digests, writes zero extents explicitly and rejects missing, corrupt, short or oversized objects, short writes, cancellation and repeated empty reads. Callers must use fresh scratch outputs, set their exact lengths, apply I/O deadlines, fsync, verify ownership and publish only after success. This package does not create files, contact storage, manage credentials or record durability.

## Validation

- Project Go 1.27.3: `go test -p 1 -race -count=1 ./internal/snapshotexport` passed in 4.036 s inside a separate diagnostic checkout in the isolated lab VM; `go vet ./internal/snapshotexport` passed. The active snapshot fixture source was unchanged.
- Local standalone Go 1.26.9 race tests passed in 4.546 s; vet passed. Project-toolchain validation above is the delivery check.
- Tests cover deterministic round trips, identity changes, maximum coverage, strict JSON rejection, sparse reconstruction into nonzero scratch buffers, wrong/truncated/extra source bytes, failed upload callbacks, missing/corrupt/short/oversized fetched chunks, full-disk mismatch, no-I/O validation failures, short writes and cancellation.

The tested files are bound by the [source hash manifest](evidence/m4-snapshot-publication-format/source-sha256.json). No hosted workflow was added.

## Remaining integration

Follow the [publication plan](../bounded-snapshot-publication-plan.md) for durable export intents, source references, authenticated chunk transport, worker journals, admission/staging quotas, a qualified S3 adapter, manifest-last publication, cleanup and source-unavailable restore. P0-11 independent object storage and a second authorized qualified host remain acceptance prerequisites. No M4 milestone is completed by this package.
