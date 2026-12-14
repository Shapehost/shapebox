# Checkpoint consumption marker races, 14 December 2026

The [§4.6 verifier](../../internal/checkpointpublication/marker.go) returned
the original receipt when a synthetic listing placed its version's creation
at the end of COMPLIANCE retention. The body and version ID matched and
the retention deadline was still ahead of the caller's clock. The verifier
had discarded the listing timestamp before reading the version.

The verifier now carries the oldest data version's metadata through the
read. The returned version ID and Last-Modified must agree with the listing
at whole-second precision, the resolution of the HTTP date. Retention must
extend strictly past both observations and cover the requested horizon.
The consumer's own timestamp remains informational. Provider order still
decides ties between data versions.

The [fixture tests](../../internal/checkpointpublication/marker_test.go)
cover the impossible deadline, missing and conflicting read timestamps,
and a cross-host replay on the same machine and node with a different
transfer attempt. A newer COMPLIANCE version could not compensate for an
oldest version changed to GOVERNANCE in the fixture.

## Eight competing consumers

The [MinIO test](../../internal/checkpointpublication/marker_minio_test.go)
started a local resume and seven cross-host attempts together on an unused
key. Each run required one protected version, one matching receipt, seven
`checkpoint_consumed_remote` refusals with empty receipts, and an identical
receipt on retry by the winner. The existing delete-marker and replacement
case used a separate key.

The focused suite passed three times with Go's race detector on macOS ARM64
and three times on Linux ARM64 without it. Each run used a fresh loopback
MinIO process and temporary storage. The Linux container ran as UID 65534
with external networking disabled, no capabilities, a read-only root and
two read-only executable mounts. The Linux MinIO binary had SHA-256
`498b7fd4109f2a498e7a232209eefcdc7c18d831637ecab4da1481b445d6ceaa`.

Set `SHAPEBOX_CHECKPOINT_MINIO_BIN` to an absolute path to a local MinIO
executable before running the following command. Check that the MinIO
test executed, as it skips when the variable is missing.

```sh
go test -race -count=3 -v -run 'Marker|TestCheckpointSyntheticMinIO' ./internal/checkpointpublication
```

This checks offline receipts. It assumes authoritative provider ordering and
complete listings, and relies on the caller for the required retention
horizon. No deployed bucket, production grant or actual resume was exercised.
