# Synthetic checkpoint storage and replay, 14 December 2026

**No real memory left a guest.** These tests use generated input on
loopback and no production caller. They exercise parts of the
[durable suspend design](../design/m5-06-durable-suspend-fenced-recovery.md#8-slices).
M5-06 and CKP-08 remain open.

## Publication and restore to scratch

At `790631e31` the [offline publisher](../../internal/checkpointpublication/synthetic_publisher_test.go)
used the raw and zero extent codec to stream root, data, memory and state.
The memory fixture generates two distinct nonzero chunks and fourteen
zero chunks, each 8 MiB. The other three artifacts are tiny test strings.
The engine verified five raw objects, the local manifest and finally
the durable manifest, in that order. A lost write acknowledgement and an
immutable retry both required matching readback. A conflicting object and
a failed local manifest write yielded no publication pin.

The [decoder](../../internal/checkpointpublication/manifest.go) checks the
external digest before parsing. It reconstructs the header from separate
evidence and limits decoded extents by the pinned artifact sizes. The
first implementation allowed a compact invalid array to allocate millions
of typed elements before rejecting it. The bounded decoder refused a
10,000-element prefix on the one-chunk root. Duplicate fields, changed
role, inconsistent offset, wrong KVM digest, alternate protection and
changed local manifest all failed before any scratch write. Swapped
memory objects failed at the affected chunk. Discard every scratch output
on any error, including earlier disks that verified. Twenty fuzz seeds
passed. One bounded 25-second run reported 7,827 executions.

## Conflict and partial output checks

Before the correction, three immutable object collisions of equal, smaller
and larger size returned either a generic validation error or the backend
write error. All three now return `snapshotpublication.ErrConflict` and
preserve the existing bytes. Unsupported protection returns
`durable_protection_unsupported` after the external digest check.
Truncating either manifest left all outputs untouched. Truncating the
second memory chunk or state, or reporting a short state write without
an error, failed after earlier output had been written. The caller must
discard the entire set in each case. The expanded suite passed 63
top-level runs in 18.700 seconds with MinIO and race detection. Native
and Linux amd64 vet passed.

## Compatibility evidence

`c692f9184` derives a [class](../../internal/checkpointpublication/class.go)
from a valid isolated checkpoint and a separate KVM platform digest.
Host and boot identities stay in the local manifest. The
[offline observation](../../internal/checkpointpublication/platform.go)
at `a42473241` checks supplied x86 data. The class and platform tests
passed 18 executions under race detection. Nineteen platform mutations
changed the digest and 23 malformed inputs were refused. An independent
serialization of the fixture reproduced
`4dbb107693df716e53b6d3468c95ee4cd814769c29bd112c7f3fd54766cab878`.
These tests cannot demonstrate that an observer enumerated every kernel
input or that another machine can load a saved vCPU.

## Marker experiment

The [marker verifier](../../internal/checkpointpublication/marker.go)
introduced at `90d1715ea` uses an explicit retention horizon and returns
a version and digest only after verifying the oldest data version.
A separate test bucket used versioning, a one-day default COMPLIANCE
retention and an explicit 48-hour marker retention. These durations
belong only to the fixture. The test hid the original with a delete
marker, then stored a different consumer's marker under the same key.
Reading by version proved both data versions existed. The second consumer
was refused and the original retry recovered its first receipt.
The [test adapter](../../internal/checkpointpublication/marker_minio_test.go)
refuses a truncated version list. It never uses an external endpoint.

Two histories wrongly confirmed a replacement when a delete preceded or
tied the earliest surviving data. Revision `34775b800` rejects both.
The live fixture crosses a timestamp second before hiding the original
so the valid retry is distinguishable. All 57 top-level runs including
the fuzz seed suite passed in 17.084 seconds under race detection across
three repetitions with MinIO enabled.

## Snapshot store transport

The [integration contract](../../internal/checkpointpublication/s3_contract_integration_test.go)
uses the same bounded S3 uploads and downloads as the snapshot store.
The [checkpoint adapter](../../internal/snapshotstore/checkpoint_contract_integration.go)
requires the integration build tag and a literal loopback HTTP address.
It has no maintenance operations. The snapshot store rejects checkpoint
keys. The adapter rejects snapshot keys, traversal and marker access.
A wrong memory digest failed before upload and the object was absent.
Publication and scratch reconstruction passed twice on the same keys.
The direct SDK test, endpoint restrictions and transport contract passed
three times each under race detection in 16.207 seconds. The ordinary
snapshot store race suite passed separately in 8.328 seconds.
At `cca61fda6`, all nine runs also passed in a local Linux ARM64
container without external networking. It ran as UID 65534 with a
read-only root, no capabilities, two read-only executable mounts and
temporary storage. The Linux MinIO binary had SHA-256
`498b7fd4109f2a498e7a232209eefcdc7c18d831637ecab4da1481b445d6ceaa`.
The physical lab and independent storage qualification remain outstanding.

## Synthetic uploads only

The [owner decision](../design/m5-06-durable-suspend-fenced-recovery.md#25-encryption-and-key-custody)
requires encryption before any real guest memory upload. Remote suspend
stays off until key management is ready. A [revoked node's storage
credential remained usable](s27-local-resume-2026-12-14.md) in a separate
loopback test.

At `4b6fb2a24` the plaintext [publisher](../../internal/checkpointpublication/synthetic_publisher_test.go)
and its write helper moved into a Go test file. The
[scratch reader](../../internal/checkpointpublication/engine.go) accepts
a read-only interface. The fixture acknowledgement identifies synthetic
input and grants no permission to export a guest.

- Wrapping the [memory generator](../../internal/checkpointpublication/engine_test.go)
  in an ordinary reader preserved its bytes and digest. The test publisher
  refused the reader with `ErrProtectionUnsupported`, zero writes and no pin.
- The [disk store test](../../internal/snapshotstore/checkpoint_refusal_test.go)
  tried four valid checkpoint chunk keys and both manifest keys. The store
  rejected reads and writes before consuming input. No request reached the backend.

The race detector recorded **110 top-level passes with no skips**.
The checkpoint publication package accounted for 57, including the fuzz
seed suite, and the snapshot store for 51. The integration build added
the loopback restriction and the storage contract. Two tests used local
MinIO, `TestCheckpointSyntheticMinIO` and `TestCheckpointStoreContract`.
With the MinIO fixture configured as described below, reproduce with

```sh
go test -race -count=1 -p 1 -v ./internal/checkpointpublication ./internal/snapshotstore
go test -race -count=1 -v -tags integration -run '^TestCheckpoint(ContractRequiresLoopback|StoreContract)$' ./internal/checkpointpublication
```

Independent review repeated both refusal tests and found no
`checkpointpublication` package among 479 Linux amd64 production command
dependencies. These checks cover isolation of the synthetic writer.
They do not demonstrate encryption, key management or remote recovery.

## Related checks

- [Local resume and node revocation](s27-local-resume-2026-12-14.md)
- [Local export exclusion](checkpoint-export-hold-2026-12-14.md)
- [Platform observations](s27-linux-platform-2026-12-14.md)
- [Class qualification](checkpoint-class-qualification-2026-12-14.md)

## Reproduction and limits

Use Go 1.27.3 and set `SHAPEBOX_CHECKPOINT_MINIO_BIN` to an absolute path
to a trusted local MinIO binary. The tested binary had SHA-256
`003d8da2a01849cd5b590270d9c0c35799d01ed7dec56df223639f867ac3e540`.
The [fixture](../../internal/checkpointpublication/minio_test.go) starts
a temporary server with new credentials and a private data directory,
checks that anonymous access is refused, repeats the full transfer and
shuts down the process. Without the variable the MinIO test skips.

```sh
go test -tags integration -race -count=3 -run '^TestCheckpoint(ContractRequiresLoopback|StoreContract|SyntheticMinIO)$' ./internal/checkpointpublication
go test -timeout 4m -p 1 -race -v -count=3 ./internal/checkpointpublication
go test -run '^$' -fuzz '^FuzzDecodeManifest$' -fuzztime 25s -parallel 1 ./internal/checkpointpublication
```

Both checkpoint backends are test-only. Production snapshot key
admission and the local-only checkpoint format are unchanged. The marker
experiment runs separately from the transfer and assumes the provider
retains protected versions. A fully purged history cannot prove prior
consumption. There is no live grant, bucket policy check at admission,
guest export, encryption, power fencing, host qualification, import,
claim or launch. Enabling any tenant workload requires the outstanding
[owner decisions](../design/m5-06-durable-suspend-fenced-recovery.md#10-owner-questions)
and installed evidence.

## Interrupted local publication across generations

At `e18f71797` the [local store tests](../../internal/checkpoint/publication_trace_test.go)
checked another generation of the same machine after publication failed.
A random stage cannot be attributed to one checkpoint. In each of seven
pre-rename child exits the store refused the second generation before
reading any input. The original trace remained unchanged. After the eighth
exit, following rename, the original directory verified.

A separate cancellation left only the provenance record. The original
ID could neither republish nor claim a resume. A new generation with
another ID published and replayed in the same store. The original record
remained visible without a published directory.

Both tests passed three times on Linux ARM64 in a private tmpfs with
networking disabled. Linux AMD64 vet passed. These checks cover process
interruption and cancellation. [CKP-21](../security/findings-register.md#ckp-21)
remains open for recovery of unattributed stages and hardware power loss.

### Interrupted artifact writes on 15 December

The [writer interruption test](../../internal/checkpoint/store_crash_test.go)
now kills a separate child after it writes 1,024 bytes of each synthetic
artifact in turn. The parent confirmed SIGKILL during root, data, memory
and VM state writes. The last case left a complete 128 MiB memory fixture
beside the partial state file.

Verification refused the incomplete checkpoint. Both the original request
and a later generation returned `ErrRecoveryRequired` before reading input.
Only the original stage remained. Its incomplete file and all previously
written files retained their inode identities, lengths and SHA-256 digests.
These cases extend CKP-21 refusal coverage. Recovery of unattributed stages
and hardware power loss remain open.

On macOS ARM64 with Go 1.27.3, the four cases and eight publication
boundaries passed three times under the race detector without skips.
Linux AMD64 vet passed. The test used the store at `93401c9a3`.

```sh
go test -race -v -count=3 \
  -run '^Test(StoreKilledWriterRetainsUncertainStage|PublicationTraceAtEveryPublishBoundary)$' \
  ./internal/checkpoint
GOOS=linux GOARCH=amd64 go vet ./internal/checkpoint
```

## Synthetic encryption and key recovery

**Remote suspend remains disabled.** The following experiments live
entirely in Go test files. The [existing decoder](../../internal/checkpointpublication/manifest.go)
still rejects `aead-v1`. No protected manifest, uploader or key service
was deployed. Never use the plaintext fixture for real guest memory.

At `9a382723d`, the [chunk experiment](../../internal/checkpointpublication/synthetic_protection_test.go)
used a fresh AES-256 key and the standard library's GCM with random
nonces. The authenticated context includes the project, checkpoint,
artifact role, chunk index and length. The reader checked ciphertext
length and SHA-256 before authenticating the chunk. It reconstructed
128 MiB of synthetic memory and a state artifact and checked both sizes
and SHA-256 values against the independent source pins. Two nonzero
memory chunks and one state chunk were encrypted. Fourteen memory
chunks used the sparse representation.

The test refused missing key access, unsupported protection, plaintext,
a mismatched pin, altered nonce, ciphertext or tag and each wrong
context field. Removing any one of the five fields in a separate
temporary test copy failed the corresponding context test. A second
encryption of the same input used a different nonce. A production
format still needs explicit retry and nonce-use limits, authenticated
sparse layout and durable manifest review.

At `c8d7d433a` and `1168ce6c9`, a [separate key manager model](../../internal/checkpointpublication/key_lifecycle_test.go)
wrapped a data key for one deployment, project, checkpoint and
key version. Storage access conferred no key grant. Revoked and
obsolete grants failed. An independently authorized replacement target
recovered a 4 KiB synthetic sample after rotation and simulated loss
of the grant table. Removing the earlier wrapping key prevented
recovery until the test restored it. Scope substitution failed even
with the same wrapping key. The lifecycle test passed 20 race-enabled
repetitions.

The in-memory model preserves the external manager across the simulated
loss. It cannot establish provider availability, key backup, actual
control-plane recovery, source fencing or cross-host recovery.
Revocation cannot erase keys or plaintext a node already holds.
[The deployment requirements](../design/m5-06-durable-suspend-fenced-recovery.md#25-encryption-and-key-custody)
still apply before any real guest upload.

At `1168ce6c9` a clean macOS ARM64 export passed 59 top-level package
tests under the race detector and both vet modes. The sole skipped test,
TestCheckpointSyntheticMinIO, passed separately with the pinned local
server alongside TestCheckpointContractRequiresLoopback and
TestCheckpointStoreContract. The three storage checks used the existing
synthetic transport. The encryption experiments never sent bytes to it.

At `24fd2ad90` the [reconstruction test](../../internal/checkpointpublication/synthetic_protection_test.go)
combined both models. It encrypted 17 layout records of 65 bytes each
for 128 MiB of synthetic memory and one state chunk. Fourteen memory
chunks were sparse. The sealed index occupied 1,133 bytes including
nonce and tag. Its authenticated context included the source specification.
The test discarded the layout, ciphertext references, unwrapped key
reference and grants, revoked the source and advanced the wrapping key
version. A replacement recovered both original sizes and SHA-256 digests
using a fresh grant, the retained old wrapping key, wrapped data key,
trusted source metadata, independent index digest and encrypted objects.

Refusal cases included changed source metadata, missing or incorrect keys,
incorrect digest, damaged or wrongly sized ciphertext and malformed
authenticated sparse records. Independent clean verification passed
60 top-level race tests and both vet modes. The optional MinIO test
skipped in that run. No encrypted objects left memory. The product
decoder still rejects `aead-v1`. Durable format review, nonce and retry
rules, deployment key service, protected transfer, control-plane restore
and independent fencing remain open. Remote suspend stays disabled.

## Encrypted object retry on 15 December

At `c0dced984`, the [test-only retry](../../internal/checkpointpublication/protected_retry_test.go)
sealed one 4 KiB synthetic sample. The test retained its key, context,
original ciphertext and an independent ciphertext digest in memory.
One case interrupted a write before storage. Three more lost the write
acknowledgement and failed readback during open, read or close. A fresh
store handle accepted the original bytes after exact readback in all
four cases. A conflicting object remained byte-for-byte unchanged.

A missing or unrelated key, missing bytes, plaintext and newly sealed
bytes all failed before any storage call. Twenty-five shuffled race
runs passed on macOS ARM64 with Go 1.27.3. Reproduce with
`go test -race -count=25 -shuffle=on -run '^TestSyntheticProtectedRetry' ./internal/checkpointpublication`.

This checks one object while staging is available. The test supplies
the original bytes again after the missing-input check. It cannot
establish crash persistence, recovery after permanent staging loss,
external key authorization, nonce limits or complete encrypted
publication. Remote suspend remains disabled.
