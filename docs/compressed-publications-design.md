# Bounded compressed publications: proposed contract

The original proposal below describes the M4-01 compression contract.
[Format dispatch](publication-format-dispatch.md) now supports historical
v2 commands. [Fresh compressed admission](reports/s23-compressed-admission-2026-12-15.md)
remains disabled for both storage scopes.

## Existing contracts that must survive

`internal/snapshotexport/manifest.go` accepts exactly version 1 / `raw-zero-v1`,
requires every known JSON field, rejects duplicate/unknown fields and hashes the
canonical struct encoding. `stream.go` processes at most 8 MiB logical chunks,
elides zero chunks and checks per-chunk plus whole-disk hashes.
`internal/snapshotpublication/engine.go` uses project-scoped raw digest keys,
read-verifies each immutable PUT and publishes the manifest last. Restore pins the
manifest digest before writes. S3 independently restricts key grammar, object
size, checksum and conditional creation. These properties must remain intact.

CP stores the exact export command and its hash; helper decisions, node journals,
completion and cancellation bind that identity. Restore binds the exact publication
manifest hash, backend identity and source disk pair. Changing the default codec
for an existing command would change its deterministic manifest on retry. Codec
selection therefore must be immutable at admission, not inferred from a worker's
current default or a backend setting.

## Proposed wire and object format

Keep version 1 canonical bytes and all legacy hashes unchanged. Add version 2,
format `raw-zero-gzip-v2`, using the same disk/source identity fields and 8 MiB
logical extent boundaries. Each v2 extent retains `sha256` and `length` as the
**decoded** digest/length and adds required `stored_sha256` and `stored_bytes`:

| Encoding | Stored fields | Object |
| --- | --- | --- |
| zero | empty digest, zero bytes; decoded digest must equal the zero digest | None |
| raw | stored digest equals decoded digest; stored bytes equals logical length | Existing `projects/{project}/chunks/raw/{stored_sha256}` |
| gzip | valid encoded digest; 0 < stored bytes < logical length <= 8 MiB | New `projects/{project}/chunks/gzip/{stored_sha256}` |

Use explicit version-specific wire structs or canonical marshaling; do not add
non-omitted fields to the legacy representation. Decode the bounded envelope to
select the exact field schema, then enforce duplicate/unknown/missing-field
checks for that version. Preserve the existing JSON and extent-count limits.
Reject version/format mismatch and unsupported codecs before allocating disks or
performing writes. Never accept an arbitrary object key from a manifest.

Preferred locator decision for review: retain the current immutable
`projects/{project}/publications/{id}/manifest-v1.json` object key as a legacy-named
locator whose **payload** has its own version. This avoids adding format selection
to all historical restore descriptors or probing alternate keys. Document the
naming explicitly; old readers reject v2 payloads safely. If a new manifest-v2 key
is required instead, carry its format selector through stored publication,
completion and restore source identities; do not fall back between two competing
manifest objects for one publication ID.

## Encoder and replay

Use standard-library gzip at a fixed declared level (proposed `gzip.BestSpeed`),
with deterministic empty Name/Comment/Extra, zero ModTime and fixed OS header.
Detect zero extents first. Compress nonzero bytes into a bounded writer capped at
logical length minus one. If output reaches that limit or compression offers no
saving, discard the candidate and emit raw. A size-cap outcome is a raw fallback;
cancellation or unexpected encoder errors are failures, not fallback triggers.
Retain at most one logical chunk plus one bounded encoded candidate and codec
working memory; no full disk staging. Check context during bounded reader/writer
operations. Measure process memory separately from disk staging. The existing
40 MiB publication staging reservation is charged against DiskMiB, not heap/RSS;
changing that constant does not establish memory enforcement. Define and qualify
node-process memory and concurrency accounting/enforcement separately. Preserve
the disk reservation and logical remote charge, with no compression discount.

Encoded output is not guaranteed to remain byte-identical across future Go
compressor changes. Bind an explicit encoder profile in new commands (for example
`gzip-best-speed-go1.27.3-profile1`), maintain golden compressed-byte fixtures and refuse
unsupported profiles. Upgrades must preserve that profile's exact output or keep
the compatible encoder for resumable commands. Do not silently regenerate a new
manifest for the same ID. Before resumable publication, reconcile an existing
manifest and verify its exact source/format/bytes; otherwise deterministic
re-emission and manifest-last CAS remain required.

Proposed admission change: new ExportCommand version 2 with immutable format and
encoder-profile fields, omitted entirely for legacy version 1. Persist the selector
on publication admission so undispatched requests also retain their codec policy.
Require v1 to have absent selectors and always emit raw-zero-v1. Include v2 selectors
in command SHA and existing helper/grant/journal checks. Keep ExportDecision wire
unchanged: its command hash and manifest hash already bind the result. Cancellation
and release must handle both command versions without weakening exact matching.
Only enable v2 admission after the selected worker/helper pair supports it; use
explicit capability validation or a disabled-by-default operator rollout gate.

## Verification and restore

For each nonzero object, read at most stored_bytes+1, require exact length and
encoded digest, then decode from that bounded verified buffer. For gzip use a
bytes.Reader, `Multistream(false)`, and a decoded-output limit of length+1. Require
exact logical length, successful end-of-stream/trailer validation, and no unread
encoded bytes. Reject concatenated members, trailing garbage, truncated trailers,
CRC errors and excess decoded output. Check decoded SHA before passing a chunk to
the helper writer; preserve final whole-disk verification and fsync/prepared gates.
The installed Go documentation confirms that Multistream(false) leaves a source
implementing io.ByteReader immediately after the single member, enabling the
explicit trailing-byte check. Reader.Close alone is not integrity proof.

S3 grammar gains only the exact gzip digest-key form; both raw and gzip object
caps remain 8 MiB. Verify encoded digest against the key/checksum. Engine readback
before manifest publication must establish encoded AND decoded integrity, with
full source hashes still checked. A checksum-valid gzip blob with a false decoded
digest must never produce a published manifest. Manifest lookup remains metadata
only and must not imply verified storage or durability.

Restore needs no helper-side decompression: the node reconstructs verified logical
chunks and the existing bounded binary import protocol receives the same disk bytes.
Fresh authority, per-request generation checks, cancellation joins and ownership
rules remain unchanged. Existing exact-key lab cleanup/observer tools must understand
v2 keys before opting their fixtures into v2; production GC remains out of scope.

## Acceptance before enabling compressed admission

1. Golden v1 canonical/command hashes, v1 publications and restores remain unchanged;
   strict v2 schema and selectors reject malformed, mixed and unsupported versions.
2. Compressible nonzero data uses gzip; incompressible chunks fall back to raw;
   zero chunks allocate no object; final short chunks work. Bound buffers and
   compare stored bytes to logical bytes without changing quota accounting.
3. Reject encoded/decoded checksum mismatch, missing/truncated/oversized objects,
   malicious expansion, extra members/trailing bytes and false whole-disk hashes.
4. Replay after each chunk/manifest boundary, lost PUT replies, corrupt existing
   objects, pinned-manifest mismatch, changed encoder selector and concurrent exact
   replay; no overwrite and no incomplete manifest publication.
5. CP admission/dispatch/authorization and node journal recovery cover both command
   versions; cancellation drains and preserves remote debt exactly as before.
6. Local isolated fixture publishes mixed v2 chunks, deletes local source copies,
   reconstructs and boots through the existing managed restore path, then cleans
   only known keys. Retain separate source hashes, cleanup and parent-preservation
   evidence. Independent-host/provider and retention gates stay open.

Implementation should proceed in reviewed slices: format/codec and compatibility
vectors; engine/S3 integrity; CP command binding and worker rollout; then fixture
qualification. Do not combine automatic retention or remote GC into this increment.

## Implementation status on 15 December 2026

The [codec](../internal/snapshotexport/compressed.go) uses an explicit
encoder profile with Go 1.27.3. Decoding remains independent of that build
toolchain. The [publication engine](../internal/snapshotpublication/versioned.go)
supports versioned reads and writes. The [local S3 measurements](reports/s23-engine-memory-2026-12-14.md)
include engine readback, and [worker reconciliation](reports/s23-compressed-worker-recovery-2026-12-14.md)
covers a damaged gzip object in a simulated store. The staging disk
reservation does not enforce a node memory limit. See the [admission
review](reports/s23-compressed-admission-2026-12-15.md) for the remaining gates.

## Source qualification review on 16 December 2026

The private [source check](../internal/machines/publication_v2_readiness.go)
compares a proposed v2 selector, node, generation, executable and resource
policy with current Linux qualification and configured capacity in one database
read. The helper and worker must match the same expected binary. The capacity
must carry an explicit policy pin and fit the qualified envelope. Drain-only
maintenance follows the existing export rule. The check has no production caller.

The [PostgreSQL test](../internal/machines/publication_v2_readiness_integration_test.go)
uses synthetic evidence. It accepts a matching source and rejects stale heartbeats,
missing evidence, mismatched pins and capacity above the envelope. Fresh v2
creation still fails with no publication, reservation, transfer reference or
dispatch and no new operation or outbox event.

This comparison cannot establish installed encoder memory requirements or prove
that a particular snapshot can be exported or restored. Admission would need
fresh checks under placement locks. The managed publication, removal and boot
drill remains open.

The 16 December follow-up ran the readiness test three times under the
race detector on PostgreSQL 16.16. Full maintenance refused the source.
Drain-only maintenance accepted the same current source for comparison
and refused it after heartbeat expiry. Compressed creation remained
disabled even with current drain-only evidence. The operation, outbox
and publication counts were unchanged.

### Restore target comparison on 16 December 2026

At `9228ff300`, a target advertising the legacy shape passed comparison
even when the template explicitly bound a profile that the snapshot
omitted. At `b5aac0323` the comparison also requires matching runtime
profile digests. The PostgreSQL fixture refused the changed template and
accepted the original after restoration. Compressed admission stays off.

The [read-only comparison](../internal/machines/publication_v2_restore_readiness.go)
checks a historical compressed publication, its completed export, backend
and source snapshot against one proposed destination. It requires a distinct
node with current qualification, matching artifacts, executable, runtime,
network and resource policy, enough unreserved capacity including staging,
and a free import slot. The same read-only snapshot checks the caller's
project write role, project pool and remaining quota. It uses the restore
scheduler's limit of 1,000 non-maintenance candidates and charges one
machine, its CPUs, memory including overhead, disk, snapshot allowance
and staging. Platform-funded checkpoint holds still consume node space.

The [PostgreSQL 16.16 test](../internal/machines/publication_v2_restore_readiness_integration_test.go)
passed under the race detector. A current destination passed with a stale
source. Reserving its last CPU prevented placement and adding one CPU
restored eligibility. A one MiB deficit in memory or staging space, drain-only
maintenance, expired heartbeat, active import or tombstone prevented placement.
Fresh compressed restore still refused and seven table counts stayed unchanged
through the initial comparisons and refusal.

The fixture uses synthetic nodes. It cannot establish physical separation,
provider contents or installed decoder memory use. A successful comparison
reserves nothing. Admission must recheck authorization, quota and placement
under lock. Compressed imports remain disabled.

### Decoder observations on 16 December 2026

The [offline comparison](../scripts/lab/publication_decoder_evidence.py)
expects a Go-validated release, restore command, canonical mixed v2 manifest
and resource policy, with independent digest pins. It compares a receiving
receipt, one full gzip extent acknowledgement and a prepared receipt
against the terminal restore journal. The acknowledgement must match the
command, disk, chunk index, decoded length and decoded hash. A partial write
cannot establish that the helper accepted the extent.

[Five synthetic tests](../scripts/lab/test_publication_decoder_evidence.py)
passed. They cover receipt and pin changes, incomplete writes, process and
cgroup changes, stale peaks, missing samples and changed memory events.
The reported peak covers the whole node service. The fixture cannot isolate
decoder usage, authenticate samples or prove a real import. An installed
collector and a witnessed run with validated inputs are still required.
Compressed admission remains disabled.


### Decoder evidence interoperability on 26 December 2026

The [nodeclient contract test](../internal/nodeclient/publication_decoder_evidence_test.go)
publishes a gzip root extent and a raw data extent in memory. It reconstructs
both from the pinned manifest and checks the decoded bytes. The offline
Python comparison receives Go serialization of the export completion,
v4 command, policy, helper statuses, write acknowledgement and terminal
journal. It rejects an acknowledgement one byte short of the observed write.

Run `go test -count=1 -v -run '^TestPublicationDecoderEvidenceContract$' ./internal/nodeclient`
with Python 3 available. The nodeclient CI job requires an explicit pass.
The test constructs the helper replies and uses simulated service memory
samples. It provides no installed measurement or second-host evidence.
Compressed admission remains disabled.

### Supervised decoder sampling on 26 December 2026

The [Linux observer](../scripts/lab/publication_decoder_observer.py) is a
read-only library for a separately authorized supervisor outside the node
service. Before opening `decoder_window(pins=..., command=...)`, validate
the product records and independently establish the installed generation,
executable, policy, command and manifest pins. The observer checks the
binary digest and compares kernel limits with the pinned policy. It cannot
establish which generation or policy the running process loaded.

Hold the worker after each synchronous reply. Call `record` with
`begin` and the receiving status, `write` and the selected gzip extent
acknowledgement, then `seal` and the prepared status. Supply decoded
replies without grants or request bodies. Call
`finish(release=..., manifest=..., journal=...)` once to compare all
three observations with the publication and terminal record. Discard
the window after any missed handoff or error.

Each reading checks the same live process via a pidfd, boot ID and start
ticks, executable identity and a single-process service cgroup without
subgroups or nested mounts. Local memory events must remain stable around
the counter reads. The observer never resets the peak. The result includes
all service allocations since the kernel peak baseline, including activity
before the import. The observer cannot attribute bytes to the decoder.
Transport from the installed worker, independent witnessing and a real
measurement remain open. Compressed admission stays disabled.

### Synchronous decoder receipts on 26 December 2026

The [supervisor library](../scripts/lab/publication_decoder_observer.py)
accepts private binary streams with a deadline enforced by its caller.
Supply the validated release, pinned manifest, command and policy outside
the receipt stream. Provide a trusted reader for the terminal journal.
The supervisor checks the review inputs and opens a single observation
window before replying with `ready`, one space, the command digest and LF.

Send exactly three LF-terminated JSON objects, each at most 65,536 bytes
including LF. Each object carries only `boundary` and `receipt`. Wait for
the matching boundary name and command digest after every frame. The
supervisor compares the complete Begin and Seal statuses and checks the
gzip write against its manifest extent before acknowledging the sample.
After saving the prepared journal, close the sending end. A Seal reply
alone cannot establish success. Only the final comparison after EOF
returns the service peak. On timeout, short read or any mismatch, discard
the run. Never send grants, request bodies or object contents.

The [worker test](../internal/nodeclient/publication_decoder_fixture_test.go)
uses a simulated helper and store. The Linux case exercises the worker
inbox, grant exchange, reconstruction and saved journal. The portable case
calls the reconstruction engine directly. Both use a separate Python
process with simulated service counters. The test supplies its own review
inputs and state directory. Only the portable fixture projects a journal. In the
lost Seal test the observer acknowledges all three receipts, but the
worker receives an error before it can persist the prepared status.
The observer must reject the intent alone at EOF. After the retry delay
the worker can recover the prepared status from the helper without
reopening the store or repeating the transfer. Recovery does not validate
the discarded observation.

An installed transport,
independent custody of those inputs and a witnessed measurement remain
open. No service endpoint or compressed admission was enabled.

### Decoder observation through journal readback on 26 December 2026

Before sending ready, check the service memory and swap limits and take
a baseline. Check the process, limits, local event counters, peak and
monotonic time at every handoff and again after reading the journal.
A failure invalidates the run even after a Seal reply. The result still
reports the peak at Seal. The final sample covers readback and does not
extend the measured import. The observer checks the held directory's
Linux mount ID against the cgroup2 mount and each opened counter and
membership file against the directory.

Use the [journal reader](../scripts/lab/publication_decoder_journal.py)
with an independently reviewed canonical state path, service UID and
the reviewed command's operation ID. Enter its context before starting
the supervisor and pass the yielded function as `read_journal`. Both
the state directory and private `publication-restores` directory must
already exist. The reader opens each component without following links.
After EOF it reads the operation's JSON file once, checks ownership,
mode 0600, one link and a maximum of 65,536 bytes, then checks the
directory identities and record again. The supervisor compares the
entire parsed record with the expected prepared state. These checks do
not independently prove durability after power loss or the provenance
of the caller's review inputs.

### Helper write receipts on 26 December

The [restore writer](../internal/localhelper/publication_restore_client.go)
offers `WriteAtWithAck` for a caller that needs the verified receipt for
one extent. It checks the peer, response status and exact five fields
including an explicit zero index. The return value contains only the
command digest, disk role, index, length and payload digest. No previous
receipt is cached. An error returns zero bytes and an empty receipt even
if the helper accepted the write before the reply was lost.

The ordinary writer uses the same checks and discards the receipt.
The installed node still uses that path. Transport to the independent
observer and installed measurement remain open.

### Decoder socket fixture on 26 December

The [worker test](../internal/nodeclient/publication_decoder_evidence_test.go)
uses the production Unix writer for the gzip root and identity data
extents in the Linux CI container. A [test peer](../internal/nodeclient/publication_decoder_socket_test.go)
checks each frame against the command and snapshot, hashes the payload
and returns its acknowledgement. The worker passes the verified root
receipt to the synchronous observer and the offline comparison. The
observer reads the prepared journal independently.

When the peer omits the root index, the writer must return zero bytes
and no receipt. The worker must leave an unprepared intent, record a
helper failure and stop before the data write or Seal. The observer
must reject EOF while waiting for the write. Begin, Seal, the peer and
service telemetry remain fixtures. The installed path is unchanged.

### Sending decoder receipts on 26 December

The [Go sender](../internal/decoderobserver/session.go) takes a private
pair of deadline-capable streams, a reviewed restore command, the
canonical version 2 manifest and a selected gzip role and index. Before
waiting for ready, it checks the manifest digest, source, disk pair and
selected extent. The supervisor still needs independent review inputs.

Use a single absolute deadline across ready, Begin, Write and Seal.
Forward the receiving status, the verified acknowledgement for the
selected extent and the prepared status in order. A mismatch or failed
exchange ends the session. Close the sending end after publishing the
prepared journal. On failure close both streams and discard the run.
Only the supervisor can validate the journal after EOF.

The test harness supplies its own review data before starting the
receipt protocol. The sender writes only receipt frames. Installed
stream provisioning, independent witnessing and measurement remain open.

### Worker receipt handling on 26 December

For one serial reconciliation pass, call [Session.Wrap](../internal/decoderobserver/runtime.go)
with the existing restore runtime. The wrapper matches the reviewed
operation and command digest. It forwards Begin and Seal statuses and
calls the helper's acknowledgement method only for the selected disk
and byte offset. Other writes use the ordinary writer. The wrapper
preserves the helper's result and never repeats a write. A synchronous
exchange can delay the worker up to the shared deadline.

Pass the reconciliation error to the returned finish function once,
after the worker has returned. It closes the sending end. A failed
observation leaves a successful import intact. If a final reply is
wrong or journal publication fails after Seal, the sender attempts to
invalidate the transcript with an extra LF before closing. A broken
stream may prevent that byte from reaching the supervisor. Require
both a successful finish and independent supervisor acceptance of the
prepared journal. Discard either result alone. A later Lookup replay
cannot complete the observation.

The Linux worker fixture installs the wrapper for its Unix cases.
The installed service has no new configuration or exposure. Private
stream provisioning and a witnessed measurement remain open.
