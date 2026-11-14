# Bounded compressed publications: proposed contract

Status: design only, awaiting root review. Isolated worktree
`/tmp/agents-cloud-compressed-publications`, branch `codex/compressed-publications`,
based on `f08c0fd`. No production code or runtime qualification is included.
This addresses the compression portion of M4-01. It does not reduce fresh
artifact-validation work, change grants, or qualify independent-host durability.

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

## First slice source status

Explicit opt-in ManifestV2/ScanV2/ReconstructV2/DecodeV2 and chunk codec APIs are
implemented in snapshotexport only. Legacy APIs remain unchanged. Encoding requires
runtime.Version exactly go1.27.3 and the exact profile constant; decode is not tied
to that compiler. The golden encoded vector is executed under Go1.27.3. No engine,
S3, CP, worker or admission path enables v2 yet. ReconstructV2 holds at most three
8 MiB payload buffers plus gzip state and bounded metadata; future engine readback
buffers must be added to a separate node-process memory/concurrency model. The
existing disk staging reservation neither accounts for nor enforces heap usage.
