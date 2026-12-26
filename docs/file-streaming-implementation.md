# Bounded guest file streaming

Status: bounded CLI acceptance passed run `005db5f2129f` at `5cc9e14`
([transport report](reports/m3-file-stream-transport-2026-11-14.md)). PR #94 then
qualified actual browser upload/download, cancellation, role/context boundaries
and cold persistence in run `1936fa4b0bbc`, with normal cleanup
([UI report](reports/m3-file-stream-ui-2026-11-14.md)). PR #95 qualified active
issuer-session revocation and lost Commit reply recovery in run `cbac2a138f0a`,
with normal cleanup ([fault report](reports/m3-file-stream-faults-2026-11-14.md)).
Natural physical retention passed run `e3ce80d9526f` at `82b796b` with normal
cleanup for the owned guest-spool case ([retention report](reports/m3-file-stream-retention-2026-11-14.md)).
Membership-removal revocation, broader faults and retention obligations remain
open; full M3-02/M0–M7 are not complete. Existing file-v1 stays unchanged.

## Existing boundary and intended result

The preserved legacy file-v1 API embeds up to 32 KiB in JSON commands/results;
the separately qualified streaming path supports files up to 64 MiB. Its
small envelopes, private CP payload retention and runtime execution slot must
not be enlarged to carry streaming files. The new path will carry metadata
through control authority and bounded binary chunks through a separate stream.
No whole file belongs in the control-plane database, events, logs or host heap.

The intended product supports authenticated upload and download of a single
basename within the guest workspace. Keep create-only publication and guest-side
path checks; do not add caller-selected host paths, generic network targets,
arbitrary guest UID/mode or host mounts of tenant filesystems.

## Agreed foundation limits

| Resource | Initial explicit bound |
| --- | --- |
| File payload | 64 MiB |
| Binary chunk | 64 KiB |
| Control metadata | 16 KiB |
| Active transfer per guest | 1 |
| Live transfer identities per project | 1024; ended transfers stop counting and are pruned ([session record retention](session-record-retention.md)) |

These are protocol limits, not measured capacity or a process-memory budget.
The first foundation has no listener and no interrupted-transfer resume.
Identifier retention must fail closed at its bound; eviction must not silently
permit a previously consumed identity to execute again. Commands live at most 10 minutes. Payload retention is bounded to 15 minutes
after command expiry. Linux race tests and vet passed; final-head delivery review is recorded in the PR.

## Upload transaction

Prepare establishes immutable transfer intent and private guest staging. Write
accepts only bounded data under that identity, checking size/offset constraints
and computing integrity incrementally. End of stream does **not** publish the
file. A separate Commit requires fresh authorization and verifies exact length
and digest before durable create-only publication. Losing the connection must
not implicitly commit; an uncertain commit result must resolve from durable
history rather than permission to repeat publication.

Path traversal, symlinks/magic links, mount crossings, non-regular files and an
existing destination must be rejected. Fsync and namespace publication ordering
need explicit recovery tests. Abort/release may remove only proven-owned staging
after outstanding I/O has joined. Unknown or conflicting evidence stays held;
cleanup must not delete a replacement inode or fabricate a successful result.

## Download transaction

GET prepares a private bounded guest spool and returns its immutable descriptor.
The spool decouples delivery from subsequent source changes and has bounded
retention plus explicit release. Preparation performs a best-effort source
stability check; it is **not** an atomic filesystem or application snapshot.
The client must verify the descriptor's exact length and digest before treating
a download as complete. A returned `streamed` receipt is a non-durable delivery
indication, not a durable acknowledgment from the receiving client. The durable
prepared spool permits an exact full replay while authorized and retained;
there is no offset resume. Upload `committed` receipts are durable. Cancellation, expiry and release must close/join readers
before deleting owned spool data. No resume is promised in the initial slice.

## Recovering an interrupted dashboard transfer

Keep **Workspace files** open. When a transfer ID is available, **Check
status** reads the current record. **Retry same transfer** reuses the
existing request. If the admission reply was lost, retry can recover the ID
using the original key. Wait for a status check or retry to finish before
starting another. **Cancel and release** can interrupt a pending check or
transfer. Wait for a confirmed outcome before starting a replacement.

After completion, release, cancellation or a definitive refusal to overwrite
an existing file, the panel stops offering recovery for that transfer. The
displayed ID remains available for reference. A verified download still
requires **Save verified file**. Save it before starting a new transfer or
dismissing the panel.

If the final release reply is lost, keep the panel open. It holds up to
64 MiB of verified bytes in memory. Check status to confirm release or
retry the same transfer to repeat the release if necessary. Neither
action downloads those bytes again. Save becomes available only after
the release receipt matches the streamed file. Canceling or closing
the panel discards the pending bytes.

## Authority and integration requirements

Bind transfer identity to project, machine, assignment/start command, node and
machine generation, actual `GuestBootID` and `AgentEpoch`, direction, basename
and payload descriptor as applicable.
Use separate domain-bound streaming grants without changing legacy command
hashes. Commit must receive fresh authority; reaching EOF or possessing an old
Prepare grant is insufficient. Historical receipt lookup and safe cleanup must
not become fresh file-read/write authority.

Future integration needs a dedicated bounded binary transport and explicit
admission slots. Wait for capacity without holding general lifecycle locks,
then obtain fresh authority. Long transfers must not occupy `execActive` or
terminal/desktop control queues. Stop, delete, incarnation changes and revoked
authorization must cancel and join transfers. Host identity derives from the
assigned runtime endpoint, never an identity claimed by the tenant guest.

## Acceptance and implementation queue

1. Shared contract/grant foundation: canonical identity/hash compatibility,
   exact limits, action separation, expiry, conflicting replay and unknown fields.
2. Guest transaction engine: actual bounded staging/spooling, full integrity,
   explicit Commit, create-only atomic publication, receipt replay and exact-owned
   cleanup. Fault tests cover every durable boundary and exhaustion.
3. Helper/node/gateway integration: authenticated binary framing, capacity,
   fresh grants, cancellation/revocation and lifecycle join; no payload storage
   in CP metadata rows or logs.
4. CLI/UI: progress and cancel, verified completion, explicit rejected/failed/
   unknown outcomes. A lost reply must preserve exact transfer identity.
5. Combined isolated lab: upload/download beyond 32 KiB, boundary/zero-length
   cases, corruption/truncation/oversize, disconnect and cancellation, denied
   paths/roles/projects, revoked/stale identity, disk exhaustion and cold-restart
   persistence. Demonstrate bounded memory and slow-peer behavior while unrelated
   lifecycle/terminal/desktop operations continue. Normal cleanup and parent
   preservation are required; maintenance recovery is separate evidence.

No foundation-only tests close M3-02. Independent-host/storage qualification,
private previews on a separate registrable domain, managed compressed publication,
retention/GC and full M0–M7 remain separate project gates.

## Historical foundation contract and its then-pending proof

`internal/guestfilestream` defines version-2 `Runtime`, `Command`, `Descriptor`
and receipt/status values. Metadata uses a four-byte big-endian length followed
by a strict JSON object, capped at 16 KiB. Binary payload framing enforces
bounded chunks, expected offsets, length and digest. The full
64 MiB pipe framing race test passed; this is an in-process framing result,
not a network or guest runtime qualification.

Execution-grant scopes are separately named
`linux_guest_file_stream_prepare`, `linux_guest_file_stream_write`,
`linux_guest_file_stream_commit`, `linux_guest_file_stream_read`,
`linux_guest_file_stream_lookup` and `linux_guest_file_stream_release`.
`FileStreamRequestSHA256` domain-separates the request with
`agents-cloud/file-stream-request/v2` plus a NUL byte and binds scope, command
hash, descriptor hash and exact expiry. Write/Commit require the PUT descriptor;
Read requires the GET descriptor. Prepare/Lookup/Release require no descriptor.
Each grant lasts at most 30 seconds. Fresh operations cannot outlive the command;
historical Lookup/Release may use an expired command but still require a fresh
grant. Future policy must issue specific fresh Write/Read authority; Write never
becomes Commit. There is no renewal engine or listener in this foundation.

The optional grant `file_transfer_id` is rejected by legacy scopes; absent-field
legacy JSON remains unchanged. Linux engine and grant race tests and vet passed; see the [validation report](reports/m3-file-stream-foundation-2026-11-14.md).
Do not equate an API's presence with completed Linux validation, installed helper
integration, CP admission/quotas, transport enforcement or a usable UI/CLI.

## Active transport increment (base `54b5eee`)

The foundation is merged and source-tested. The next increment connects guest
bridge/host runtime, signed local helper, CP metadata/admission, node transport
and CLI. These adapters passed affected source checks, including actual Linux and
PostgreSQL tests; bounded CLI runtime acceptance is now recorded in the report. See the
[validation ledger](reports/m3-file-stream-transport-2026-11-14.md). Existing file-v1 and other guest services must
retain their behavior.

Cross-layer decisions must agree before enabling the route:

- Fixed guest endpoint, host CID enforcement and observed boot/agent identity;
  authority never derives from an untrusted machine ID supplied by the guest.
- Exact command/descriptor/action/expiry binding through all six grants and
  transport framing. Prepare's upload descriptor is expectation, not bytes proof.
  Upload EOF cannot become Commit; fresh Commit authority is mandatory.
- Metadata-only CP records, authenticated data-stream pairing, full-handler
  method/Origin/CSRF checks and distinct control versus payload limits.
- One unresolved staging transfer per guest, including a prepared download
  spool. Committed PUT or proven Release frees staging; uncertain evidence
  retains it. Historical receipts and cleanup remain possible without granting
  a fresh source read or write.
- Dedicated stream limits and cancellation/join, avoiding lifecycle/exec locks.
  Lease expiry/revocation/incarnation changes terminate active work. Explicit
  scheduled Sweep integration is required before claiming physical TTL cleanup.
- Host/helper journal inventory and normal installer drain must recognize every
  new terminal record family. Missing or contradictory records remain held;
  do not defer this requirement until final teardown.

### Proposed isolated runtime fixture

Use a fresh owned installed runtime and current minimal candidate containing the
new guest agent. Root remains the sole remote executor. Keep payload artifacts
private and bounded; never copy credential-bearing guest files into evidence.

1. Record source/binary/candidate identity, resource limits, parent/network
   baseline and available disk before provisioning. Qualify normally.
2. Through the public CLI/API, upload a deterministic file substantially larger
   than 32 KiB, including a full 64 MiB boundary case. Verify descriptor/hash and
   independent guest readback. Download to a private local temporary file and
   verify exact hash before atomic local completion. Prove zero-length behavior.
3. Reject a second create of the same basename and denied role/project, stale
   runtime identity, malformed/oversized/truncated/corrupt streams. Confirm no
   partial destination or false success. Run concurrent terminal/lifecycle work
   during a deliberately slow stream to check independent progress.
4. Cancel/disconnect a transfer before Commit; verify no destination published,
   then exact-owned Release and capacity reuse. Exercise lost Commit reply with
   receipt lookup, never re-publication. GET retry reads the prepared spool and
   never recaptures the mutable source; test source mutation explicitly without
   claiming atomic snapshot consistency.
5. Cold restart, then verify the committed file through the new incarnation and
   reject old authority. Stop/delete normally; assert all transfer I/O joined,
   staging/spools and relevant reservations released, terminal journals accepted
   by drain, owned units/paths/namespaces removed and parent/network preserved.

Fault/unit tests may cover unsafe kernel/path cases unsuitable for a live shared
lab. Report which assertions were actual CLI/guest runtime observations versus
package tests. A failed run with later maintenance cleanup remains failed; a
passing vertical receipt requires normal final cleanup. UI progress/cancel and
browser download behavior were separate acceptance gates at the transport
revision; PR #94 subsequently supplied the bounded browser proof linked above.

### CLI implementation in the transport branch

Source now adds `shapebox user file-upload`, `file-download`, `file-transfer` and
`file-cancel` while preserving file-v1. Upload/download use `--project`,
`--machine`, `--request` (stable exact retry name) and `--name` (guest basename),
plus `--input` or `--output`. Status/cancel use `--transfer-id`; cancel maps to
explicit Release. Standard origin/CA/private state flags apply. Default overall
timeout is five minutes, bounded to ten; interrupt cancels the context.

Upload hashes through a retained regular-file descriptor with a 64 KiB buffer,
then framing checks the actual bytes again. Prepare reconciles existing stage:
allocated permits Write, prepared permits only fresh Commit, committed returns
its receipt. No offset resume or implicit republication is introduced.

Download writes mode-0600 staging in the destination directory, verifies framing,
length/digest and final transfer status, fsyncs, then creates the destination
with a no-overwrite hard link and fsyncs its directory. Exact-owned staging is
removed on exit; unknown replacement paths are retained. A directory-sync or
guest-Release failure after publication is reported as such, not described as
an absent local output. Local retry metadata contains only identity/digest,
never file bytes or caller paths. Transfer metadata is printed before long I/O
so cancellation or a lost reply can be followed by status/Release.

For a retry, keep the same private state directory and request name.
The CLI saves the admitted transfer ID and the command and descriptor
digests as they become available. After a lost reply it checks them
before accepting an existing commit. A mismatch stops the command.
Inspect the original transfer by ID before attempting further work.
Do not delete the record or choose a new request name to bypass a
mismatch.

The CLI rejects duplicate response fields, including differently cased
names and fields inside receipts. Retry with the same request if the
response was ambiguous. If saving the transfer ID fails, the stream
driver can request cleanup only for a validated new admission with
an explicit `replayed: false` on a fresh request. A missing replay flag
does not authorize cleanup.

Existing stream records keep their request key. They can only establish
bindings from the first validated response after upgrade. Older CLI
versions that reject unknown private state fields cannot reuse an
upgraded stream record. Use the current CLI to finish the transfer.
See the [retry evidence](reports/stream-recovery-2026-12-16.md#file-transfers).

Focused source tests cover stable descriptor/path replacement, bounds/symlink/
cancellation, local atomic create-only output and partial cleanup/substitution,
metadata-only lost-reply identity and real binary WebSocket upload/download with
mismatched final status rejection. These tests are not installed runtime proof.

[Source interruption tests](reports/s19-upload-interruption-2026-12-14.md)
also cover an error returned alongside the final bytes of an upload.
The sender withholds that chunk and the terminal frame. Check transfer
status before retrying. A prepared upload still requires fresh Commit
authority.
