# Bounded guest file streaming

Status: version-2 contracts, bounded framing, Linux guest engine and grants passed
source checks on Darwin and Linux. This document
records agreed design and required acceptance, not an integrated or runtime-
qualified capability. M3-02 remains open. Existing `file-v1` stays unchanged.

## Existing boundary and intended result

The current single-file API embeds up to 32 KiB in JSON commands/results. Its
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
| Retained transfer identities | 1024 |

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

## Implemented foundation contract and pending proof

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
