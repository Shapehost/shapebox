# Scoped guest file access

[X09](../plans/completion/integrations.md#x09) considers an independent client that needs to find a result in one guest workspace and download it once. **Keep delegated file access disabled.** The current [delegation proposal](delegated-sessions.md) covers one operation status only. File names, metadata and contents need a separate authorization decision. This review adds no route, permission or capability.

## What clients can use today

| Interface below `/v1/projects/{project}/machines/{machine}` | Existing boundary |
| --- | --- |
| [`/files`](../../internal/httpapi/guest_file.go) | POST one private command and GET its result by ID. Project write access is required. The legacy JSON payload limit is 32 KiB. A current writer can read another writer's retained result in the same scope. |
| [`/file-transfers`](../../internal/httpapi/file_stream.go) | Optional relay for one basename. POST a `get` with `key`, `name` and positive `max_bytes`, then POST `/{id}/prepare` and `/{id}/tickets`. GET `/{id}` reads the transfer. POST `/{id}/release` initiates cleanup. Transfer reads and ticket issuance check the original user and session and current project write access. |
| `/file-transfers/{id}/stream` | Browser WebSocket with exact Origin, session and required subprotocol. Supply the short-lived ticket in the first message. Query strings are rejected. The separate node channel requires verified TLS client identity. |

The [basename rule](../../internal/guestfile/command.go) is `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` for the whole name. Neither interface enumerates directories. Both operate in the guest workspace. The session flag `file_stream_enabled` indicates relay configuration only. A disabled relay returns 404. Keep the existing Origin, CSRF, session and membership checks.

The [stream contract](../../internal/guestfilestream/contract.go) bounds a file at 64 MiB, chunks at 64 KiB and control metadata at 16 KiB. [Admission](../../internal/machines/file_stream.go) permits one live transfer per machine, two per node and 1,024 per project. The discovery deadline is one minute. Transfer expiry is capped by ten minutes and the issuing session. The [ticket](../../internal/machines/file_stream_ticket.go) contains 32 random bytes, expires within 30 seconds or earlier at session or transfer expiry, and is replaced by another issuance. Consumption atomically clears the stored ticket hash and creates one attachment. The relay rechecks read authority at five-second intervals. A disconnect ends that attachment. An old disconnect cannot end its replacement.

Preparation copies the file into a private guest spool. This gives a stable transfer descriptor and payload after preparation. The copy itself can race application writes. Verify byte count and SHA-256 against the authenticated descriptor before publishing locally. Discard partial data on interruption. A new ticket permits a full reread of the same prepared spool while authority lasts. Offset resume and a durable client acknowledgment are unavailable. A `streamed` receipt cannot prove that the client retained the bytes. See the [transfer lifecycle](../file-streaming-implementation.md) for retention and cleanup.

## Proposed read-only extension

The following limits are design choices for review. They do not describe an enabled protocol.

1. **Approve one workspace.** Require the [server-client trust checks](server-client-trust.md), a separately registered file-read audience, explicit person approval and current project write membership. Bind every handle to the installation epoch, client, user and authorizing session, project, machine, assignment, generation, start operation, guest boot and agent epoch. Reject ambiguous credentials and any retargeting. The existing operation grant cannot authorize a list or download.
2. **List a bounded set.** Support only direct children of the fixed workspace. Require explicit guest capability negotiation. Consider at most 1,024 directory entries including skipped entries, inspect with a two-second deadline, and return at most 64 eligible regular-file names and sizes per page within 16 KiB. Refuse an oversized or unstable scan explicitly. Keep one protected manifest per machine, capped at 512 KiB and 60 seconds. Page over its deterministic name order using opaque, scope-bound cursors. Recheck authority before each page. Avoid exposing absolute paths, inode numbers, links, special files, owners or file contents.
3. **Select by opaque reference.** Retain file identity privately in the guest. Accept only an entry reference from that manifest. Reopen relative to the pinned workspace descriptor with the existing [Linux restrictions](../../internal/guestfilestream/engine_linux.go) against symlinks, magic links, traversal and mount crossings. Require a single-link regular file, matching identity and size, then check for changes during the bounded copy. Refuse stale entries. Never resolve a supplied host path. Expire references with the manifest.
4. **Issue one download.** Reuse the prepared spool, existing transfer budgets and exact descriptor binding. Mint a separate random 256-bit read-only handle with a domain-separated stored digest. Deliver it only over the authenticated server channel, outside URLs, logs, metrics and browser storage. Bind it to the full scope and descriptor, cap redemption at 30 seconds and all parent deadlines, and reject at equality. Consume atomically only after scope and authority checks. Deny a second attachment. A foreign or unauthorized request must leave the legitimate handle usable. Never accept a browser ticket as this handle.
5. **Revalidate and release.** Recheck revocation and runtime identity at issuance, redemption and each short renewal. Close on failure. Expire idle manifests and handles independently of client cooperation. An interrupted read can restart from byte zero only after fresh authorization against the same immutable spool. Revoke on session or client loss, close and join readers, and release only proven-owned staging through the existing historical cleanup path. Preserve uncertain ownership for reconciliation. Physical reclamation needs guest evidence. A cleanup grant confers no fresh read authority.

A new guest capability, durable handle storage, retention policy, abuse limits, migration and rollback all need review. The standalone CLI and browser must keep working with the extension off. No fallback to a broader file or execution interface is permitted.

## Evidence and gaps

The [two-project regression](../../internal/machines/scoped_download_integration_test.go) uses a writer in both projects, the same request key, two running machine fixtures and distinct sessions. It checks traversal and limits, wrong-scope redemption, ticket expiry, grant integrity, stale disconnects, demotion, release replay and independent access in the unaffected project. It uses synthetic guest responses with real PostgreSQL transactions.

The [Linux guest regression](../../internal/guestfilestream/scoped_download_linux_test.go) interrupts delivery, replaces the source with a symlink, checks replay against the original spool and verifies release preserves the replacement. It passed on Linux amd64 with `openat2` at `18c90d1ec` in the [isolated regression suite](../reports/release-n-linux-fixtures-2026-12-13.md). [Wire tests](../../internal/guestfilestream/wire_test.go) check bounds, truncation and integrity. These tests cover individual transfers only. Before enabling the extension, qualify listing under mutation, cursor isolation, handle expiry and replay races, two-project revocation during active delivery, interrupted cleanup and physical spool removal on an approved installed candidate.

## Local recheck on 14 December 2026

At `0300ebfba`, all 93 top-level guest file-stream tests passed three
times on Linux ARM64 without skips. The selection includes
`TestScopedDownloadSymlinkSwapAfterInterruption`. Go 1.27.3 cross-compiled
the package with CGO disabled. The test binary ran without network access
or capabilities on a read-only container root with a private temporary
filesystem. The binary SHA-256 was
`346bca22580c8788945349afc6fd5cb2406ab7de5205048cd4a44a1e58553327`.
The [store checks](../reports/s19-file-transfer-confirmation-2026-12-14.md)
cover unconfirmed attachments and interrupted file requests. Delegated
access and installed guest qualification remain open.
