# Terminal session and attachment metadata

This foundation prepares the authenticated gateway required by implementation-plan §§361, 371 and 412. This increment alone exposed no terminal HTTP/WebSocket routes, node relay or xterm.js; later increments added them (PR #56 relay, PR #57 [browser terminal](../reports/m3-browser-terminal-2026-11-13.md); `internal/httpapi/terminal.go`, `internal/terminalrelay`). The owned helper transport is separately qualified in PR #54.

## Authority and ownership

Store methods accept a trusted `auth.Principal` from server-side authentication. They independently recheck the current SQL authentication session, user, management membership, machine incarnation, node authority and policy. Viewers are denied. Ownership is restricted to the original authenticated session, including for another login by the same user. Session transfer is a separate future feature.

The terminal binds project/machine, node/helper generation, start operation/hash, assignment/generation/epoch, a stable session ID and OpenID, immutable geometry/lifetimes, and a guest-agent epoch set once after authenticated discovery. It stores no input/output bytes or writer lease. Authentication-session IDs intentionally have no foreign key: login prunes old sessions, and a missing session must deny access rather than prevent login cleanup.

The public gateway must not accept an epoch or guest proof from a browser. Epoch binding and phase confirmation are internal methods for a trusted, freshly correlated relay response. An open proof must match the original canonical request and report a running session with a valid lease and positive next sequence; the lease is validated and discarded, never persisted.

## Phases and revision fencing

| Transition | Required evidence |
|---|---|
| `pending_epoch → opening` | Bind the immutable discovered epoch |
| `opening → open` | Validated original-open response |
| `opening/open → uncertain` | A delivery outcome requiring explicit recovery |
| `uncertain → open` | Fresh exact-open replay against the same epoch |
| Any phase → `closed` | Revoke control-plane authority; no guest reaping claim |

Revision starts at 1 and advances on epoch binding, actual phase changes and closure. Phase mutations require the exact expected revision, preventing a delayed update after an open/uncertain/open cycle. A retry with an old revision conflicts even when the first transition succeeded; recover the authoritative record with `GetTerminal`. Do not apply an old response merely by substituting the new revision. Attachment renewal does not alter the phase revision.

`AuthorizeTerminal` rechecks current authority, terminal expiry and the exact live attachment before each future dispatch/output delivery. It allows only open/read/input/resize/inspect/close, gates actions by phase and never extends the attachment lease. Closing metadata does not prove a shell stopped; guest cleanup is a separate operation. In the guest, each PTY session runs in its own transient systemd scope (`agents-cloud-pty.slice`); guest cleanup kills every process in that scope, including descendants that left the shell's process group or session, and a restarted guest agent kills scopes left by the previous one ([BRW-31](../security/findings-register.md#brw-31)). A guest-root process can still move itself out of the scope.

## Single-use tickets and limits

Tickets contain 32 random bytes encoded as unpadded URL-safe base64. Only a domain-separated SHA-256 digest is stored. Raw tokens are excluded from generic JSON serialization and are returned once to the trusted caller for an authenticated private response. The browser presents a ticket in its first bounded WebSocket message, never in a URL or diagnostic log.

Consumption atomically checks every binding and establishes one active attachment. An existing live attachment conflicts. Reconnect requires a new ticket after release or lease expiry; an old attachment cannot renew or release its successor. Ticket and attachment expiry use the database clock and are capped by authentication-session and terminal expiry.

| Resource | Bound |
|---|---|
| Live terminal identities | 1,024 per project; closed and expired terminals stop counting and are pruned into tombstones ([session record retention](../session-record-retention.md)) |
| Unexpired nonclosed terminals | Four per machine and four per authenticated session |
| Terminal lifetime |Immutable guest PTY lifetime, at most 60 minutes |
| Ticket/attachment lifetime |At most 60 seconds, further limited by authentication and terminal expiry |
| Unconsumed unexpired tickets | Two per terminal |
| Retained ticket rows | 4,096 per project; issuance fails closed at capacity |
| Expired ticket cleanup |At most 256 rows per call; issuance also performs a bounded purge |

Expired ticket rows can be deleted because missing/expired capabilities cannot be redeemed. Terminal identity tombstones remain to prevent accidental OpenID reuse. Full capacity is an explicit operational limit, not unbounded retention or automatic identity reclamation. Expiry denies interaction independently of cleanup scheduling.

## Close and reconnect

Initial qualification covers one control-plane process. Restart drops
in-memory payloads and pending results. The [gateway](../../internal/httpapi/terminal.go)
checks the authenticated browser session, origin and ticket before attachment
and checks its authorization before dispatch and again before output.
Revocation cannot recall bytes already dispatched. An interruption can
leave the outcome of an input or resize uncertain. Explicit reconnect uses
the original OpenID, settings and guest epoch. The [browser controller](../../internal/httpapi/terminal_controller.js)
checks the sequence before replaying an unconfirmed mutation. It discards
unsent work and never replays an unsequenced close. Passive reads can
refresh the guest PTY idle timer. Machine-idle accounting tracks accepted
input separately from passive viewing.

A read may report an ended shell while data remains buffered. An output
gap may also carry `closed: true` when the retained prefix has expired.
That gap supplies the oldest available offset and no exit code. The browser
reports the output gap, disables mutations and reads the remaining
output. It advances the data cursor after the renderer acknowledges each
batch. The gateway closes metadata after an empty ended read. An explicit
confirmed close and an original-open result confirming the shell has ended
can also close metadata.

If the connection drops during the final drain, the controller refuses a
later claim that the same shell is running. An ended original-open result
reports the tail offset. The browser warns about any bytes beyond its
confirmed display cursor. The [local comparison cases](../reports/s18-closed-output-gap-2026-12-14.md)
cover both uninterrupted and interrupted drains.

## Browser metadata reads

Chromium omits Origin on a same-origin GET. For an authenticated GET
of one terminal record over HTTPS, the [gateway](../../internal/httpapi/terminal_metadata_origin.go)
accepts an absent Origin only with the configured host, no Upgrade
header, a single session cookie and its matching `X-CSRF-Token`.
Require exactly one of each browser header with `Sec-Fetch-Site` set
to `same-origin`, `Sec-Fetch-Mode` to `cors` and `Sec-Fetch-Dest` to
`empty`. An empty or conflicting Origin fails. Clients that supply the
configured Origin retain the original read contract. The store still
checks membership and session ownership. Creation, tickets and socket
attachment require the configured Origin.
