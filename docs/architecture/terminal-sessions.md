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

Tickets contain 32 random bytes encoded as unpadded URL-safe base64. Only a domain-separated SHA-256 digest is stored. Raw tokens are excluded from generic JSON serialization and are returned once to the trusted caller for an authenticated private response. The future browser must present a ticket in its first bounded WebSocket message, never in a URL or diagnostic log.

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

## Next transport gate

Implement browser WebSocket → authenticated gateway → dedicated outbound mTLS node stream. Validate cookie, exact Origin and CSRF on ticket creation; consume the first-message ticket once; fence node stream replacement and correlated results; bound queues, bytes, request counts and deadlines. Recheck permission before dispatch and before output, and close idle revoked streams periodically. Revocation cannot recall bytes already dispatched.

Initially qualify one control-plane process. Restart drops in-memory payloads and pending results; uncertain mutations must not be resent automatically. Reconnect may replay only the same OpenID/settings/epoch. Current guest read polling refreshes the shell's idle timer, but future machine-idle accounting must not treat passive viewing as active use. Add xterm.js only after actual authorized relay and revocation acceptance.
