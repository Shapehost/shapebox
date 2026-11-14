# Linux desktop implementation and acceptance

Status: protocol core implemented at `483e62f`; authorization, image, node/guest
transport, browser integration and live acceptance remain pending. The original plan's Linux templates
section is §8 in the checked-in file; browser access is §12. Tracker M3-03 and
the M3 exit gate require a usable desktop, not merely a screenshot or terminal.

## Product boundary

Deliver a separate immutable `linux-desktop` image with Xfce, a virtual display,
a VNC service and a browser. Keep `linux-minimal` unchanged. Home/workspace data
belongs under `/data`; image provenance must document any other writable desktop
state. Pin packages, image/kernel/guest-agent digests and the explicit runtime
shape. Build and qualify in the isolated lab before promoting a template.

The complete feature has interactive control for authorized operators and
server-enforced viewing for viewers. A view-only first slice is useful bounded
preparation, not completion of M3-03. Desktop readiness must distinguish guest
agent readiness from a usable display/service. No public host or guest VNC port,
user-selected TCP target, shell tunnel, or generic host connection proxy is added.

## Authority and transport proposal

Reuse existing authorization patterns, not terminal-specific control semantics.
`internal/machines/terminal_ticket.go` currently issues control-only tickets and
binds them to user/auth session/project/machine generation. Desktop requires an
explicit resource/session identity and immutable `view` or `control` permission
in the ticket, attachment and downstream authority. Domain-separate desktop
capabilities from terminal tokens/grants. Keep one-use redemption, attach-time
project membership/current auth-session checks, incarnation fencing and bounded
expiry. Recheck authorization during an attachment and close it on revocation,
demotion, node loss or a changed guest incarnation. Never upgrade an existing
viewer attachment in place; require fresh control authorization.

The agreed transport direction is browser noVNC → authenticated session gateway →
assigned node → privileged helper-owned guest endpoint → dedicated guest-agent
vsock port 1025 → fixed guest-loopback `127.0.0.1:5901`. Existing JSON control
port 1024 and terminal relay remain unchanged. The VNC/display service runs as an
unprivileged guest desktop user with no X TCP listener. Identity comes from the
assigned vsock endpoint and runtime ownership, not guest-supplied identifiers.

CP proposes dedicated desktop sessions/tickets/attachments, immutable session mode,
32-byte random domain-separated one-use tickets with 30-second issuance lifetime,
renewable 30-second attachment leases and independent 5-second revocation checks.
Bind user/auth-session/project/machine/node/assignment, start operation/hash,
machine generation/assignment epoch, guest agent epoch and display-instance epoch.
The display epoch is distinct from guest-agent lifetime. Dedicated discover/attach
grants bind descriptor, attachment, mode and bounds; no PTY scopes are reused.
These are coordinated proposed wire contracts, not deployed behavior.

The trusted gateway must enforce viewing even for a handcrafted malicious client.
The guest is tenant-controlled, so duplicate guest-side filtering is optional
additional defense, never the authority boundary. Client `viewOnly` is UX only.
Root owns the new `internal/desktoprfb` protocol foundation before route enablement.
The selected initial profile is RFB 3.8, fixed 1280×800, 32-bit true color and Raw
encoding. Viewers may send bounded SetPixelFormat, SetEncodings and
FramebufferUpdateRequest only. Control additionally permits bounded key and
pointer events. Clipboard writes, file transfer, resize and unsupported extensions
are disabled in both modes. Unknown messages close the stream.

The gateway validates the upstream version/security handshake and downstream
client version, None selection and shared ClientInit. Backend None authentication
is confined to the assigned guest-loopback path; it is not a public unauthenticated
VNC service. Upstream data cannot advance trusted parser state merely because a
browser sent enough bytes. Validate successful SecurityResult and bounded
ServerInit geometry/pixel format/name before the normal message phase. Fragmented
and coalesced messages and declared length overflow must fail closed. Complete bounded SetEncodings lists are rewritten to Raw only; the permitted
pixel format is validated, not merely its message type. The core accepts
geometry up to 1280×800; the proposed initial image uses that fixed size. Server geometry, rectangle bounds and payload handling also need
hostile-server acceptance before claiming bounded browser resource behavior.

The proposed separate binary relay uses chunks no larger than 64 KiB, at most
256 KiB queued per direction, a 2 MiB/s per-session rate budget and initially one
attachment per machine. Those are initial explicit contract limits, not measured
capacity promises. Use backpressure or close, never discard arbitrary RFB bytes.
Long-lived desktop I/O must not occupy `execActive` or terminal RPC/write gates.

Desktop traffic gets separate slots, bounded buffers, byte/frame limits, idle and
absolute deadlines, and cancellation from lifecycle/control traffic. A slow or
malicious desktop peer must not exhaust terminal, heartbeat, cleanup or runtime
command capacity. Reconnect establishes new authority and does not silently
resend uncertain input. Disconnect releases attachment resources; the guest
session and persisted data follow their explicitly documented lifecycle.

## Implementation order and ownership

1. CP owner defines desktop session/ticket/attachment state and permission matrix,
   with durable identity and authorization tests. Existing terminal contracts stay
   compatible. Node owner defines bounded guest/helper transport and desktop
   readiness, then aligns signed authority with CP before shared types freeze.
2. Build the separate pinned image and validate local display/service plus desktop
   persistence. A candidate is not promoted solely because packages install.
3. Integrate gateway framing and viewer enforcement with node/helper ownership;
   exercise protocol and lifecycle failures using bounded test transports.
4. Add pinned noVNC UI with explicit viewing/control state, reconnect and expiry
   feedback. Verify both interactive control and hostile-client viewing denial.
5. Run the combined real browser/guest acceptance below; retain source and image
   hashes, failed attempts, cleanup and parent preservation evidence.

The coordinator owns this contract/acceptance mapping. Root owns integration and
all remote execution. No desktop mutation is authorized on the parent host or
existing applications by this proposal.

## Required acceptance

| Boundary | Required evidence |
| --- | --- |
| Image | Reproducible inputs/digests, separate candidate, Xfce/display/VNC/browser readiness, declared storage paths and resource shape |
| Control | Real browser keyboard/pointer action changes the expected guest UI; a file created through that session survives reconnect and stop/start |
| View | Viewer can see updates; handcrafted input/clipboard/file-transfer/unknown messages cannot mutate the guest; UI controls alone do not count |
| Authorization | Foreign project, expired/reused ticket, wrong auth session/origin, mode substitution, stale machine generation and guest epoch rejected |
| Revocation | Active logout/revoke/demotion terminates access within documented bound; no retained control after downgrade |
| Ownership | Only the assigned guest endpoint is reachable; no arbitrary URL/port or host VNC listener; peer guest remains unaffected |
| Resource isolation | Slow consumer and oversized/fragmented traffic remain bounded; concurrent lifecycle/control work still completes; disconnect releases stream slots |
| Recovery | Node/gateway/guest loss produces an explicit ended/reconnect state; new attachment reauthorizes; uncertain input is not automatically replayed |
| Browser | Real desktop and mobile viewport checks, visible connection/access state, safe rendering, no credentials in URLs/logs/screenshots |
| Lifecycle | Desktop data survives disconnect/reconnect and cold restart; old session cannot attach to a new incarnation; owned cleanup verified |

Unit/fake-transport tests, image boot, a screenshot, browser acceptance and combined
runtime acceptance are distinct evidence layers. Record which actually passed.

## Gates outside this slice

The authorized local VM can support development and scoped acceptance. A separate
registrable preview domain is required for the separate untrusted-web-preview
feature; it is not satisfied by putting VNC pixels inside the dashboard. Public
preview routing remains out of this desktop slice.

Two representative independent hosts, Android lifecycle cycles, original M0
review/re-estimation, off-host/source-unavailable snapshot restore, retention/GC,
managed compressed-v2 qualification and full M0–M7 completion remain open. The
resource-envelope work provides accounting/observed compatibility, not natural
workload sizing or independently root-signed attestation. Desktop image memory
and concurrency need their own measured qualification.

## Protocol core evidence

`internal/desktoprfb` validates both directions of the selected RFB 3.8 profile.
It verifies the upstream banner, exact None-only security offer, successful
security result and bounded ServerInit before starting normal traffic. The
client version, security choice and shared ClientInit are checked independently.
The gateway rewrites complete bounded encoding lists to Raw only, holds each
client message until validated, and denies keyboard/pointer input in view mode
and clipboard in both modes. Server updates are restricted to Raw rectangles and Bell; geometry,
rectangle count and cumulative pixel bytes are bounded, with 32 KiB pixel chunks.

The relay owns both connections, has a 10-second handshake deadline and
15-second write deadlines, and closes/joins both directions on cancellation or
failure. The caller still must supply authenticated attachment ownership, a
bounded authority lifetime, renewal/revocation cancellation, connection/rate
limits and the separate guest transport. There is no public route or live
desktop capability merely because this internal package exists.

The protocol basis is [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143.html).
The intended client is [noVNC](https://github.com/novnc/noVNC), whose exact
version/assets will be pinned during UI integration. The guest server candidate
is [TigerVNC](https://tigervnc.org/); package and browser artifact pins are not
yet qualified. The strict Raw-only subset is a deliberate initial contract, not
a claim to implement all RFB extensions or a measured performance promise.
