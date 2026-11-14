# Linux desktop implementation and acceptance

Status: bounded integrated desktop acceptance passed in run `4443c0b7f898`
at `e3edbf12679af30e91c8c35a5b0d3d84f45ac20d`, with initial and cold-restart
browser receipts, normal cleanup, 804 matching source hashes and final parent
preservation. See the [integration report](reports/m3-desktop-integration-2026-11-14.md)
for exact observations, failed attempts and limits. The original plan's Linux
templates section is §8; browser access is §12. Broader M3/M0–M7 remain open.
Earlier proposal/foundation sections below preserve their implementation context;
they do not mean the integrated route/image/browser path remains undelivered.
Next unblocked product work is bounded large-file streaming (M3-02).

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

## Historical authority and transport proposal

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

## Desktop authority and transport foundation contract

Continuation base: `7dc06fd`. This section records the coordinated foundation;
no public route, node/guest desktop service or browser attachment is enabled by
these type/store contracts alone.

The shared `guestdesktop` discovery request has version 1, session ID, challenge
ID, project ID, machine ID, assignment ID, start operation ID and command hash,
node ID and generation hash, machine generation, assignment epoch and immutable
mode (`view` or `control`). The request is canonicalized and hashed for its
separate desktop discovery grant. It does not invent guest or display epochs.

The discovery result repeats the exact request and its hash, then reports actual
guest boot ID, agent epoch and desktop epoch, plus the fixed capability tuple
1280×800 / `rgb888-le32` / `rfb3.8-raw-v1`. Desktop epoch denotes the display
instance, not an attachment, random discovery response or guest-agent restart.
The first accepted result is immutable for the issued challenge: identical replay
may succeed, conflicting epochs do not overwrite it. Display replacement requires
a new discovery/session transition before new authority can be issued.

An attachment identity repeats runtime, session, mode and the three observed
epochs, adds an attachment ID and omits the discovery challenge. Its grant binds
the exact identity and stream bounds. Renewal must preserve identity and mode and
cannot extend beyond the original session/authentication lifetime. Renewing an
attachment is not permission to switch a backend connection or silently upgrade
viewing to control. Lost replies and exact retries must not create a second
backend stream for the same attachment.

Dedicated CP desktop session rows begin in `pending_discovery`. CP must issue and
retain the discovery challenge before accepting a result. Ticket issuance is
unavailable until the exact request/result has been bound through the approved
authenticated completion path. The signed grant authorizes the helper request;
a result relayed by the enrolled node is a trusted node report, not an
independently signed root attestation. Completion transport details must remain
explicit when public/node handlers are implemented.

Separate desktop ticket and attachment stores enforce 30-second one-use tickets,
30-second renewable leases and current user/auth-session/project/runtime checks.
Viewer access uses the project's read permission; control requires write
permission. Check current membership, incarnation, resource qualification and
absolute session bounds on ticket creation, consumption and renewal. Revocation
must also be checked independently of incoming data or renewal traffic. A blocked
frame stream cannot postpone the authorization check indefinitely.

The trusted gateway runs the RFB filter in the mode from accepted attachment
authority. Neither browser headers nor guest metadata may choose or upgrade that
mode. Node/helper stream establishment checks the matching grant and exact owned
runtime endpoint. Each transport lease has bounded queues/deadlines and closes
both directions on expiry, revocation or owner loss; join forwarding work before
releasing its attachment slot. This must remain independent of terminal RPC and
lifecycle dispatch slots.

Foundation acceptance requires mode/epoch/hash substitution negatives, exact
challenge replay/conflict, foreign principal and stale incarnation refusal,
one-use concurrent ticket redemption, renewal beyond absolute expiry rejection,
active demotion/revocation, and bounded cancellation/backpressure tests. Database
and fake-stream results do not substitute for guest display discovery, signed
helper integration, noVNC interaction or the combined image/browser/live matrix
above. Full interactive control and enforced viewing remain the product target.

Authority and guest lease validation is recorded in the [foundation report](reports/m3-desktop-authority-2026-11-14.md). The current bridge has no listener; guest leases and in-memory retired IDs are cleanup/process-lifetime bounds, not durable host authority. The periodic revocation checker, actual epoch supervisor and restart-safe replay boundary must be integrated before exposure.

## Integrated desktop delivery plan

Integration base `e904126`, worktree `codex/desktop-integration`. This continuation
must connect the existing authority, filter and bridge to a real desktop, rather
than qualify another isolated protocol package as product delivery.

Before cross-package implementation, CP and node owners freeze the dedicated
relay correlation envelope and helper/guest discover/open/renew exchange. Each
open must bind the accepted attachment identity, canonical request hash and
signed lease. The gateway derives mode from CP authority and always runs
`desktoprfb.Relay`; there is no raw browser bypass. Renewal and independent
revocation must cancel a blocked stream, and slot release follows worker join.
Relay routing uses the assigned enrolled node, never a browser-selected endpoint.

### Separate image build inputs

Root owns build orchestration and all remote execution. Start from the existing
isolated-builder controls in `scripts/lab/build-linux-rootfs.sh`: fixed lab guard,
private candidate directory, dedicated data mount, bounded build resources,
signed Ubuntu base and snapshot package metadata, pinned static guest agent,
filesystem normalization/checks and unqualified manifest. Preserve the existing
minimal builder defaults and every previously accepted candidate.

The desktop build produces a new candidate and distinct template/resource shape.
Record the exact package versions and transitive package inventory for Xfce,
virtual X/VNC, fonts, D-Bus/session support and a browser. Verify the selected
browser is usable in this guest build; a package that only bootstraps another
package manager or needs an unpinned first-run download is not a completed browser
installation. Resolve that choice from authoritative package metadata before the
build. Do not install desktop dependencies on the parent or lab host.

The node/guest owner must supply the actual supervisor contract before image
units are written: launch arguments, unprivileged UID/home, readiness probe,
process ownership, display epoch creation/replacement and shutdown ordering.
Fixed guest VNC endpoint is loopback port 5901; no host VNC listener or X TCP
listener. The guest-agent desktop adapter listens only on the designated vsock
port and validates host CID before accepting the bounded envelope. The trusted
host still verifies signed authority and enforces viewing through the gateway.

Place the desktop user's home/workspace under `/data` and document root-resident
package/settings persistence. Desktop session runtime files and epoch state need
explicit ownership and lifetime; copying an old epoch through disk restore must
not preserve authority for a new display instance. Start after `/data` mounts;
stop/join bridges before replacing display state. Package installation must not
start an unfenced display inside the image-building namespace.

Manifest pins include builder/supervisor source, guest binary, package inventory,
root/data digests, kernel, display geometry/pixel policy and resource shape. Mark
the output unqualified until actual boot and browser tests pass. Additional disk
and RAM requirements need measured build/runtime evidence; the minimal image's
2 GiB root / 1 GiB data sizes are not presumed sufficient for a desktop.

### End-to-end proof and handoff

1. Confirm actual guest boot, agent and display epochs and service readiness from
   the new candidate. Verify only guest-loopback VNC and the assigned vsock path.
2. Create a control attachment via the real authenticated CP/gateway/node/helper
   path. In the browser, use pointer/keyboard to create a visible persistent file;
   reconnect and cold restart, then verify the file and a newly authorized stream.
3. Create a viewer attachment and send hostile raw input independently of noVNC
   UI settings. Confirm no guest input effect. Exercise foreign project, stale
   incarnation, reused ticket, expiry and active demotion/revocation failures.
4. Exercise a slow consumer while lifecycle/control commands and a peer guest
   remain responsive. Verify bounded relay memory/queues, cancellation and cleanup.
5. Record pinned noVNC provenance, real desktop/mobile browser outcomes, image and
   source hashes, failed attempts, and current parent/network preservation. Keep
   CP/unit tests, image boot and actual browser outcomes separate in the report.

Missing gates tracked by the coordinator: signed helper/runtime adapter; actual
CID/epoch-supervisor integration; authenticated binary relay and revocation loop;
image package/browser pins and build; noVNC UI; combined control/view/persistence
acceptance. No enabled desktop or milestone completion is claimed before these
are delivered and reviewed.

### Desktop builder pins (14 November 2026)

`scripts/lab/build-desktop-rootfs.sh` is a separate source entry point; the minimal
builder is unchanged. Its private candidate root is `/var/lib/agents-cloud/desktop-images`.
It retains the Ubuntu base and signed `20261111T000000Z` snapshot inputs, resolves
exact requested package versions from that immutable snapshot, preserves all
package archives/metadata and records the full installed inventory. Root/data
images are initially 4 GiB/1 GiB with 75-percent tree-fit checks, not a claim of
qualified desktop capacity.

The Firefox artifact is the official Linux x86-64 en-US **160.0** archive from
[Mozilla's release directory](https://archive.mozilla.org/pub/firefox/releases/160.0/).
The source pins its SHA512, the official KEY file SHA256 and signed checksum-file
SHA256. Build-time `gpgv` must verify the checksum list and the full primary signer
fingerprint `14F26682D0916CDD81E37B6D61B7B526D98F0353`, published in
[Mozilla's signing-key announcement](https://blog.mozilla.org/security/2026/08/10/updated-gpg-key-for-signing-firefox-and-thunderbird-releases/).
The archive hash is checked before extraction; signature status, checksum list,
key, version output and source hashes remain build evidence. Browser updates are
disabled in the candidate so a future template update is explicit; this is a
pinned lab candidate, not a promise of ongoing security maintenance.

The separate `guest-desktop.service` runs `guest-agent --desktop` as guest
UID/GID 1000 (`desktop`), with private `/data/home/desktop`, display `:1` and
`KillMode=control-group`. The supervisor owns the fixed Xtigervnc and Xfce/D-Bus
children. The builder records the pinned Xtigervnc help and requires the selected
security/clipboard options to exist. Actual startup, pixel format, supervisor
ownership and browser usability remain live build/runtime gates.

### Integration review boundary

Source-only UI review covers pinned local noVNC loading, first-message ticket
delivery, immutable view/control UX, asynchronous response fencing and panel
cleanup on project/authentication/incarnation changes. The gateway RFB filter
remains the permission boundary. TigerVNC ServerInit uses its fixed native pixel
layout; noVNC then requests its explicit client RGB layout. Actual color/display
correctness must be checked with the real pinned server and browser. No image
build, browser interaction, persistence or hostile-client acceptance is inferred
from this source review.

### Guest-local lease timing in the integrated path

The guest bridge uses a local monotonic lease deadline capped at 30 seconds,
with the source expiry retained as an anti-replay bound for renewals. This
avoids treating guest wall-clock lag as the trusted host's clock. It does not
relax signed helper authorization: the helper continues strict signature,
identity and signed-expiry checks using its trusted host clock before opening
or renewing the assigned stream. Guest-local cleanup is an additional bound,
not a replacement for gateway revocation or signed helper authority.

The corrected separate image normalizes directories throughout its owned
extracted Firefox tree to 0755 using physical traversal without symlink following.
Build-time checks run as the desktop user and require browser/omni.ja readability
and the pinned Firefox version. Image r5 built successfully; actual initial and
cold-restart browser acceptance remains tracked in the integration report.
