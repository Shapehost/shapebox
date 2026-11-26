# Private web preview implementation

Status: disabled contract/grant/guest-bridge source implemented through `298b5e`;
cross-review completed; delivered comment-only revision `f8133b6` passed Linux
race/vet checks. The subsequent opt-in signed helper/guest integration passed run `9be64ebe6d09`;
public gateway/origin/browser integration remains pending. This document
maps the original plan §7 to staged implementation. The guest listener is opt-in;
no public preview API, browser route or production domain is enabled.

## Required product boundary

The dashboard and tenant-controlled web content must use **different registrable
domains**, not merely sibling subdomains. Previews are private by default. Route
by authorized machine identity and a declared port, never a browser-supplied host
URL. Reauthorize when attaching each stream. Guest content must not obtain the
dashboard session cookie or become a same-origin dashboard script.

The later preview ingress needs its own HTTPS origin, host-only narrowly scoped
cookie, and an explicit authenticated POST bootstrap. Do not put access tokens in
query strings or allow guest redirects/headers to choose upstream destinations.
Declare the selected port and its permitted set as immutable authorization input.
A guest-local service can still be tenant-controlled and hostile; guest parsing
is not a substitute for trusted gateway authorization and origin isolation.

## Disabled foundation scope

CP owns `guestpreview` identity/lease contracts and distinct execution grants;
node owns the guest bridge. The transport uses fixed host CID 2 and
reserved vsock port 1027. The foundation created no listener; the subsequent
opt-in guest role adds this listener, while default modes remain disabled. Dial only a literal guest-loopback address
and a selected member of the declared port set. Never accept hostnames, DNS
resolution, arbitrary IP addresses or complete target URLs.

Bind project, machine, node, assignment, start operation/hash, node generation,
machine generation, assignment epoch, actual guest boot and agent/service epochs,
preview/session/attachment identity and selected port. Exact field names, limits
and canonical versioned hashes must follow the agreed shared source contract;
this document does not invent wire fields before agents freeze them. Discovery
must report actual epochs, never caller-manufactured process identity.

Each stream needs a finite short lease and hard lifetime, explicit connection and
buffer limits, context cancellation and close/join semantics before capacity is
reused. Fresh attach/renew grants remain distinct from terminal, desktop and file
scopes. A failed/expired renewal cannot revive an old stream. Epoch changes,
stop/delete and revocation must close old attachments; any replay tombstone bound
must fail closed rather than silently evicting identities.

## Later integrated acceptance

1. Implement CP private preview authority and dedicated relay/helper transport,
   with current user/session/project and machine-incarnation checks on attach.
2. Provide a dedicated HTTPS preview origin on a separate registrable domain,
   explicit POST bootstrap, host-only cookie and hostile redirect/header handling.
   Cover HTTP and WebSocket upgrade separately; neither bypasses attach checks.
3. Build a guest service declaring only selected ports and verify actual browser
   access, denied anonymous/foreign viewers, lease/revocation closure, old-epoch
   refusal and unchanged dashboard cookie/origin isolation.
4. Exercise bounded requests, backpressure, disconnect, stop/restart and ordinary
   cleanup on the isolated lab; retain exact source/binary and parent evidence.
5. Qualify public DNS/certificate deployment separately. A local HTTPS hostname
   mapping is browser integration evidence, not a public deployment. Suspend/wake
   and routing to suspended machines are separate lifecycle gates. The operator checklist and source rules are in the [preview domain runbook](runbooks/preview-domain.md).

Full M3-04/M0–M7 remains open. A contract test or loopback bridge test alone must
never be described as a delivered private preview product.

## Frozen source contract at `298b5e`

Shared contracts/grants landed in `fd17f68`. `guestpreview.Target` binds `Port`
(uint16, 1–65535) and protocol `http-v1` in discovery/attachment identity. `RouteID`
and `AttachmentID` are separate from other feature IDs; full runtime identity and
actual `GuestBootID`/`AgentEpoch` bind the endpoint. Dedicated execution scopes
are `linux_preview_discovery`, `linux_preview_open` and `linux_preview_renew`.
Fresh request hashes bind target, epochs and incarnation with at most 30-second
grants. Host adapters must independently verify these grants and current authority.

The guest bridge requires an explicit set of one to eight unique ports, permits
four active attachment slots, and dials only literal `127.0.0.1` over TCP4. Each
attachment has a combined bidirectional 64 MiB budget and fixed 32 KiB copy buffers
per direction. The bridge retains up to 1024 used attachment IDs without eviction
and fails closed at the bound. Leases are renewable for at most 30 seconds with a
30-minute hard lifetime; strict source-expiry extension and monotonic guest cleanup
bounds prevent stale renewal revival. Closing joins both copy loops before slot
reuse. These are source limits, not actual host memory or traffic qualification.

At the foundation revision no listener or CID adapter was enabled. The later
opt-in helper integration qualifies fixed1027/CID2 signed transport in bounded
scope; see the [helper report](reports/m3-private-preview-helper-2026-11-14.md). HTTP semantics, dedicated origin,
CP routing/revocation and browser proof are not supplied by this raw bounded
bridge. Source review, Linux validation and bounded installed helper integration
passed; public gateway and browser/origin qualification remain pending.

## Default-off authority and relay integration boundary

The [authority report](reports/m3-private-preview-authority-2026-11-14.md) records
route/session/ticket stores and separate paired node streams. Expected hosts must
come from trusted future origin configuration; exact host binding alone does not
prove domain isolation. A `Data.Ready` consumer owns its claimed connection and
must honor `Data.Context`, close and join on cleanup. No authority HTTP routes or
browser bootstrap/cookies are enabled by this source foundation.
