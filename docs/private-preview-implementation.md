# Private web preview implementation

Status: disabled contract/grant/guest-bridge foundation in progress. This document
maps the original plan §7 to staged implementation. No preview listener, HTTP API,
public route, browser capability or production domain is enabled by this slice.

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
node owns the guest bridge. The intended transport uses fixed host CID 2 and
reserved vsock port 1027 when a future listener is explicitly integrated. The
foundation itself creates no listener. Dial only a literal guest-loopback address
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
   and routing to suspended machines are separate lifecycle gates.

Full M3-04/M0–M7 remains open. A contract test or loopback bridge test alone must
never be described as a delivered private preview product.
