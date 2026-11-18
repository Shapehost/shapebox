# Request limits and reverse proxies

Status: DRAFT (M7-03). This page describes the request-rate limiting and
client-address resolution in source (`internal/httpapi/request_limits.go`,
`internal/httpapi/forwarding.go`, `internal/httpapi/throttle.go`,
`internal/config/limits.go`). The defaults are planning values backed only by
the local measurements in the
[M7-03 request-limits report](../reports/m7-03-request-limits-2026-11-18.md).
They have not been load-tested on a lab host or behind a real proxy.

## What is limited

Every browser request is charged before any route work or database access,
except `GET /healthz` and `GET /readyz` (readiness probes the database at most
once per cache interval). A refusal is
`429 {"error":"rate_limited","scope":"client"|"user"|"global"|"node"}` with a
`Retry-After` header in whole seconds (at least 1).

| Request | Charged to (in order) |
| --- | --- |
| Browser request with a recognized session cookie (the same token authenticated within the last 10 minutes on this process) | `user` (one user across all sessions and addresses), then `authenticated_client` (its client address), then `authenticated_global` |
| Any other browser request (no cookie, forged or unknown cookie, first request after a restart) | `client` (its address), then `anonymous_global`. After the route authenticates the session, `user` is charged once and the session becomes recognized |
| `POST /v1/login`, `/v1/bootstrap`, `/v1/oidc/start` and `GET /v1/oidc/callback` without a recognized cookie | `client` only. Their global ceiling is the login throttle's (below) |
| Node mTLS API route or node relay socket with a CA-verified client certificate | `node`: one bucket per node identity (the certificate's `spiffe://agents-cloud/nodes/<id>` URI), checked after CA chain verification (relay sockets: also after the revocation-snapshot check) and before any database work or relay slot. Every node route the dispatcher sends to the node API handler is classified by the same function (`isMachineRoute`), including the node reboot-recovery routes |
| The same node paths without a verified client certificate | As an anonymous browser request (they are refused before database work) |
| Node enrollment and certificate-recovery redeem | Their own redeem throttle only (unchanged: 10 per address, global burst 20, 2/s) |

The recognized-session classification is a hint for choosing buckets. It is not
an authorization decision: every request is still authenticated by the database,
and a failed authentication or logout forgets the hint. A password change revokes
every session of the user and forgets every hint of that user, so a revoked
(for example stolen) cookie cannot keep draining the user's bucket. A
distributed anonymous flood can therefore exhaust only `anonymous_global`; a user
whose session is recognized keeps service. A user whose session is **not**
recognized (first request after a control-plane restart, or a hint evicted from a
full set) competes with the flood until one request authenticates.

Login, bootstrap, password change, OIDC start and the OIDC callback keep their existing per-address,
per-account and global login throttle (`internal/httpapi/throttle.go`). New: an
attempt refused only by the exhausted global login ceiling is still admitted
from a small reserve (burst 10, 1 per second) when the submitted account and the
client address completed a successful login in the last 30 days. Unknown
accounts and unrecognized addresses get the ordinary `429 try_later`.

### Node relay shares

Each node relay pool (desktop, file-stream and preview; control and data) also
caps one node at `node_relay_percent` of the pool, rounded down but at least one
slot. A refusal is `429 {"error":<pool code>,"scope":"node"|"global"}` with
`Retry-After`; the pool codes are unchanged. With the default 50 % one node can
hold at most 32 of 64 control slots and 8 of 16 data slots, so a single-node
installation that needs a whole pool must raise the share to 100. The terminal
relay has no pool and is charged only to the node request bucket.

## Configuration

Both settings are optional top-level keys of the control-plane JSON
configuration. Unknown fields are rejected. Limits cannot be disabled, only
raised up to an integer `burst` of 1,000,000 and `per_second` of 1,000,000.

```json
{
  "request_limits": {
    "client":               {"burst": 60,   "per_second": 20},
    "authenticated_client": {"burst": 240,  "per_second": 80},
    "user":                 {"burst": 120,  "per_second": 40},
    "anonymous_global":     {"burst": 400,  "per_second": 200},
    "authenticated_global": {"burst": 2000, "per_second": 1000},
    "node":                 {"burst": 200,  "per_second": 50},
    "node_relay_percent": 50
  },
  "trusted_proxies": ["10.20.0.0/24"]
}
```

The values shown for `request_limits` are the defaults. Each rate object is
optional, but an object you give must contain both fields. `node_relay_percent`
must be in 1..100.

`client` and `authenticated_client` key an IPv4 address or an IPv6 /64.
Each keyed set holds at most 16,384 addresses or users (4,096 nodes). A bucket is
forgotten only once it has refilled completely, so eviction never gives a drained
key extra requests. When a set is full of non-refilled buckets, new keys share
one overflow bucket of the same size until a sweep (at most every 250 ms) frees
space. During such a key flood a new address can be refused even though it sent
nothing before. A key that then gets its own bucket starts with the overflow
bucket's remaining tokens rather than a full bucket, so a client cannot regain
its budget by waiting for a sweep; new keys therefore see the flood's debt until
the overflow bucket refills (burst ÷ per_second, 3 s for the default `client`
rate). Limits are read once at start; restarting the control plane starts every
bucket full.

## Client address and reverse proxies

By default (`trusted_proxies` omitted or empty) the client address is the
direct TCP peer. A request that carries `X-Forwarded-For`, `Forwarded` or
`X-Real-IP` is refused with `400 untrusted_forwarding` (also on node routes,
before any limit is charged). This is deliberate: a spoofed header never selects
a bucket, and a proxy you forgot to configure fails loudly instead of putting
every user into the proxy's bucket.

With `trusted_proxies` set, only a direct peer inside one of the listed prefixes
may send `X-Forwarded-For`. The control plane reads every `X-Forwarded-For`
line and entry from right to left, skips entries inside a trusted prefix, and
uses the first untrusted entry as the client. Entries to its left are ignored,
because the client wrote them. If every entry is trusted, the leftmost one is
used, and a trusted peer without the header is keyed as itself. A malformed or
empty entry before the client, or more than 16 trusted hops, is refused with
`400 untrusted_forwarding`. `Forwarded` and `X-Real-IP` are never interpreted,
even from a trusted proxy. Entries may be bare addresses or `address:port`.
IPv4-mapped IPv6 addresses count as IPv4.

Rules for `trusted_proxies`: at most 64 distinct canonical prefixes (host bits
clear), no `/0`, no zone, no IPv4-mapped form. List only the proxies that
connect to the control plane and their upstream proxies, never a client network.
Your proxy must **append** the peer it saw to `X-Forwarded-For`, not pass it
through unchanged.

The control plane requires TLS on the browser listener (`r.TLS`), so a proxy
must re-encrypt to it or pass TCP through. Node mTLS needs the node's client
certificate at the control plane, so node routes must not pass through a
TLS-terminating proxy. Per-node limits key the certificate identity, not the
address, so node traffic is unaffected by proxy configuration.

## Not covered

- The preview gateway listener (`internal/previewgateway`) has its stream pool
  and per-principal shares but no request-rate limit.
- Limits are per control-plane process. Several processes behind a load balancer
  each apply the full limits.
- No limit has been tuned against a real browser population, a real proxy or a
  lab host. Raise `user` and `authenticated_client` if many tabs or users share
  one address and see `scope:"client"` or `scope:"user"` refusals.
- The login global ceiling and the Argon2 concurrency cap of 2 still refuse an
  unrecognized client during a distributed login flood. The reserve covers
  password login only, not OIDC.
- The login page and static assets (`/`, `/login`, `/app.js`, ...) are ordinary
  anonymous requests and are served `no-store`. During a distributed anonymous
  flood a browser that has not already loaded the dashboard cannot load the login
  form, so the credential-route and reserve rules help only a client that already
  has the page (for example a tab whose session expired).
- A session revoked outside this process (another control-plane process,
  `UnbindOIDC`, a disabled user, expiry) stays recognized for up to 10 minutes.
  Until then a holder of that cookie can drain the user's `user` bucket on routes
  that never authenticate; the first request that does authenticate forgets it.
