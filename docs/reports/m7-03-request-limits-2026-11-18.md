# M7-03 request limits: local measurements (2026-11-18)

Scope: source and local tests only. No lab host, LAN parent, Hetzner or cloud
resource was used. These numbers are single-process, in-process measurements on
a developer machine. They show that the limits hold their budgets and keep a
legitimate principal served. They are **not** capacity, latency or production
claims, and they do not close M7-03.

## Environment

- `golang:1.27.3` container (linux/arm64, Docker Desktop on macOS), source
  streamed from the branch with `git ls-files | tar`.
- One disposable `postgres:16.15-alpine` on tmpfs (`max_wal_size=64MB`,
  `fsync=off`), on a private Docker network; both removed afterwards.
- Harness: `TestRequestLimitsLoadFairnessAndBoundedMemory`
  (`internal/httpapi/request_limits_load_integration_test.go`), shipped default
  limits, real clock except where noted. Attackers call `Handler.ServeHTTP`
  in-process with chosen client addresses. The legitimate user goes through a
  real `httptest` HTTP server.

Run: `go test -tags integration [-race] -p 1 -run TestRequestLimitsLoad -v ./internal/httpapi`
with `AGENTS_CLOUD_TEST_DATABASE_URL` pointing at the disposable database.

## Results

| Phase | Measured (two `-race` runs / one non-race run) | Asserted |
| --- | --- | --- |
| 1. API + stream flood, 3 s: 16 workers, 5,000 anonymous addresses with forged well-formed session tokens on `/v1/projects`, `/v1/session` and the operation-event stream; 8 workers for one authenticated attacker rotating 500 addresses | Anonymous: 173–174 k requests (≈ 57 k/s) under race, 602 k (≈ 199 k/s) without; 991–997 passed the limits against a budget of 1,001–1,006 (`anonymous_global` burst 400 + 200/s). Authenticated attacker: 74–290 k requests, 238–240 admitted against a budget of 241–243 (`user` burst 120 + 40/s); every other request was refused with `scope:"user"`. Legitimate user: 49–51 API requests every 50 ms plus 4–5 stream opens, **all served**; API p50 4.5–6.4 ms, max 52–92 ms | Legitimate API and stream never refused; attacker admissions ≤ budgets |
| 2. Key flood: 40,000 distinct addresses, one `GET /app.js` each; limiter clock frozen during the flood (worst case: no bucket refills) | 51–57 k req/s under race, 284 k req/s without. Anonymous client set held at its maximum of 16,384 keys, 23,616 overflow charges, heap +1.1 MiB after GC. A fresh address during the flood was refused (`429`, shared overflow bucket). After one sweep interval (250 ms) plus a refill, a fresh address was served | Set sizes ≤ bounds, overflow used, legitimate user served, recovery after one sweep |
| 3. Login flood: 2,000 attempts from 2,000 addresses for unknown accounts; login throttle clock frozen | 37 ms (non-race) to 236 ms (race). The global login ceiling (burst 60) was exhausted. Only 2 attempts ran Argon2: the others hit the ceiling or the Argon2 concurrency cap of 2 (both answer `429 try_later`) | A fresh unrecognized address is refused; the returning user on the address of an earlier successful login signs in (recognized-client reserve) |

The legitimate session in phase 1 was recognized before the flood (one
authenticated request). A session that is **not** recognized yet (first request
after a restart) shares the anonymous ceiling with the flood and can be refused.
The harness does not assert this case; it is a documented residual.

## Defects and behaviour found while building the harness

- The first version of phase 3 failed: right after the phase 2 key flood, the
  initial login from a new address was refused by the drained overflow bucket
  (`scope:"client"`). This is the designed residual of a saturated key set. Phase 2
  now asserts the refusal and then the recovery after one sweep.
- Credential routes were first charged to the anonymous global ceiling. Then any
  distributed anonymous flood above about 200 requests/s would refuse every login,
  and the login reserve would never be reached. Login, bootstrap and OIDC start
  now rely on the login throttle's own global ceiling and keep only the
  per-address general bucket.
- Phase 2 first asserted overflow use with a real clock. Under `-race` the flood
  was slow enough for the flooded buckets to refill and be swept, so the overflow
  path never ran. The assertion depended on machine speed, so the clock is now
  frozen during the flood.
- Node relay pool refusals had no `scope` and no `Retry-After`, and one node could
  hold a whole pool (threat model F8, fixed).
- Independent review (same day, source and local tests only) found and fixed:
  the node reboot-recovery routes from PR #381 were missing from the limit
  classifier (the dispatcher now uses `isMachineRoute` itself); a password
  change forgot only the current session's hint, so another revoked session
  could keep draining the user's bucket for up to 10 minutes; the OIDC
  callback stayed on the anonymous global ceiling and did not learn its
  session; `New` panicked instead of returning an error on invalid limits.
  The login page and static assets remain on the anonymous ceiling (documented
  residual in the operator reference).

## Not measured

- A real browser population, a real reverse proxy, TLS handshake cost, or a
  multi-process control plane.
- A busy real node agent against the per-node default (burst 200, 50/s).
- The preview gateway with a real node relay, preview application or
  PostgreSQL authority (the preview slice below uses a fake authority).
- Database saturation: the anonymous budget allows about 200 authentication
  queries per second. That bound is not measured against this database's capacity.

## Preview gateway and login page slice (same day)

Scope: source and local tests only, same environment as above (`golang:1.27.3`
container, GOMAXPROCS=2, one disposable `postgres:16.15` on tmpfs, both removed
afterwards). Shipped defaults, including the new `login_page_global` and
`request_limits.preview` defaults and the anonymous `client` burst raised from
60 to 120.

| Measurement | `-race` run / non-race run | Asserted |
| --- | --- | --- |
| Login page size: the page, its references and the module graph of its module scripts, plus `GET /v1/oidc/config` and cookieless `GET /v1/session` | 70 requests, zero database connections | Every path in the login page class; served without the database; one load fits `client`, `login_page_global`, the reserve and its per-address share |
| 4a. Anonymous API flood, 2 s, 16 workers, 5,000 addresses, forged cookies on `/v1/projects`, `/v1/session`, a machine list | 135 k requests (67 k/s) / 583 k (292 k/s); 800 passed against a budget of 800 (`anonymous_global` 400 + 200/s). A never-seen address loaded all 70 login page requests in 29 ms / 3 ms, **none refused** | Fresh browser never refused; API admissions ≤ budget |
| 4b. API flood (8 workers) plus login page flood (8 workers, 5,000 unknown addresses on `/`, `/app.js`, `/vendor/novnc/core/rfb.js`, `/v1/oidc/config`), 2 s | Page flood 64 k / 319 k requests, 799 passed against `login_page_global` 400 + 200/s = 800; API 400 passed (ceiling still drained from 4a). Unknown fresh address: 69 / 70 of its 70 page requests refused. Known address (phase 3 login): all 70 served (70 / 69 from the reserve), then signed in through the login reserve and reached `GET /v1/session` | Known address never refused and signs in; flood admissions ≤ budgets; reserve admissions > 0 and ≤ one page load |
| Preview gateway flood (`TestGatewayFloodFairness`, fake authority, real clock): 16 workers, 5,000 addresses, forged cookies and forged bootstrap tickets, 2 s | 120 k requests (60 k/s) / 732 k (365 k/s); 199 reached the authority against a budget of 200 (`preview.anonymous_global` 100 + 50/s). A recognized session sent 71 / 96 requests, **all served** | Recognized session never refused; authority calls ≤ anonymous budget |
| Preview key and session flood (`TestGatewayLimiterBoundedUnderKeyAndSessionFlood`, frozen limiter clock): 40,000 addresses, 21,384 learned sessions | Anonymous client set at its maximum of 16,384 keys, 23,616 overflow charges, hint set at its maximum of 16,384, heap +4.2 MiB after GC; a fresh address is served after one sweep interval and a refill | Set sizes ≤ bounds, overflow used, recovery |

Behaviour found while building this slice:

- With the old default `client` burst of 60, one login page load (70 requests,
  most of them noVNC modules) could not complete from one address in under
  about half a second: a fast browser would have been refused part of its own
  page, possibly `app.js`. The default is now 120 and a test fails if the page
  outgrows any budget it is charged to.
- Two existing request-limit tests used `/app.js` as their generic anonymous
  flood route. They now flood a database route and additionally assert that the
  login page stays served.

Not measured in this slice: a real browser, OIDC against a real identity
provider during a login flood (the OIDC reserve has native tests only), a
preview application through a real node relay, and the bandwidth of the login
page class (bounded only by its request rate times the largest asset).
