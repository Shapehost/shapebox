# Request limits and reverse proxies

Status: DRAFT (M7-03). This page describes the request-rate limiting and
client-address resolution in source (`internal/httpapi/request_limits.go`,
`internal/httpapi/login_page_limits.go`, `internal/httpapi/forwarding.go`,
`internal/httpapi/throttle.go`, `internal/httpapi/shared_limits.go`,
`internal/sharedlimit`, `internal/previewgateway/limits.go`,
`internal/config/limits.go`, migration `0065_shared_request_limits.sql`). The defaults are planning values backed only by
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
| Browser request with a recognized session cookie (the same token authenticated less than one minute ago on this process) | `user` (one user across all sessions and addresses), then `authenticated_client` (its client address), then `authenticated_global` |
| Any other browser request (no cookie, forged or unknown cookie, first request after a restart) | `client` (its address), then `anonymous_global`. After the route authenticates the session, `user` is charged once and the session becomes recognized |
| Login page class without a recognized cookie: `GET` without query of the login page (`/`, `/login`, `/setup`), its static assets (`/app.js`, `/app.css`, `/favicon.ico`, the terminal, desktop, file-stream, Android, preview, account and idle scripts, `/vendor/xterm.*`, `/vendor/addon-fit.js`, everything under `/vendor/novnc/`), `GET /v1/oidc/config`, and `GET /v1/session` **without** a session cookie | `client` (its address), then `login_page_global` instead of `anonymous_global`. When `login_page_global` refuses, a known address (below) is admitted from the login page reserve |
| `POST /v1/login`, `/v1/bootstrap`, `/v1/oidc/start` and `GET /v1/oidc/callback` without a recognized cookie | `client` only. Their global ceiling is the login throttle's (below) |
| Node mTLS API route or node relay socket with a CA-verified client certificate | `node`: one bucket per node identity (the certificate's `spiffe://shapebox/nodes/<id>` URI), checked after CA chain verification (relay sockets: also after the revocation-snapshot check) and before any database work or relay slot. Every node route the dispatcher sends to the node API handler is classified by the same function (`isMachineRoute`), including the node reboot-recovery routes |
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

### Known addresses

A client address (IPv4 address or IPv6 /64) becomes **known** for 30 days when
a password login, a bootstrap or an OIDC login completes from it. The set holds
address digests only, at most 16,384 (the entry closest to expiry is dropped
first), and is per process. Known addresses are used only by the two reserves
below; they never select a bucket in normal operation.

The recognized account and address pairs of the password login reserve, the
known addresses and the OIDC flows a process started are all kept in that
process's memory. With several control-plane processes, every reserve in this
section and the two below helps a returning user only on the process that saw
the login or started the flow. Behind a balancer without client-address
affinity, such a user is admitted on about 1 in N attempts during a login flood
(N processes; [SEC-28 report](../reports/sec28-multi-cp-rate-limits-2026-12-05.md#p7-the-known-user-login-reserves-work-only-on-the-process-that-recorded-the-user)).

### Login page during a flood

Every request a browser needs to show the login form (18 requests including the
page, styles, scripts and their module imports, `GET /v1/oidc/config` and the
cookieless `GET /v1/session`, which answers 401) is served from memory without
any database access. These requests have their own ceiling,
`login_page_global`, so a flood of database-backed anonymous requests that
exhausts `anonymous_global` does not keep a browser from loading the login
form. The default `client` burst of 120 covers two cold sign-ins. Desktop
Connect loads 52 noVNC modules on demand. The `client` bucket is the same one
that database-backed anonymous requests use, so raising it to 120 also raised
the per-address burst of those requests from 60 to 120 (the rate, 20 per
second, and `anonymous_global` are unchanged).

A flood of the login page itself can exhaust `login_page_global`. A request
refused only by that ceiling is still admitted from a fixed reserve (burst 300,
50 per second) when its address is known, charged first to a per-address share
(burst 100, 1 per second) so one known address cannot drain the reserve. An
unknown address gets the ordinary `429 {"scope":"global"}`. The reserve admits
only login page class requests: never an API route, a credential route or a
request that reaches the database.

### OIDC during a login flood

OIDC start submits no account, so the account-and-address reserve of password
login cannot apply. Instead:

- `POST /v1/oidc/start` refused only by the exhausted global login ceiling is
  admitted from a separate OIDC reserve (burst 10, 1 per second) when its
  address is known, charged first to a per-address share (burst 3, one per 20
  seconds).
- `GET /v1/oidc/callback` refused only by the global login ceiling is admitted
  when its browser-binding cookie belongs to a flow this process started in
  the last 5 minutes. Each started flow admits at most one callback this way,
  so callbacks never outnumber admitted starts. At most 4,096 started flows are
  tracked; with the fixed login rates the set cannot fill within 5 minutes.
  A callback that reaches a different process from the one that started the
  flow gets no such admission.

The decision depends only on the requester's own address and on a flow secret
it was issued, never on an account, subject or e-mail address, so it cannot be
used to enumerate accounts. While the global login ceiling is exhausted, a
requester can learn whether its own address (possibly shared behind NAT or one
IPv6 /64) had a successful login in the last 30 days, and shares that address's
reserve share with everyone behind it.

### Node relay shares

Each node relay pool (desktop, file-stream and preview; control and data) also
caps one node at `node_relay_percent` of the pool, rounded down but at least one
slot. A refusal is `429 {"error":<pool code>,"scope":"node"|"global"}` with
`Retry-After`; the pool codes are unchanged. With the default 50 % one node can
hold at most 32 of 64 control slots and 8 of 16 data slots, so a single-node
installation that needs a whole pool must raise the share to 100. The terminal
relay has no pool and is charged only to the node request bucket.

## Stream and relay fair shares

Long-lived streams are bounded by concurrent slots, not by request rate. Every
pool has a global capacity per process and caps one user and one project at a
share of it, so one tenant cannot hold a whole pool while another tenant still
needs to attach. Slots are taken at the existing admission point, after the
cookie and the resource are authorized (never on an unverified path segment),
and released exactly once on every exit path (normal close, error, revocation,
session or process end). Refusals reveal only the refusing scope, never another
tenant's usage.

| Pool | Where | Global | Per user | Per project | Refusal |
| --- | --- | ---: | ---: | ---: | --- |
| Operation-event SSE | control plane | 32 | 8 (plus 2 per auth session) | 16 | `429 {"error":"too_many_streams","scope":...}` |
| Terminal | control plane | 64 | 16 | 32 | `429 {"error":"terminal_capacity","scope":...}` |
| Desktop | control plane | 8 | 2 | 4 | `429 {"error":"desktop_capacity","scope":...}` |
| File stream | control plane | 8 | 2 | 4 | `429 {"error":"file_stream_capacity","scope":...}` |
| Preview gateway (proxied streams) | control plane | 32 | 8 | **8** (the project share of the 16 preview data connections) | `429 {"error":"preview_capacity","scope":...}` |
| Preview management | control plane | 16 | 4 | not applied (the project is authorized later, inside the store) | `429 {"error":"preview_capacity","scope":...}` |
| Preview pending data pairings (an open until the node's data hello; half of the relay's 16 in-flight calls) | control plane | 8 | 2 | 4 | `429 {"error":"preview_capacity","scope":...}` |
| Preview pending opens per node relay connection (of its 4 in-flight calls; one stays free) | control plane, per node | 3 | — | 2 | `429 {"error":"preview_capacity","scope":"project"\|"global"}` |
| Node relay control / data connections (desktop, file stream, preview) | control plane | 64 / 16 | — | via the browser pool that feeds them (below) | `429` with the pool code and `scope:"node"\|"global"` |
| Desktop relay streams | node, per relay connection | 2 | — | 1 | browser stream closed `4429 capacity` (project share) or `4503 node_unavailable` (any other refusal) |
| File-stream relay streams | node, per relay connection | 2 | — | 1 | browser stream closed `4429 capacity` (project share) or `4503 node_unavailable` (any other refusal) |
| Preview relay streams | node, per relay connection | 4 | — | 2 | `409 preview unavailable` (unchanged, untyped) |
| Terminal relay calls (PTY and discovery requests) | control plane, per node relay connection | 2 | — | 1 (`stream_shares.project_percent` of 2) | none: a call waits for a slot within its bound, then the stream closes `4504 node_timeout` (a ticket request answers `503 node_relay_timeout`); only a project's own 17th waiting call on one node is refused, `4429 capacity` |

Control-plane user and project shares come from `stream_shares`
(`user_percent`, `project_percent`; default 25 and 50, validated
`1 <= user_percent <= project_percent <= 100`). A share is rounded down but is
always at least one slot. Each node relay pool additionally caps one node at
`request_limits.node_relay_percent` (see [node relay shares](#node-relay-shares)).

**Relay data connections and projects.** A node dials one data connection per
stream; the control plane takes its data slot before it can tell which project
the stream belongs to (the slot bounds unpaired handshakes before database
work). The project share of a data pool is therefore enforced by the browser
pool that feeds it: desktop and file streams already hold at most 4 of 16 data
connections per project, and the preview gateway, whose 32 slots would let one
project hold all 16 preview data connections, now caps a project (and a user)
at the project share of the 16 data connections (8 by default; 16 with
`project_percent: 100`).

**Preview pending pairings (SEC-60).** A preview open is pending from the
attach until the node's data hello (at most the node's 8 s open timer). The
gateway reserves it, together with the stream slot, inside the attach
transaction after the preview session is authenticated and before the
attachment row is inserted, so a refusal leaves no attachment. The reservation
is shared per user and project of the process's 8 pending pairings and, per
node relay connection, per project of its 4 in-flight calls (at most 3 pending
opens in all): a tenant whose guest never accepts the opened port cannot refuse
other tenants' attaches. Pending opens never hold more than half of the
process's 16 in-flight relay calls, nor more than 3 of a node connection's 4,
so the renewals and closes of streams already open (a refused renewal ends its
stream) always find a free call, however many tenants stall their opens. One
project therefore opens at most 2 streams at a time on one node; a burst above
that is refused with `429` and `Retry-After: 2`. A relay call refused before
it was written to the node deletes its attachment, so only attachments that
reached a node count toward the route's 1,024 retained attachments.

**Node relay streams.** The node agent caps the active streams of each relay
control connection per project, using the project named in the open request
the control plane bound to its grant (desktop and preview `identity.project_id`,
file stream `command.project_id`). The node cannot attribute a stream to a
user, so there is no node-side user share. The project bound is checked
before the node's whole-connection bound, so a project at its share is always
refused for its share, whatever other projects hold. A refused open is answered
`ok:false` and logged `stage=open_capacity scope=project|global`. For desktop
and file streams a project-share refusal is also typed (`refusal:"capacity"`)
and the browser stream is closed `4429 capacity`
([stream close reasons](stream-close-reasons.md)); every other refusal,
including the node's whole-connection bound, stays the untyped
`4503 node_unavailable`, so no other project's usage is revealed. The node
types the refusal only on a relay connection whose upgrade response carried
`Shapebox-Relay-Refusals: capacity` (control planes from this release on):
an older control plane, which rejects unknown response fields, keeps getting
the untyped answer. Preview refusals stay untyped (`409`). The share is set in
the node agent configuration:

```json
"relay_project_percent": 50
```

Zero or absent selects 50. Valid values are 1 to 100; 100 restores the previous
behaviour (one project may use every stream of the node). The node agent
configuration is decoded strictly: set the key only on node agents from this
release on (an older agent refuses to start with it). **With the default,
one project gets 1 of 2 desktop streams, 1 of 2 file streams and 2 of 4
preview streams on each node.** A node that serves a single project (for
example a lab host) and needs two concurrent desktop or file streams of that
project, or more than two concurrent preview requests, must set 100. The
control plane grants one live desktop attachment per machine, so one desktop
per project per node is enough unless a project runs several desktop machines
on one node. Preview is the most visible case: each proxied HTTP request is one
relay stream, so with the default a page that issues more than two concurrent
requests to a single-project node gets `409` for the excess (four before this
setting existed).

**Reattach after a close.** A desktop or file-stream close request is answered
only after the stream has released its node slot (bounded at 1 s), and the
control plane releases the machine's single desktop attachment, or the
transfer, only after that answer. A reattach of the same machine that the
control plane admits therefore finds the project's node slot free; the one-slot
default does not refuse a disconnect-then-reconnect sequence. Only a degraded
teardown (close answer timed out, node not answering) can still refuse the
next attach once, as `node_unavailable` or `capacity`.

Scope: every share is per control-plane process or per node relay connection,
like the in-process request limits. Several control-plane processes each apply
their pools in full, and during a node relay handover (make-before-break after
certificate rotation) the old and the new relay connection each apply their
own bounds while the old one drains. Fairness across processes or across a
handover is out of scope.

**Terminal relay calls (BRW-81).** The node runs two terminal relay requests
at a time and reads the next only when one ends. The control plane therefore
sends at most two unanswered requests on a node connection, counting requests
whose callers gave up until the node answers them, and shares those two slots
per project at `stream_shares.project_percent` (default 50: one slot per
project; 100 lets one project use both, the behaviour before this share). A
call that finds no slot waits, unsent, within its own bound (8 s for a
terminal stream's call); waiting calls are admitted in turn per project
(round robin), skipping a call whose own project holds its share. So a
project that keeps several terminals in a tight loop, or whose guest stalls
its answers, only ever waits for its own calls, another project's call finds
the other slot free, and with more projects waiting a call waits for at most
one call per project queued ahead of it, however many each queues. A
call that still finds no slot at its bound closes its stream `4504
node_timeout`, as for a node that does not answer: it was never sent, and the
close does not say who holds the node. Only a project's own calls beyond 16
waiting on one node connection are refused, `4429 capacity`, a count that
depends on that project alone. Two projects that each keep their slot busy
still delay a third on the same node (the window is two); no single project
can. A delayed call admitted just before its bound may then miss the node's answer: it closes `4503 node_unavailable` and marks the session `uncertain` (a reattach recovers it), as for a slow node.

### Node relay call bounds

Each request the control plane sends over a node's relay connection (desktop,
file stream, preview and terminal) shares that connection with every other
request and stream of the node. The node reads requests in order and runs only
a few at a time (terminal 2, the others 4), so a request can wait on the node
behind earlier ones. Two separate bounds apply:

- **Per call.** A caller waits at most its call bound, counted from the start
  of the call: desktop and preview 8 s, file stream 30 s, terminal 10 s. When it
  passes, only that call fails and its request is abandoned; the node's answer,
  if it comes later, is checked and dropped. The relay connection stays up.
  The failure is typed: an HTTP request answers
  `503 {"error":"node_relay_timeout"}` with `Retry-After: 2` (desktop, terminal,
  file and preview ticket or discovery requests, file prepare, and preview
  gateway requests; file commit and release keep their `409` conflict answer, as
  for a reconnect, because their outcome is uncertain), and a browser stream is
  closed `4504 node_timeout` ([stream close reasons](stream-close-reasons.md)).
  The dashboard retries `node_relay_timeout` like `node_relay_reconnecting`: at
  most twice, only for requests that are safe to repeat. A terminal PTY request
  that times out keeps its unknown outcome.
- **Per connection (liveness).** The connection ends only when the oldest
  request still unanswered (whether its caller waits, timed out or gave up) has
  had no answer for the node's own limits plus 3 s since it became the oldest:
  desktop and preview 15 s, file stream 35 s, terminal 18 s. A live node always
  answers within that once it starts a request, so a slow but answering node
  keeps its connection; a node that reads requests but never answers them is
  reconnected, and every request on it then fails `node_relay_reconnecting` or
  `node_unavailable`.

A connection also ends on an invalid or unknown answer. It carries at most 16
unanswered requests (callers still waiting plus abandoned requests whose answer
has not arrived). While it carries 16, a new request is refused without being
sent, answered like a call timeout (`503 node_relay_timeout`, a stream closed
`4504 node_timeout`; the terminal relay instead waits for one of its two slots,
above), so no abandoned request is ever forgotten and a late answer never
ends the connection. The refusals stop as soon as the node answers; a node that
stops answering is reconnected by the liveness rule above.

## Preview gateway

The preview listener (`internal/previewgateway`) charges every request that
passed the host and TLS server-name checks before the bootstrap ticket lookup,
the preview session lookup, any stream slot and any relay work. A refusal is
`429 {"error":"rate_limited","scope":"client"|"session"|"user"|"global"}` with
`Retry-After` in whole seconds (at least 1). The stream pool refusals
(`429 {"error":"preview_capacity","scope":...}`) are unchanged.

| Request | Charged to (in order) |
| --- | --- |
| Exactly one preview cookie of a **recognized** session (created by a bootstrap, or authenticated by a request, on this process within the last 10 minutes) | `session` (that preview session), `user` (every preview session of the dashboard user who issued the preview), `client` (its address, recognized set), `global` |
| Everything else: bootstrap (`POST /_agents/bootstrap`), no cookie, forged or unknown cookie, first request after a restart | `client` (its address, anonymous set), then `anonymous_global`. When the preview session authenticates, `user` is charged once and the session becomes recognized |

A distributed flood of forged cookies or bootstrap tickets can exhaust only
`anonymous_global`; recognized preview sessions keep service. During such a
flood a **new** preview (its bootstrap) and a session not yet recognized (first
request after a restart) are refused. A failed preview session authentication
forgets the session. The client address is always the direct TCP peer:
`trusted_proxies` does not apply to the preview listener, and forwarding
headers are never trusted there (they are stripped before proxying), so a
proxy in front of the preview listener puts all of its users into one `client`
bucket. Each set holds at most 16,384 keys with the same never-refund eviction
as the control-plane sets.

## Shared budgets

The limits above are kept in each control-plane process's memory. Several
processes behind a load balancer would each grant them in full, and a restart
refills them. The budgets that bound abuse are therefore charged a second time
in PostgreSQL, the state every process already shares. The shared charge comes
**after** the in-process limits admitted the request, so a flood the
in-process limits refuse never reaches the database, and it is one statement
(one round trip, a primary-key upsert per budget, no table scan) bounded by a
1 s timeout.

| Class | Key | Routes | Budget | Database failure |
| --- | --- | --- | --- | --- |
| `login_address` | client address (as above) | `POST /v1/login`, `POST /v1/bootstrap`, `POST /v1/account/password`, `POST /v1/oidc/start`, `GET /v1/oidc/callback` | burst 10, 1/s (fixed, same as the login throttle) | **fail closed**: `503 temporarily_unavailable`, `Retry-After: 1` |
| `login_account` | submitted account (normalized e-mail digest) for login and bootstrap; user for password change | the same, charged after `login_address` | burst 6, 1 per 10 s (fixed) | fail closed |
| `redeem_address` | client address | node enrollment and certificate-recovery redeem | burst 10, 1/s (fixed) | fail closed |
| `ticket_issue` | user | `POST /v1/node-enrollments`, `POST /v1/nodes/{node}/certificate-recovery`, preview create, preview bootstrap tickets, desktop, terminal and file-transfer tickets | `request_limits.shared.ticket_issue`, default burst 60, 1/s | fail closed |
| `project_mutation` | user | machine create, start, wake, suspend, resume; snapshot create and restore; publication create and restore | `request_limits.shared.project_mutation`, default burst 30, 0.5/s | **fail open**: the request continues, still charged to the in-process `user` bucket |

Login, bootstrap and password change charge `login_address` and then
`login_account`; an account is charged only when its address admitted, exactly
like the in-process throttle. A refusal of a credential class is the login
throttle's `429 try_later` (identical for existing and unknown accounts, and
charged before any account lookup). A refusal of a per-user class is
`429 {"error":"rate_limited","scope":"user"}` with `Retry-After`. Per-user
classes are charged after authentication and the CSRF check, before the route
runs, so a refused request does no route work.

Why these policies: every fail-closed route needs the database anyway, so
refusing it when the limiter cannot answer loses nothing that would have
worked, and an attacker cannot make the shared budget disappear by stressing
the database. Project mutations are already authenticated and limited per
process; failing them open keeps interactive work going if only the limiter
table is unavailable. Every failure is logged as
`shared_request_limit class=<class> outcome=fail_open|fail_closed`.

Not shared, by design: the global ceilings (`anonymous_global`,
`authenticated_global`, `login_page_global`, the login and redeem global
ceilings and their reserves), the per-request `client`, `authenticated_client`,
`user` and `node` buckets, the known-address set and the preview gateway. They
bound per-process capacity (handler goroutines, Argon2 slots, the process's
pool and relay slots) and must never cost a database round trip per request.
The login page class stays database-free; a flood of it never reaches the
shared tier.

Bounded storage: table `request_limit_cells` holds one row per budget cell
(class, slot, theoretical arrival time). Address and account keys, which an
attacker chooses, are mapped into a fixed number of slots per class with a
keyed digest (HMAC-SHA256 with a per-installation secret created by the
migration in `request_limit_secret`): at most 65,536 rows each for
`login_address` and `login_account`, 16,384 for `redeem_address`, whatever the
flood. Two keys that share a slot share its budget, which can only refuse
earlier, never admit more; the secret keeps anyone from choosing a key that
lands in a given victim's slot. Per-user classes use a 63-bit digest (one row
per active user). Rows of full buckets are deleted in batches of 1,000 at most
once a minute per process; the sweep skips cells a request is charging
(`SKIP LOCKED`) and never waits for one, so it cannot deadlock with a login
charging an address and an account cell. No row stores an address, an e-mail
or a user id. The database clock is the only clock, so processes with skewed
clocks still share one budget exactly. A restart keeps every shared budget.

Account lockout: anyone who knows an account's e-mail address can keep its
`login_account` budget empty (one attempt every 10 s from any address), and
the account's password login and bootstrap answer `429 try_later` until the
attacker stops. This was already true of the in-process account bucket; the
shared budget makes one stream of attempts cover every process instead of one
per process. OIDC login does not charge `login_account` and keeps working, and
password change is keyed by the user, not by the e-mail address. A slot that
collides with a flooded account shares its lockout (about one account in
65,536 per flooded account).

The digest secret: `request_limit_secret` holds one 32-byte key, created by
the migration. It exists only in the database (and its backups), is never
logged or returned by an API, and protects only slot placement: anyone who can
read it can aim a flood at a chosen victim's slot, nothing more. Each process reads it once and
caches it. To rotate it, stop every control-plane process, run
`UPDATE request_limit_secret SET salt = decode(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'hex'); TRUNCATE request_limit_cells;`
and start them again; a process left running keeps the old key and charges
other cells than the rest (each budget is then granted once per key), and
truncating refills every shared budget once.

A shared rate must refill from empty within 366 days (`burst / per_second`);
a slower rate is rejected at startup because the charge's interval
arithmetic would leave PostgreSQL's range, making every charge of the class
fail (and the fail-open `project_mutation` class unlimited).

## Configuration

Both settings are optional top-level keys of the control-plane JSON
configuration. Unknown fields are rejected. Limits cannot be disabled, only
raised up to an integer `burst` of 1,000,000 and `per_second` of 1,000,000.

```json
{
  "request_limits": {
    "client":               {"burst": 120,  "per_second": 20},
    "authenticated_client": {"burst": 240,  "per_second": 80},
    "user":                 {"burst": 120,  "per_second": 40},
    "anonymous_global":     {"burst": 400,  "per_second": 200},
    "authenticated_global": {"burst": 2000, "per_second": 1000},
    "login_page_global":    {"burst": 400,  "per_second": 200},
    "node":                 {"burst": 200,  "per_second": 50},
    "node_relay_percent": 50,
    "preview": {
      "client":           {"burst": 200,  "per_second": 50},
      "session":          {"burst": 200,  "per_second": 50},
      "user":             {"burst": 400,  "per_second": 100},
      "anonymous_global": {"burst": 100,  "per_second": 50},
      "global":           {"burst": 1000, "per_second": 250}
    },
    "shared": {
      "ticket_issue":     {"burst": 60,   "per_second": 1},
      "project_mutation": {"burst": 30,   "per_second": 0.5}
    }
  },
  "trusted_proxies": ["10.20.0.0/24"]
}
```

The values shown for `request_limits` are the defaults. Each rate object is
optional, but an object you give must contain both fields. `node_relay_percent`
must be in 1..100. The `preview` limits are validated even when the preview
gateway is disabled. The `shared` limits apply to every process together and
must be the same in every process's configuration (each process charges with
its own configured rate). The credential shared budgets are fixed. The login page reserve, the OIDC reserve and the known
address set are fixed, not configurable. The `client` default was 60 before the
login page budget. Allow for the full dashboard with desktop modules
(70 requests) and concurrent users behind one address when tuning it.

`client` and `authenticated_client` key an IPv4 address or an IPv6 /64.
Each keyed set holds at most 16,384 addresses or users (4,096 nodes). A bucket is
forgotten only once it has refilled completely, so eviction never gives a drained
key extra requests. When a set is full of non-refilled buckets, new keys share
one overflow bucket of the same size until a sweep (at most every 250 ms) frees
space. During such a key flood a new address can be refused even though it sent
nothing before. A key that then gets its own bucket starts with the overflow
bucket's remaining tokens rather than a full bucket, so a client cannot regain
its budget by waiting for a sweep; new keys therefore see the flood's debt until
the overflow bucket refills (burst ÷ per_second, 6 s for the default `client`
rate). Limits are read once at start; restarting the control plane starts every
in-process bucket full. The [shared budgets](#shared-budgets) are not reset.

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

- Stream and relay fair shares are per process and per node relay connection
  ([above](#stream-and-relay-fair-shares)); there is no fairness across
  control-plane processes. The node-side project share and the terminal
  relay's project share have local tests only (no lab host, no real browser
  population).

- Preview gateway: a distributed forged-request flood refuses new previews
  (bootstrap) and sessions not recognized yet; `trusted_proxies` does not
  apply to the preview listener. No preview default has been tuned against a
  real preview application (a development server can load hundreds of modules;
  raise `preview.session` and `preview.user` if users see `scope:"session"`).
- The in-process limits and global ceilings are per control-plane process.
  Several processes behind a load balancer each apply them in full; only the
  [shared budgets](#shared-budgets) hold across processes and restarts. The
  shared budgets have been tested with several limiter instances and handlers
  on one PostgreSQL in containers, not with several installed control-plane
  processes behind a real load balancer.
- `project_mutation` fails open: while the limiter table is unavailable and
  the rest of the database works, each process grants its own in-process
  `user` budget for these routes.
- No limit has been tuned against a real browser population, a real proxy or a
  lab host. Raise `user` and `authenticated_client` if many tabs or users share
  one address and see `scope:"client"` or `scope:"user"` refusals.
- The login global ceiling and the Argon2 concurrency cap of 2 still refuse an
  unrecognized client during a distributed login flood. Password login and OIDC
  each have a reserve for known addresses only; a first login from a new
  address has none.
- The login, OIDC and login page reserves are per process
  ([Known addresses](#known-addresses)). With several control-plane processes
  and no client-address affinity, a returning user is admitted from them only by
  the process that recorded the address or started the flow, about 1 in N
  attempts during a flood.
- The login page and OIDC reserves protect known addresses only against an
  attacker without an account. Anyone who can sign in makes each address it
  signs in from known (bounded by the per-account and global login throttle),
  can then spend those addresses' reserve shares while flooding, and, once the
  known set is full, evicts the entries closest to expiry (the oldest
  legitimate logins) first. IPv6 makes many distinct /64 addresses cheap.
- A preview session shares its user's `preview.user` bucket with every other
  preview of that user. Preview application code runs with its own session
  cookie, so a hostile preview can spend up to its `preview.session` share of
  the user's budget; with the defaults one session can take half.
- A distributed flood of the login page itself still refuses a browser at an
  unknown address (a first visit, a new network). Assets stay `no-store`, so a
  returning browser reloads all of them; only known addresses have the reserve.
  Bandwidth of the login page class is bounded only by its request rate times
  the largest asset (the xterm and noVNC scripts).
- A session revoked outside this process (another control-plane process,
  `UnbindOIDC`, a disabled user, expiry) can still spend the user's request
  allowance on public routes for up to one minute after the last successful
  authentication here. Public traffic cannot extend the window. Failed
  authentication clears the hint. After a minute of inactivity, a valid
  session initially shares anonymous limits until it authenticates again.
