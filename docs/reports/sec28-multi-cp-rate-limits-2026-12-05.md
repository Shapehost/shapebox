# SEC-28: request limits with several control-plane processes on one PostgreSQL (5 December 2026)

Container evidence for [SEC-28](../security/findings-register.md#sec-28) (triage
[item 8](register-triage-2026-12-04.md#8-sec-28-shared-budgets-under-several-cp-processes-b-medium-m)).
The question is whether the request limits hold once across several control-plane
processes that share one database, or whether each process grants them separately,
and whether spreading requests across processes gets around any limit.

Scope: unprivileged containers on the lab host only. No lab01, no lab02, no
installed host, no real load balancer, no preview gateway. The installer still
writes one control-plane unit. No reviewed layout runs two control-plane
processes on one database ([lab load test, what is missing](../runbooks/lab-load-test.md#what-is-missing)),
so this report does not support such a layout. It measures the limiter
behaviour the [operator guide](../operator/request-limits.md#shared-budgets)
documents for one.

## Result

| Question | Answer |
| --- | --- |
| Do the shared budgets (`login_address`, `login_account`, `redeem_address`, `ticket_issue`, `project_mutation`) hold across processes? | **Yes, exactly.** With 3 processes behind a round-robin proxy, each admitted one budget in total (10, 6, 10, 60 and 30), never 3×. The admissions were spread over all three backends |
| Do they survive a process restart? | **Yes.** After a restart, the restarted process refused every probe of a drained cell (0 of 3, 0 of 10, 0 of 30). A fresh per-process budget alone would have admitted them |
| Is an account lockout cluster-wide? | **Yes, as documented.** Once the account cell was drained, the right password from a fresh address was refused (`429 try_later`) on every backend |
| Are the per-process tiers per process? | **Yes, as documented.** `client`, `anonymous_global`, `user`, `node`, the login global ceiling and the redeem global ceiling each admitted N × (burst + rate × t) to within one request: N = 3 × one budget |
| Can a limit be bypassed by spreading across processes? | Only the per-process tiers, which the documentation says are per process: an attacker gets N times them. No shared budget can be bypassed |
| Does the documented behaviour match? | Yes, for every measured class. Two consequences were not stated or are not detected: the known-user login reserves work only on the process that recorded the user ([SEC-87](../security/findings-register.md#sec-87)), and a process with a different `request_limits.shared` silently charges the shared cell at its own rate ([SEC-88](../security/findings-register.md#sec-88)) |

## Environment

- Base: `origin/codex/network-retention-integration` at `33c46474` (PR #938 merged).
  The probe commits on this branch only add `scripts/lab/sec28-multi-cp-probe`.
  The control-plane binary was built in the run from the same tree, so it is
  the base's control plane.
- Runner: `labci-run.sh` on the lab host (one `golang:1.27.3` container with 4 CPUs
  and 4 GiB, `nproc` 32), with `LABCI_PG=1`: one `postgres:16.16-trixie`
  (server 16.16) on tmpfs in the run's own Docker network. Runs `sec28-probe2`
  and `sec28-probe3`. Both exited with `PROBE_RC=0`, `gofmt -d` was empty and
  `go vet` passed (`VET_RC=0`) on the final commit. `sec28-probe1` refused
  every proxied request with `400 untrusted_forwarding` and measured nothing:
  the probe's proxy connected from 127.0.0.1, outside `trusted_proxies`, which
  is the forwarding guard working. Fixed in the probe.
- Topology (all in the one test container):
  - 3 control-plane processes on `127.0.0.1:8441-8443`, each with the same
    configuration: TLS, node CA, default `request_limits` and
    `trusted_proxies: ["127.0.0.2/32"]`. They have the same external origin and
    database. The first process ran the migrations.
  - A Go `httputil.ReverseProxy` on `127.0.0.2:9443`, round-robin. It terminates
    TLS, re-encrypts to the backends, connects from 127.0.0.2 and appends the
    peer it saw to `X-Forwarded-For`. A test header can pin a request to one
    backend.
  - Clients bind distinct source addresses in `127.64.0.0/10`, so every
    simulated client address is a real TCP peer of the proxy.
  - Node mTLS goes to each backend directly, because a TLS-terminating proxy
    cannot carry the node certificate.
- Setup through the API: bootstrap admin and project, one ordinary account, two
  "known" accounts, and one enrolled node (enrollment ticket, redeem, client
  certificate). The probe never prints a password, cookie, CSRF token or ticket
  token.
- Raw results: [`result-sec28-probe2.json`](evidence/sec28-multi-cp-rate-limits/result-sec28-probe2.json)
  and [`result-sec28-probe3.json`](evidence/sec28-multi-cp-rate-limits/result-sec28-probe3.json)
  (per backend counts, status codes, `Retry-After` values, latency quantiles).
  Control-plane logs had only the startup line, so no `shared_request_limit`
  failure was logged.

How each result was classified: a `429` with the class's own refusal body
(`try_later` for credential classes, `rate_limited` with its scope for the rest)
counts as refused. Anything else the route answered counts as admitted, because the
limiter let it through. Requests were chosen so the route fails cheaply after the
charge. Examples: an unknown account (`401`), an unknown redeem token (`403`), a
machine create with an empty body (`400`), and a malformed node command body
(`400`). Bounds: shared = burst + rate × elapsed; per process = N × that.

## Shared budgets (PostgreSQL)

Numbers are from run `sec28-probe3`. Run `sec28-probe2` gave the same admitted
and refused totals for every shared row. The per-backend split differs by at
most one request.

| # | Class (burst, rate) | Load | Admitted / sent | Per backend admitted | Bound if shared / per process | Refused latency p50 / p99 (ms) |
| --- | --- | --- | ---: | --- | --- | --- |
| S1 | `login_address` (10, 1/s) | one address, 30 sequential logins with distinct unknown accounts | **10** / 30 | 4 · 3 · 3 | 10 / 31 | 0.26 / 0.74 |
| S2 | `login_account` (6, 0.1/s) | one existing account, 30 wrong-password logins, each from a new address | **6** / 30 | 2 · 2 · 2 | 6 / 18 | 0.77 / 10.3 |
| S2b | `login_account` | right password, fresh address, pinned to each backend after S2 | **0** / 3 | 0 · 0 · 0 | 0 | 0.63 / 0.64 |
| S4 | `redeem_address` (10, 1/s) | one address, 30 redeems with unknown tokens | **10** / 30 | 4 · 3 · 3 | 10 / 30 | 0.22 / 0.30 |
| S5 | `ticket_issue` (60, 1/s) | one admin, 150 enrollment tickets, 6 concurrent, 3 addresses | **60** / 150 | 21 · 20 · 19 | 60 / 180 | 0.34 / 4.6 |
| S6 | `project_mutation` (30, 0.5/s) | one admin, 90 machine creates, 6 concurrent | **30** / 90 | 10 · 10 · 10 | 30 / 90 | 0.35 / 0.69 |
| S3a | `login_account` after restart | backend 2 restarted; 3 attempts on the S2 account pinned to it | **0** / 3 | — | 0 (fresh in-process budget: 6) | 1.0 / 2.4 |
| S3b | `project_mutation` after restart | 10 creates pinned to restarted backend 2 | **0** / 10 | — | 0 (fresh: 10) | 0.85 / 1.3 |
| S3c | `ticket_issue` after restart | 30 tickets pinned to restarted backend 2 | **0** / 30 | — | ≤ 1 (fresh: 30) | 0.76 / 1.0 |

Refusals carried `Retry-After: 2` (credential classes; the login throttle's
response) or `1` (per-user classes). In S6 one refusal said `1` and 59 said `2`,
the rounding of 1 / 0.5 s.

Admitted latency for tuning: login attempts that reached Argon2 had p50 13–26 ms
and p99 28 ms. Ticket issues had p50 1.9 ms and p99 9.2 ms. The shared charge adds
less than 1 ms at p50 to a refused request. A refusal from the shared tier
(S2, S4, S5, S6) cost no more than one from the in-process tier (P1), apart from
the database round trip.

After the run `request_limit_cells` held only the cells still not refilled
(probe3: two `login_account` cells and one `ticket_issue` cell). No row stores an
address, account or user.

## Per-process tiers (documented as per process)

| # | Bucket (burst, rate) | Load | Admitted / sent | Per backend admitted | Bound: one budget / N budgets |
| --- | --- | --- | ---: | --- | --- |
| P1 | `client` (120, 20/s) | one address, 900 cookieless `GET /v1/projects`, 8 concurrent | 360 / 900 | 120 · 120 · 120 | 120 / 361 |
| P2 | `anonymous_global` (400, 200/s) | 40 addresses, 6000 cookieless requests, 48 concurrent | 1347 / 6000 | 449 · 449 · 449 | 453 / 1358 |
| P3 | login global ceiling (60, 10/s) | each attempt a new address and unknown account; 2 in flight per backend for 4 s | 297 / 11092 | 99 · 99 · 99 | 100 / 300 |
| P6 | redeem global ceiling (20, 2/s) | 240 redeems, each from a new address | 60 / 240 | 20 · 20 · 20 | 20 / 60 |
| P4 | `user` (120, 40/s) | one session, 1200 `GET /v1/session`, 4 addresses | 363 / 1200 | 121 · 121 · 121 | 121 / 364 |
| P5 | `node` (200, 50/s) | one node certificate, 2400 mTLS node commands, direct round-robin | 603 / 2400 | 201 · 201 · 201 | 201 / 604 |

Every per-process tier gives one client N times the budget, as
[documented](../operator/request-limits.md#shared-budgets). P3 matters most. A
distributed attacker gets N × the login global ceiling of Argon2 derivations,
which is safe only because each process has its own Argon2 slots (2): the
ceiling protects per-process capacity, not an abuse budget. Login attempts per
address and per account are still bounded once by the shared tier (S1, S2).

Latency under flood (P2, 48 concurrent through one proxy on 4 CPUs): admitted
p50 1.6 ms, p99 39 ms. Refused p50 1.0 ms, p99 21 ms. In P3, admitted logins had
p50 21 ms and p99 67 ms while about 2,800 refused attempts per second
were served. These are numbers from one container on one host. They are not a
capacity claim and do not tune the defaults (below).

## Spreading across processes: what is not shared

### P7: the known-user login reserves work only on the process that recorded the user

Two accounts each completed one password login from their own address, pinned to
one backend (user 1 on backend 1, user 2 on backend 2). Then every backend's
login global ceiling was flooded (2 in flight per backend; 9,202 flood attempts).
Each user tried the right password from the same address on every backend:

| User (recorded on) | Backend 1 | Backend 2 | Backend 3 |
| --- | --- | --- | --- |
| user 1 (backend 1) | **200** | 429 `try_later` | 429 `try_later` |
| user 2 (backend 2) | 429 `try_later` | **200** | 429 `try_later` |

The reserve admitted each user only on the process that recorded the pair.
Behind a non-sticky balancer, a returning user on a known address during a login
flood gets in on 1 in N attempts instead of every attempt. The guide stated that
the known-address set is per process (`docs/operator/request-limits.md:53`), but
not this consequence (now added, see below). The same per-process state, read from the code but not
measured here (no IdP in the container), drives two more reserves:

- The OIDC callback reserve admits only a flow "this process started"
  (`docs/operator/request-limits.md:96`, `internal/httpapi/throttle.go:348`).
  During a flood, a callback that lands on another process is refused.
- The OIDC start and login page reserves use the known-address set of the
  process that saw the login (`internal/httpapi/login_page_limits.go:90`).

Filed as [SEC-87](../security/findings-register.md#sec-87).

### S8: a process with a different `request_limits.shared` silently diverges

Backend 3 was restarted with `request_limits.shared.ticket_issue` burst 600. The
others kept the default 60. The admin's ticket cell was drained through
backend 1, then 100 tickets were pinned to each backend:

| Pinned to | Configured burst | Admitted / sent |
| --- | --- | ---: |
| backend 1 | 60 | 0 / 100 |
| backend 3 | 600 | **100 / 100** |

Each process charges the shared cell with its own configured rate
(`internal/httpapi/shared_limits.go:71-72`), so the process with the larger burst
keeps admitting against a cell the others treat as empty. The guide says the
settings "must be the same in every process's configuration"
(`docs/operator/request-limits.md:442`), so this is documented behaviour.
Nothing detects a mismatch: no startup check, log line or metric. A rolling
configuration change or one stale host is enough to cause it. Filed as
[SEC-88](../security/findings-register.md#sec-88).

## Proposed fixes

- **Decision-free, documentation only (SEC-87), done in the same PR:**
  "Known addresses", "OIDC during a login flood" and "Not covered" in
  `docs/operator/request-limits.md` now say that, with several processes, the
  password login, OIDC start, OIDC callback and login page reserves help a known
  user only on the process that recorded the address or started the flow, and
  that a balancer without client-address affinity admits such a user on about
  1 in N attempts during a flood (`docs/operator/request-limits.md:56-62`).
- **Needs a decision (SEC-87):** either require client-address affinity in any
  future multi-process layout, or move the known-address and pending-flow sets
  into PostgreSQL. The second option costs a database read on the flood path that
  the in-process reserve was built to avoid.
- **Needs a decision (SEC-88):** have each process record its shared rates in a
  database table at startup, and on a mismatch either refuse to start or log and
  export a metric. The behaviour during a rolling change is the owner's call.
  Until then the operator requirement stays a documented requirement.

## What stays open for SEC-28

- No installed run with several control-plane processes, and no real proxy
  (HAProxy or nginx) or load balancer. No reviewed multi-process layout exists
  (LW3).
- Defaults are untuned. This run used one 4-CPU container with loopback clients
  and no browser population. The latencies above are a baseline, not a tuning
  basis.
- Preview gateway limits stay per process and untested against a real preview
  application. The preview rate-limit choice stays with the owner.
- OIDC reserves across processes are read from the code, not measured (no IdP).
- `project_mutation` failing open under a broken limiter table was not
  re-measured here (it has a PostgreSQL test, `TestSharedLimitOutagePolicyPerClass`).

## Reproduce

From a detached worktree at the commit under test:

```sh
LABCI_PG=1 labci-run.sh sec28-probeN 'mkdir -p /tmp/bin && go build -o /tmp/bin/control-plane ./cmd/control-plane && go build -o /tmp/bin/probe ./scripts/lab/sec28-multi-cp-probe && /tmp/bin/probe -bin /tmp/bin/control-plane -work /tmp/sec28 -out /tmp/sec28/result.json; echo PROBE_RC=$?; cat /tmp/sec28/result.json'
```

`-n` sets the process count (default 3). `-only` runs a comma-separated subset of
scenarios (`login_address`, `login_account`, `redeem_address`, `ticket_issue`,
`project_mutation`, `restart`, `client`, `anonymous_global`, `login_global`,
`redeem_global`, `user`, `node`, `login_reserve`, `mismatch`). The restart
scenario uses the cells drained by the earlier shared scenarios, so run it with
them. The probe exits 1 if a shared class admits more than one budget, if the P7
reserve pattern is not the expected one, or if any request got a transport
error or a proxy `502` (such a scenario is inconclusive). None of the recorded
runs had a transport error or `502`.
