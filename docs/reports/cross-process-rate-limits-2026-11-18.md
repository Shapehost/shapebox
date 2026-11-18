# M7-03 cross-process request limits (2026-11-18)

Scope: source and local container tests only. No lab host, installed control
plane, load balancer or real proxy was used. This closes the "limits are per
process" part of [SEC-28](../security/findings-register.md#sec-28) for the
abuse budgets in source; SEC-28 stays `needs-lab-evidence` (untuned defaults,
per-process capacity ceilings, preview gateway, no multi-process lab run).

## Problem

The request limits of PR #388 (`60e6fb1d`) and PR #405 (`2ce07765`) live in
each process's memory. With N control-plane processes behind a load balancer an
attacker gets N times every budget (for example N × 10 password attempts per
address and N × 6 per account in the first burst), and every restart refills
them.

## Design

Second tier in PostgreSQL (`internal/sharedlimit`, migration
`0065_shared_request_limits.sql`), charged **after** the existing in-process
limiters admitted a request. The in-process tier is unchanged and stays first,
so floods it refuses never reach the database.

- **Cell = token bucket as a theoretical arrival time (GCRA).** One row per
  cell: `(class smallint, slot bigint, tat timestamptz)`, primary key
  `(class, slot)`. Admit iff `greatest(tat, now()) + T <= now() + burst·T`,
  then `tat += T` (`T` = 1/rate, rounded up to a microsecond). This is the same
  burst/rate semantics as the in-process buckets.
- **One round trip, no scan.** One statement charges up to four cells with
  chained data-modifying CTEs (`INSERT … ON CONFLICT (class, slot) DO UPDATE …
  WHERE <admit>`); cell i is charged only when cell i−1 admitted, like the
  in-process address-then-account order. `ON CONFLICT DO UPDATE` locks the row
  and re-evaluates the condition on its latest version, so concurrent
  processes serialize per cell and never overspend. The same statement returns
  the refusing cell's arrival time for `Retry-After`. 1 s timeout (pool wait
  included). The 32-byte digest key is read once per process.
- **Database clock only.** `now()` of the statement; process clock skew is
  irrelevant.
- **Bounded rows.** Keys an attacker chooses (addresses, submitted account
  identifiers) are mapped into a fixed slot count per class with
  HMAC-SHA256 under a per-installation secret (`request_limit_secret`, 32 bytes
  from two `gen_random_uuid()` created by the migration): at most 65,536 rows
  for `login_address`, 65,536 for `login_account`, 16,384 for
  `redeem_address`, whatever the flood. Keys sharing a slot share its budget
  (refuse earlier, never admit more); the secret prevents choosing an address
  or identifier that lands in a given victim's slot. Per-user classes use a
  63-bit digest (rows bounded by active users). No row stores an address,
  e-mail or user id.
- **Expiry sweep.** A row whose `tat` is past is a full bucket; deleting it
  changes nothing. Each process deletes at most 1,000 such rows at most once a
  minute in the background, re-checking `tat` on the row it deletes so a cell
  another process just advanced is never removed. The sweep may scan (bounded
  by the row cap); the request path never does. No `tat` index, so updates can
  stay heap-only (`fillfactor 80`).

### Classes and policy

| Class | Key | Routes | Budget | DB failure |
| --- | --- | --- | --- | --- |
| `login_address` | client address | login, bootstrap, password change, OIDC start, OIDC callback | 10, 1/s (fixed = in-process) | fail closed (503) |
| `login_account` | normalized account digest; user for password change | login, bootstrap, password change | 6, 0.1/s (fixed) | fail closed |
| `redeem_address` | client address | node enrollment / certificate-recovery redeem | 10, 1/s (fixed) | fail closed |
| `ticket_issue` | user | node enrollment and certificate-recovery issue, preview create, preview bootstrap / desktop / terminal / file-transfer tickets | `request_limits.shared.ticket_issue`, 60, 1/s | fail closed |
| `project_mutation` | user | machine create/start/wake/suspend/resume, snapshot create/restore, publication create/restore | `request_limits.shared.project_mutation`, 30, 0.5/s | **fail open** |

Credential refusals reuse the login throttle's `429 try_later` (charged before
any account lookup, identical for existing and unknown accounts). Per-user
refusals are `429 {"error":"rate_limited","scope":"user"}` with `Retry-After`,
charged after authentication and CSRF, before the route runs. Fail closed is
free for routes that need the database anyway; `project_mutation` fails open
because it is already authenticated and limited per process, so a broken
limiter table alone does not stop interactive work. Every failure logs
`shared_request_limit class=… outcome=fail_open|fail_closed`.

Not shared, by design: global ceilings and reserves, per-request buckets,
node buckets, the known-address set and the preview gateway. They protect
per-process capacity and must not cost a round trip per request. The login page
class stays database-free (asserted: zero shared calls, zero connections).

## Tests

Environment: `golang:1.27.3` and one `postgres:16.15` on tmpfs in the shared
Colima VM, source streamed with `git ls-files | tar`, `GOFLAGS=-p=1`.

New tests (all pass with `-race`):

| Test | Proves |
| --- | --- |
| `TestSharedBudgetAcrossProcessesAndRestart` (sharedlimit, PG) | Two limiters on two pools admit 5 of a burst of 5 alternating, 5 of 64 concurrent; a third (restarted) limiter is refused with Retry-After ≈ 1000 s |
| `TestSharedBudgetRefillsAtRate` (PG) | Refill on the database clock |
| `TestOrderedChargesSpendOnlyAdmittedCells` (PG) | Later cell charged only after earlier admitted; refused cell not advanced |
| `TestAddressFloodRowsBoundedBySlots` (PG) | 2,000 addresses → ≤ 64 rows for a 64-slot class; cells hold only class/slot/tat |
| `TestSweepDeletesOnlyFullBuckets` (PG) | Batches of 1,000; live cell kept |
| `TestOutageReturnsUnavailableWithinTimeout` (PG) | Locked cell, missing table and closed pool → `ErrUnavailable` within the 1 s timeout; recovery |
| `TestAdmitPlanUsesPrimaryKeyAtScale` (PG) | 100,000 analyzed rows: plan uses `request_limit_cells_pkey`, no `Seq Scan`; latency logged below |
| `TestSlotIsKeyedBySecret`, `TestStatementShape`, `TestAdmitRejectsInvalidChargesWithoutDatabase` | Slot mapping, statement shape, input validation |
| `TestSharedLoginBudgetAcrossControlPlaneProcesses` (httpapi, PG) | Two Handlers on two pools: attempt 11 from one address and attempt 7 on one account are `429` although each process spent only half its in-process budget; a restarted Handler stays refused; another account still logs in |
| `TestSharedUserBudgetsAcrossControlPlaneProcesses` (httpapi, PG) | Same for `project_mutation` and `ticket_issue`, typed 429 + Retry-After; restart keeps the budget; another user unaffected |
| `TestSharedLimitOutagePolicyPerClass` (httpapi, PG) | Limiter table renamed: login, password change and ticket issuance 503; project mutation proceeds; login page served with zero shared calls; recovery |
| `TestSharedCredentialClassFailsClosedWithoutDatabase` (httpapi) | No database: login 503 after one shared attempt, authentication never reached |
| `TestSharedUserClassificationMatchesAuthzMatrix` (httpapi) | Every authorization-matrix route is in exactly its documented class |
| `TestSharedClassesBoundedAndPolicy` (httpapi) | Credential classes equal the in-process throttle; slot bounds; only `project_mutation` fails open |
| `TestSharedLimitsDefaultOverrideAndValidate` (config) | Defaults, override, validation, unknown fields |

Changed tests: `TestLoginPageAssetsCoverTheWholePageWithoutDatabase` also
asserts zero shared calls; the authorization-matrix and oversized-body
fixtures' persistent-state digest skips `request_limit_cells` (request
accounting, charged before route authorization exactly like the in-process
buckets); the reboot-fence exemption list classifies the two new tables.

**Revert sensitivity.** With `admitShared` short-circuited to `return true`
(container copy only), `TestSharedLoginBudgetAcrossControlPlaneProcesses`
(`address attempt 10: 401, want 429`),
`TestSharedUserBudgetsAcrossControlPlaneProcesses` and
`TestSharedLimitOutagePolicyPerClass` fail; with `Limiter.admit` always
admitting, `TestSharedBudgetAcrossProcessesAndRestart` fails
(`two processes admitted 10 of a burst of 5`).

## Results

| Run (`-race`, `-tags integration`, `-count=1`, `-p 1`) | Result |
| --- | --- |
| `./internal/httpapi` (whole package, including the authorization matrix, oversized bodies, login throttle, request-limit load harness) | ok, 117 s |
| `./internal/sharedlimit` | ok, 4.5 s |
| `./internal/auth`, `./internal/config`, `./migrations` (including the reboot-fence table classification) | ok |
| Unit: `go test ./...` without tags | all ok except `internal/hostruntime` (not touched; it needs root-owned namespaces, xattrs and cgroups the container lacks: `operation not supported`) |
| Unit `-race`: `httpapi`, `sharedlimit`, `config`, `previewgateway` | ok |

`TestAdmitPlanUsesPrimaryKeyAtScale` (100,000 analyzed rows, two charges per
call, 400 calls, `-race`, containerized PostgreSQL on the same VM): p50
0.28 ms, p99 1.1 ms, max 2.1 ms. These are single-host container numbers, not a
capacity claim.

The first full integration attempt failed because the disposable PostgreSQL
container ran out of tmpfs and memory (OOM-killed, unrelated to the change).
That run also showed two real fixture issues, which are fixed above: the
authorization matrix and oversized-body tests counted `request_limit_cells`
writes as persistent state changed by refused requests. The rerun on a
recreated database (minimal WAL) is the one reported here.

Migration number: 0065 was the next free number. No `migrations/006[5-9]*`
file existed on any `origin` branch when this was checked before pushing.

## Remaining

- No installed multi-process run behind a real load balancer; no lab load test.
- Defaults (`ticket_issue` 60/1 s, `project_mutation` 30/0.5 s) are planning
  values; the credential budgets equal the in-process ones.
- Global ceilings, per-request buckets, the known-address set and the preview
  gateway stay per process (documented as by design).
- `project_mutation` fails open to the per-process limit while the limiter
  table is unavailable.
- Slot aggregation: an address or account sharing a slot with a flooded one
  is refused earlier. With the in-process global login ceiling in front
  (10/s per process) a flood adds about 10·N/65,536 charges per slot per
  second.

## Independent review (2026-11-18)

Adversarial review of `ed5b261d`; fixes on the PR branch, each with a
revert-sensitive test (reverted in a container copy only, each test fails).

| Defect | Fix | Test (failure when reverted) |
| --- | --- | --- |
| The sweep waited for row locks. A login charge holding its address cell and waiting for an account cell the sweep had already deleted deadlocks with a sweep waiting for that address cell (reproduced in PostgreSQL 16.15 with the original query: `deadlock detected`); PostgreSQL aborts one side, so a login can be refused 503. | Sweep selects its batch `FOR UPDATE SKIP LOCKED`: it never waits and `tat` is re-checked on the latest row version. | `TestSweepSkipsCellsHeldByCharges` (`context deadline exceeded` after 2 s) |
| A configured shared rate refilling slower than about 292,000 years (for example `per_second` 1e-13) passed validation, but the charge statement's interval arithmetic overflows (`interval out of range`), so every charge failed: `ticket_issue` refused everything with 503 and the fail-open `project_mutation` was silently not shared. | `sharedlimit.ValidRate`: burst / per_second at most 366 days (`MaxRefill`), enforced by `config.SharedLimits.Validate` and by `Admit`. | `TestSharedLimitsDefaultOverrideAndValidate` (`accepted`), `TestAdmitRejectsInvalidChargesWithoutDatabase`, `TestValidRateBoundsRefill`; `TestSlowestValidRateFitsTheDatabase` proves the edge fits PostgreSQL on the insert and conflict paths |
| `Admit` accepted the same class twice in one statement; two data-modifying CTEs on one row (two keys sharing a slot) have undefined order in PostgreSQL. No caller does this today. | Rejected before any database work. | `TestAdmitRejectsInvalidChargesWithoutDatabase` |
| The relaxed authorization-matrix and oversized-body digest had no test of its own. | — | `TestAuthzDigestIgnoresOnlyLimiterCells`: the digest covers every base table except `request_limit_cells`; a refused foreign mutation charges exactly one cell and leaves the digest unchanged; changes to `request_limit_secret` and `auth_users` are still detected (fails if the skip is widened or removed) |

Checked and found sound: the per-user classifier is strict (no empty
segments, exact lengths) and every dispatcher of a classified route needs the
same canonical shape (a dispatcher that accepts an empty project or machine
id only reaches an authorization lookup that refuses it); the shared check
follows authentication, the per-process `user` bucket and CSRF, so revoked
sessions never charge and `project_mutation` failing open still leaves the
per-process limit; account keys use the authentication service's own
normalization (trim and `strings.ToLower`, also on the lookup side), and the
password-change key (`user:<id>`) cannot collide with a login key
(`email:<digest>`); client addresses come only from the trusted-proxy
forwarding layer; the charge statement only advances a cell it admits, cell
i only after cell i−1, credential charges always lock class 1 before class 2,
and an older transaction `now()` after a lock wait only refuses earlier;
migration 0065 is still the next free number on every `origin` branch and
both tables are classified in the reboot-fence coverage list.

Documented (operator guide): account lockout by a known e-mail address
(already true per process, now cluster-wide; OIDC and password change
unaffected), secret storage and rotation (all processes stopped, cells
truncated), the refill bound, and the non-waiting sweep.
