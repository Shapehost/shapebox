# M3 rerun 8: diagnosis of the terminal failure after the cold restart

19 November 2026. Source and local reproduction only; no lab02 access. This
diagnoses the `cold_restart` / `terminal_persistence` failure in
[rerun 8](m3-lab02-step3-rerun8-2026-11-19.md#diagnosis) (release `f0544afa`).

**Outcome: the cause is not established. The control plane is ruled out, and
the most likely path is identified.**

- The control plane's terminal path survives a cold stop/start. This covers
  records, gateway authority, relay routing, sequences, leases and renewal. A new
  integration test drives create → attach/resize/input → cold stop → start
  (generation 2, new guest agent epoch) → new shell → resize → input against
  PostgreSQL. It **passes on both `f0544afa` and integration `1782c1ed`**.
- **Most likely:** the connect-time resize did not get a node reply within the
  gateway's 8 s call bound. Two node-side costs share that bound, and both exist
  at `f0544afa`:
  1. The node relay waits on a lock for each request. It checks the node identity
     under the node agent's client lock (`c.mu`), and the 30 s heartbeat and the
     lifecycle work hold that lock. The heartbeat holds it across a full helper
     generation validation.
  2. The helper runs a fresh full-artifact generation validation on every PTY
     request. That is about 3 GiB hashed and about 1.4 s with a warm page cache,
     [as measured on the lab](m4-generation-measurement-2026-11-14.md#observed-counter-deltas).

  The failing attach came 23–50 s after the generation-2 `runtime_start`, while
  the new guest was still booting. The passing `initial` attach came about 75 s
  after its start. Contention then is the plausible extra cost. This is
  consistent with every observation, but no lab evidence shows it yet.
- **One latent defect is established and fixed here.** The relay's per-request
  identity check waited for `c.mu`. That coupled terminal availability to
  heartbeats and lifecycle work, against the relay's documented independence.
  The check is now lock-free, with a revert-sensitive test. This removes cost 1;
  cost 2 is unchanged and is a design question for review.
- **Diagnostic, read-only:** `scripts/lab/m3_lab02_qga/observe-terminal.sh`.
  The control plane never deletes terminal rows, so **rerun 8's generation-2
  terminal row is still in the lab02 database.** Its phase separates "refused
  before dispatch" from "dispatched, no valid reply". The payload also reads the
  helper's process-lifetime generation metrics, the node's heartbeat cadence and
  the ticket timestamps. It needs review and a pin before it is sent.
- **Recommendation:** send the payload once on the current install (it is cheap
  and reads retained rows). Then proceed to step-4 teardown and a fresh install
  from a release with #407/#410/#434/#440 plus this fix, rather than rerun 9 on
  `f0544afa` ([trade-offs](#recommendation-rerun-9-or-teardown-and-fresh-install)).

## What the failure itself constrains

- **The gateway closed the socket while the mutation was pending, without a
  reply.** In `terminal_controller.js` at `f0544afa`, "A mutation may have
  completed…" comes only from `disconnect()` on `ws.onclose` while
  `pendingMutation` is set. A typed guest refusal arrives as a `rejected` result,
  and an `unknown` result arrives as a frame. Both show a different message:
  "Terminal outcome is uncertain or access was denied". So no guest-level PTY
  rejection reached the browser. Examples are `lease_mismatch`, `sequence_gap`,
  `stale_epoch` and `not_found`. The gateway returned from `terminalAttached`
  with an error.
- **The first mutation is the resize.** The original open succeeded, so the
  status became `connected`. `TerminalUI.state()` then queues `resize` and pumps
  it before any read. The screen is empty: no read returned bytes, and the
  shell's `$ ` prompt was never fetched.
- **Timing.** The phase began about 02:16:13.6 (failure 02:16:40.433 minus
  26.8 s).
  - If the `Connected.` wait had failed, the New-shell click would be at about
    02:16:20.4. That is about 6.8 s after the phase start, for `lifecycle_closure`
    and the row selection, which should take 1–2 s.
  - A passing `Connected.` wait fits better: connected at about 02:16:16–18, then
    1–2 s of typing at 1 ms/key, then the 20 s marker wait. If so, the close can
    have come any time up to about 8 s after `connected`.
  - Either way, rerun 8's inference of a fast close within one frame is not
    required. The ticket's `consumed_at` (read by the payload) settles which wait
    failed.

## Every path from a passing open to a failing first mutation

"Silent" means the deployed gateway closes with no frame and no log. At
`f0544afa`, the gateway's `uncertain()` sets phase `uncertain` only when the
call had been dispatched to the broker. A node `unknown` reply returns as a
response with no PTY payload. The gateway treats it as an invalid response after
dispatch, so it also ends `uncertain`.

| # | Path | `f0544afa` | integration `1782c1ed` | Verdict and evidence |
| --- | --- | --- | --- | --- |
| 1 | Terminal row bound to the old generation or incarnation | New shell → `CreateTerminal` binds `execRuntime(current)` | same | **Ruled out.** In the reproduction, generation 2 binds its own incarnation; the payload's `identity_matches_incarnation` checks the lab row |
| 2 | Dashboard reuses the generation-1 terminal ID | `openTerminalPanel` disposes the panel when `generation` differs (`assets.go`); New shell → fresh random key | same | **Ruled out.** A generation-1 ticket after the restart is refused in the reproduction (non-201) |
| 3 | `RecordTerminalInput` generation/sequence check | Only for `input` with a `running` result; `ErrConflict` is ignored | same | **Ruled out for the resize.** It never runs for the first mutation |
| 4 | `AuthorizeTerminalRequest` identity, phase or attachment refusal | Silent, phase stays `open` | typed close | **Ruled out as a cold-restart effect** (reproduction). Remaining: transient `execRuntime` eligibility (node `Ready`, `runtime_current` = observation and heartbeat both under 2 min old, `reported_generation`, maintenance, policy, qualification). Not generation-specific; payload shows phase `open` |
| 5 | Maintenance ticker on a stale attachment | Silent | typed close | **Ruled out for staleness.** The new attachment renews through three ticks and one renewal in the reproduction (16 s idle). Transient refusals are as in 4 |
| 6 | Relay routed to the old runtime | Broker keyed by node ID; helper routes by start operation (`PersistentFleet.ptyOwner`) | same | **Ruled out.** The original open used the same route a moment earlier |
| 7 | Resize needs a guest PTY the new guest lacks | Discovery and open succeeded; the open spawned `/bin/sh -i`; resize is one `TIOCSWINSZ` | same | **Ruled out.** Any guest-level refusal is a typed `rejected` reply with a different dashboard message |
| 8 | Guest agent restarted between open and resize (new PTY epoch) | Host `ready` epoch check → `ErrProfileConflict` → node `unknown` → silent, `uncertain` | typed `node_unavailable` | Possible, **low**: it needs a restart inside a window of about 50 ms |
| 9 | Host single-slot activity fence busy (`execActive`, shared by exec, file and PTY) | `ErrBusy` → node `unknown` → silent, `uncertain` | same mapping, typed close | **Low.** No exec or file call was running: the CLI checks ended 02:16:13 and the browser file stage comes later |
| 10 | Host `Inspect` failure (VMM state, 2 MiB serial bound, cgroup verify) | → node `unknown` → silent | same | **Low.** A persistent failure would also break exec and the settlement stop, which succeeded at 02:17:37 |
| 11 | **The relay call exceeds the 8 s gateway bound** | Silent, `uncertain` | typed `node_unavailable` | **Most likely** (next section) |
| 12 | Helper generation probe refuses (preflight thresholds) | `servePTY` → 409 → node `unknown` → silent, `uncertain` | same | Possible, transient. The preflight refuses on `MemAvailable` below `min_memory_bytes` (1 GiB by default), clock not synchronized, reboot required or low disk. The payload's helper metrics count `error` outcomes |

### Path 11: one terminal request on the node

At `f0544afa` each relay request does the following before the guest sees it:

1. **It waits for `c.mu`.** `terminalRelaySession` calls `current()`, and
   `terminalRelayOnce` implemented that by locking `c.mu`. Holders include:
   - `Heartbeat`, every 30 s (`internal/nodeclient/client.go:489-535`). It holds
     `c.mu` with `defer` across the helper preflight observation, a full
     `generationProbe` and the CP POST;
   - `RuntimeCommand`, which holds it across the whole helper start (up to its
     140 s context; `runtime_start` took 45–59 s in rerun 8);
   - `ReceiveCommand` (up to 10 s), each `reconcileOwnedAssignment` (5 s budget)
     and every CP POST of the lifecycle tick.
2. **It runs a fresh generation validation in the helper.** `servePTY` calls
   `h.generation` and hashes every profile artifact in full, with no cache by
   design ([contract](../generation-measurement.md)). It also takes an installer
   preflight snapshot. Measured on the lab: a mean of 1.38 s per callback and
   about 3.07 GiB read, with a warm page cache (`observation` 77.27 s / 56 calls).
3. It runs host `ptyRoundTrip` (`Inspect`, guest `ready`, guest `pty`):
   milliseconds.

With a warm cache and an idle host, the worst case is about one heartbeat
validation plus one request validation, roughly 3 s. To exceed 8 s, the
validations must run several times slower. That happens with:

- **a cold page cache:** the template images are read from disk;
- **CPU contention:** SHA-256 over 3 GiB is CPU-bound;
- **an overlapping validation:** `max_active` was 2 in the M4 measurement.

The generation-2 attach came 23–50 s after `runtime_start`, while the new guest
was booting. Its vCPUs and its own disk reads then compete with the hashing and
the page cache. In `initial` the attach came about 75 s after its start. This
explanation is consistent with:

- the silent close and the record ending `uncertain`;
- the empty screen;
- no log line on the node, helper or CP: neither the lock wait nor the slow
  validation logs anything;
- the earlier success of the identical path, which depends on load, not on the
  generation.

It is **not shown by any lab evidence**. A passing `initial` also does not rule
it out. The dashboard keeps polling reads (every 100 ms) for the rest of the
phase, and a later silent close of the generation-1 shell would not fail any
check.

## Local reproduction

`internal/httpapi/terminal_cold_restart_integration_test.go`,
`TestTerminalGatewayColdRestartNewShellAcceptsMutations`, runs against PostgreSQL
16.15 on tmpfs (`golang:1.27.3`, `-p 1`). It uses a fake guest with the real
agent's epoch, lease and sequence rules. The steps:

1. **Generation 1:** create, ticket (discovery binds epoch A), attach, original
   open, resize sequence 1, input sequence 2, read. The shell stays attached.
2. **Cold stop:** the store's `Stop`, `AuthorizeStop`, stopped observation and
   `CompleteStop`. The maintenance ticker closes the generation-1 socket.
3. **Start:** generation 2 with a new start operation, a new running observation
   and a guest "reboot" (epoch B, no sessions).
4. A generation-1 terminal ticket is refused.
5. **Generation 2:** a new shell, then the dashboard's order: original open, then
   resize sequence 1 as the first mutation. After 16 s of idle time (three
   maintenance authorizations and one renewal), input sequence 2, then a read.
6. The test then runs the diagnostic payload's own SQL (below) on that database
   and checks the rows it reports.

| Revision | Result |
| --- | --- |
| `f0544afa` (deployed; detached worktree plus this test file only, without the payload step) | **PASS** (22.26 s) |
| integration `1782c1ed` plus this branch | **PASS** (22.17 s), together with every other `TestTerminal*` in `internal/httpapi` |

The fake node answers the broker directly. The node relay, helper, host runtime
and real guest (paths 8–12) are therefore outside this test, and no
fixing commit exists to find.

The reproduction also showed one inert quirk. After a generation change, the old
attachment is not cleared. `ReleaseTerminalAttachment` authorizes through the
current-runtime identity check, which now refuses, so the old row keeps
`attachment_id` until `attachment_expires_at`. Nothing on generation 2 reads it.
The test reports it and does not assert it, so a later cleanup is not blocked.

## The fix in this PR: the relay check no longer waits for `c.mu`

`internal/nodeclient`:

- `Client.nodeIdentity` (an `atomic.Pointer[string]`) mirrors `state.NodeID`. It
  is published under `c.mu` at every write: `Open` after loading or creating
  state, enrollment, and again where the relay reads its node.
- `terminalRelayCurrent(node)` reads that mirror. Enrollment is the only writer
  of `state.NodeID` after start-up, so the check sees the same changes the locked
  read did. `watchRelayIdentity` still cancels the connection on a change.
- Server-side protections are unchanged. The broker validates the node identity
  per call and every 5 s, and the helper verifies the grant's node, generation
  and session.

Tests (`golang:1.27.3`):

- `TestTerminalRelayDispatchDoesNotWaitForLifecycleLock`: a request is
  dispatched and answered while `c.mu` is held. After a published identity
  change, the next request stops the session with no dispatch.
  `TestExpectedNodeEnrollmentBinding` now also checks the publish sites: nothing
  before enrollment, the issued ID after.
- **Revert check:** with `terminalRelayCurrent` changed back to lock `c.mu`, the
  new test fails ("relay request waited for the lifecycle lock: … context
  deadline exceeded").
- `go test ./internal/nodeclient/` (whole package, no race detector): **ok**.
  `gofmt`, `go vet` (including `-tags integration ./internal/httpapi/`) and the
  `cmd/node-agent` build are clean.
- `go test -race ./internal/nodeclient/`: everything passes except
  `TestLifecyclePriorityRotatesPastTimedOutHead`. That test **fails identically
  on unmodified base** `1782c1ed` under `-race` (3 of 3 runs each). It is
  pre-existing and unrelated.

The fix is **not** proposed as the proven cause. It removes a demonstrated
stall from a candidate path and needs independent review. The per-request full
generation validation (cost 2) is unchanged. Bounding it for interactive
streams, for example by reusing a recent observation bound to the same runtime,
changes a deliberate security contract and is left for a separate decision.

## Read-only diagnostic: `observe-terminal.sh`

The payload is committed with tests. Its runbook pin and the helper test file's
pin are left as `<pinned at merge>`. The operator prepends three lines; for rerun 8:

```sh
MACHINE=aac5b946bdeb3406f10c5590e30fb93c
SINCE="2026-11-19 02:08:30"
UNTIL="2026-11-19 02:18:00"
```

It refuses (exit 2, nothing read) unless all of these hold: `MACHINE` is 32
lowercase hex; the window is 1..7200 s and in the past; exactly one `ac_m3_`
database exists. It then reads:

- **Database rows**, in one `READ ONLY` transaction as the `postgres` OS user
  (peer authentication, no password or URL), with `statement_timeout` 15 s and
  `lock_timeout` 1 s. The machine ID is passed as a psql variable, never spliced
  into the SQL. The rows are machine, incarnations, operations, terminal
  sessions, tickets, runtime observations in the window, and the node.
  - No token or ticket hash, request key, auth session, user, writer lease or
    terminal bytes are printed. IDs are cut to 8 characters.
- **Journals for the window**, with microsecond timestamps: the node (including
  "Heartbeat accepted", which observe-window filters out), CP/helper, PostgreSQL
  (unit and log file: ERROR/FATAL/PANIC/WARNING/STATEMENT lines only), and
  kernel lines about vsock, OOM, hung tasks or KVM.
- **The helper's generation metrics** (`GET /v1/linux-smoke/generation-metrics`,
  read as node UID 61002), plus `nproc`, memory and PSI.

How to read the result:

| Observation | Points to |
| --- | --- |
| Generation-2 terminal phase **`uncertain`** (revision 4) | Dispatched, no valid reply in time: paths 8–12 |
| Phase **`open`** (revision 3) and no live attachment | Refused before dispatch, or maintenance: paths 4–5 (transient eligibility) |
| `identity_matches_incarnation` false | An identity mismatch (path 1); not expected |
| Ticket `consumed_at` about 18–20 s before 02:16:40.4 | The `Connected.` wait (started at the click, before create and ticket) failed: a fast close |
| `consumed_at` about 21–24 s before | The marker wait failed: a close up to 8 s after connect |
| Helper `other` operation: `canceled`/`deadline` or `error` outcomes, any count in the 10–60 s bucket, or mean seconds per call well above 1.4 | Path 11 (slow validation) or path 12 (refusal) |
| "Heartbeat accepted" spacing well over 30 s near 02:16:15–02:16:40 | Long heartbeat `c.mu` holds (path 11, cost 1) |
| No observation rows near the attach for the running generation-2 operation | Check `runtime_current` freshness (path 4) |

Caveat: the helper metrics are aggregates since the helper started (PID 40035,
`NRestarts=0` since install), so they include earlier reruns. Counts of
non-success outcomes and of the 10–60 s bucket still discriminate; ordinary
calls fall in the 1–10 s bucket.

Tests:

- `scripts/lab/test_m3_lab02_operator_helpers.py` (`ObserveTerminal`) covers:
  - the refusals: missing, uppercase, short, long or quote-injected machine IDs,
    and missing, reversed, empty, over-long, future or non-UTC-format windows;
  - the single-database rule;
  - one `READ ONLY` transaction holding only `SET LOCAL`/`SELECT`;
  - the machine ID passed only as a variable, and no secret columns;
  - the window passed to journalctl as UTC;
  - the metrics read failing closed to one line.

  The whole file passes: **72 tests, OK** (`/usr/bin/python3` 3.9; the runbook
  pin-table test included).
- The Go reproduction runs the payload's exact SQL on the migrated schema. It
  checks the two terminal rows, the identity matches, the distinct epochs, phase
  and attachment, and the incarnations, tickets, observations, machine and node.
  - The metrics parsing was also checked against a synthetic response shaped
    like `serveGenerationMetrics`.

## Recommendation: rerun 9 or teardown and fresh install

**First, either way:** review and pin `observe-terminal.sh`, then send it once on
the current install. It is read-only and needs no machine. It answers "dispatched
or refused" and "which wait" for rerun 8 directly. A teardown would preserve the
rows only in its database dump.

| | Rerun 9 on the current install (`f0544afa`), with the payload after it | Step-4 teardown and fresh install from a release with #407/#410/#434/#440 and this fix |
| --- | --- | --- |
| What a failure would show | The same untyped close. Only the payload, sent afterwards, narrows it | A typed close reason in the dashboard and failure record (`node_unavailable` vs a named refusal), from #440 |
| Suspected path | Unchanged: the relay still waits for `c.mu`, and every PTY request still validates in full | The `c.mu` wait is gone. The per-request validation stays, so a remaining failure is narrower |
| Rotation slot | Still gated around certificate rotation | Gate removed |
| Cost and risk | No install. One slot, the Mac lid/DarkWake constraints, a spent `LOG_DIR`. A pass may be luck under a load-dependent cause | Teardown, release build and qualification, and a rootfs rebuild for #434. Changes several things at once, so a pass does not isolate which change mattered |
| Value | A repeatability datapoint only | Removes one candidate cause and makes the next failure self-describing |

**Recommended:** send the payload, then proceed to teardown and a fresh install
(with this fix if it passes review). Rerun 9 on `f0544afa` cannot change the node
path it most likely failed in, and its failure would again be silent.

- Rerun 9 first only if the team wants a repeatability datapoint before the
  install work. In that case, send the payload after it as well.
- Whichever is chosen, the next `cold_restart` attempt should leave more than
  about 60 s between `runtime_start` and the first terminal step. That removes
  the boot-time contention the leading hypothesis depends on. Treat that as a
  diagnostic control, not as acceptance.

## Review fixes

The independent review (PR #444) found no safety defect in the node-agent
change. Before merge it applied these fixes:

- **R1: a test of the relay connection's wiring.**
  `TestTerminalRelayDispatchDoesNotWaitForLifecycleLock` calls
  `terminalRelayCurrent` directly. Restoring only the old locked closure in
  `terminalRelayOnce` passed every test. The new
  `TestTerminalRelayConnectionServesWhileClientLockHeld` (`relay_handoff_test.go`)
  runs `RunTerminalRelay` against a TLS broker and completes a broker `Call` while
  `c.mu` is held. It fails under either revert.
- **R2: three fixes to `observe-terminal.sh`.**
  - `SINCE` and `UNTIL` must be zero-padded `YYYY-MM-DD HH:MM:SS`, as well as
    parse. `strptime` alone accepts unpadded fields and runs of whitespace, which
    break the PostgreSQL-log filter's fixed-width comparison.
  - The database section is bounded to 400 lines, then `rows_truncated=<n>`.
  - The single database must match `ac_m3_[0-9a-f]{12}`.

  Each fix has a helper test that fails on the unreviewed payload.

The review recorded these follow-ups without changing them here:

- **F1:** the per-request generation validation. Coalescing concurrent
  validations, so that a request joins only a validation that started after it
  arrived, keeps the property exactly. A cache keyed on inode, mtime and size does
  not.
- **F2:** the ≥ 60 s settle wait before the cold-restart terminal step. It needs
  a change to the pinned driver `persistent_user_workflow.py`, or to the adapter,
  and a new pin.
- **F3:** relay reconnect and `watchRelayIdentity` still take `c.mu`, but not
  per request.

## Changes in this PR

- `docs/reports/m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md` (this
  report).
- `internal/nodeclient/client.go`, `terminal_relay.go`: the lock-free relay
  identity check. Tests: `terminal_relay_test.go`, `expected_identity_test.go`.
- `internal/httpapi/terminal_cold_restart_integration_test.go`: the reproduction
  and the payload SQL check.
- `scripts/lab/m3_lab02_qga/observe-terminal.sh` (new, read-only, not sent), its
  README entry, `scripts/lab/test_m3_lab02_operator_helpers.py` (`ObserveTerminal`),
  and two runbook pin rows left as `<pinned at merge>`.

`docs/implementation-tracker.md` was not edited. Nothing contacted lab02, lab01
or any cloud resource.
