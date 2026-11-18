# Node relay continuity across certificate rotation

18 November 2026. Local source change only. No lab host was touched.

This fixes the product cause of the [M3 step 3 rerun 3](m3-lab02-step3-rerun3-2026-11-18.md)
failure (PR #402). The node rotated its client certificate at 09:29:58 while a
browser download's `prepare` waited on the file-stream relay. The control plane
held the request for its full 15 s deadline and then answered `503
file_stream_unavailable`. Nothing retried.

## Root cause in code

There were three separate defects.

1. **The node broke before it made.** Each relay (`internal/nodeclient/*_relay.go`)
   checked its certificate once a second. When the certificate changed it cancelled
   the connection along with every in-flight request and stream, waited 1 s, and
   redialed. `Rotate` (`internal/nodeclient/rotation.go`) also acknowledged at once,
   and that retires the old certificate at the control plane.
2. **The control plane dropped the replaced connection and then forgot its waiters.**
   On registration, each broker (`internal/{filestream,desktop,preview}relay/broker.go`)
   cancelled the node's previous connection. When a connection ended, `ServeNode`
   returned without failing the calls still waiting on it. A waiting `Call` therefore
   blocked until its own 30 s bound, or until the 15 s HTTP request deadline. The
   terminal broker did fail its waiters, but always with `ErrUnknown`, even for a
   read-only discovery.
3. **No client retried.** The dashboard, `vmctl` and the user client each sent
   `prepare` and tickets once.

## Fixes

### Make-before-break on the node

The new file `internal/nodeclient/relay_handoff.go` adds a relay supervisor that all
four relays now use: terminal, desktop, file stream and preview.

- A certificate change no longer cancels the connection. The connection keeps
  serving and asks the supervisor for a successor, which is dialed with the new
  certificate.
- Once the successor connects, the old connection drains. It closes after it has
  had no in-flight request and no active stream for 1 s. The hard limit is 2 min.
- A change of node identity still cancels at once.
- A drain is not reported as a relay failure. The "reconnecting without replay"
  log line now fires only when the current connection fails.

### Acknowledgement waits for the handoff

`Rotate` is now three steps:

1. install;
2. wait for the handoff;
3. acknowledge.

Each call waits at most 10 s for the handoff without holding the client lock. If
the handoff is not done, it returns `nil` with the rotation still pending.
`RotationDue` stays true, so a later heartbeat-loop iteration acknowledges. After
2 min it acknowledges regardless.

The control plane's overlap window is unchanged: `overlap_until = LEAST(not_after,
now + 5 min)`, ended by the acknowledgement. The 2 min bound and the control
plane's 3 min drain bound both stay inside it. When no relay is running, as with
the `node-agent rotate` command, `Rotate` behaves as before.

### Draining and fail-fast at the control plane

The terminal, desktop, file-stream and preview brokers now share these rules:

- **Registration.** A new connection becomes current at once. The replaced
  connection moves to a draining set: at most 2 per node, held for at most 3 min
  (`noderelay.DrainBound`). It keeps delivering responses for requests it already
  carries.
- **Stream follow-ups.** Renew, close and file-stream operation requests for an
  open stream go to the connection that opened it. That connection is recorded on a
  successful `Open`.
- **Connection end.** When a connection ends, it closes a `done` channel. Every
  waiter fails at once with `noderelay.ErrReconnecting`.
- **The terminal broker types its failures.** Discovery, which is a read, gets
  `ErrReconnecting`. A dispatched PTY request keeps `ErrUnknown`, and an unsent PTY
  request keeps `ErrUnavailable`. The terminal's "uncertain" semantics are unchanged.
- **Reconnect window.** For 10 s after a node's current connection ends with no
  replacement, or while only draining connections remain, calls get
  `ErrReconnecting` instead of "no connection". A client that retries after
  `Retry-After` therefore sees either the redialed connection or the same typed
  answer, never a terminal `file_stream_unavailable`.

### Certificate refusal is unchanged

Revoked and expired certificates are still refused. The new connections pass the
unchanged `refusedNode` snapshot and `ValidateTerminalNode` (`LockIdentity`).
Every connection, including a draining one, keeps its 5 s identity check. A
draining connection therefore closes within about 5 s of any of these:

- the acknowledgement (the old certificate becomes `retired`);
- revocation;
- the end of the overlap.

### The typed HTTP answer

The answer is `503 {"error":"node_relay_reconnecting"}` with `Retry-After: 1`
(`noderelay.WriteReconnecting`). It is used only where repeating the request is
safe:

- file-transfer `prepare`, which covers discovery, lookup and the prepare control
  step;
- the desktop and terminal ticket discovery;
- preview discovery.

`commit` and `release` keep the existing `409 conflict`. Callers inspect status
before they retry those.

### Idempotent retries in clients

Every client retries only `503 node_relay_reconnecting`, at most twice, with
backoff from `Retry-After` (1 s, then 2 s).

- **Dashboard file transfers** (`file_stream_controller.js`): status `GET`,
  `prepare` and stream tickets are retried. Admission (`POST`), `commit` and
  `release` never are. A cancel during the backoff stops the retry. The UI shows a
  busy "reconnecting" phase.
- **Dashboard terminal and desktop** (`terminal_controller.js`, `desktop_ui.js`):
  the ticket request is retried. The attach WebSocket is still never reopened
  automatically, so the existing explicit-reconnect rules for terminal mutations
  still hold.
- **Dashboard `api()`**: now exposes `error.retryAfter`.
- **`vmctl` and the user client** (`internal/userclient/file_stream.go`): status,
  `prepare` and stream tickets are retried. `commit`, `release` and admission are
  not.

Desktop and file streams that are already open survive the handoff on the
draining connection. Their data sockets are authenticated by the old certificate,
so they still close when the old certificate is retired: after the stream ends,
or at the 2 min bound. The user then reconnects the desktop or retries the same
transfer. Keeping them open longer would mean accepting retired certificates, and
this change deliberately does not.

## Tests and results

All tests ran in `golang:1.27.3`, with one tmpfs `postgres:16.15` and `-p 1`.

### New Go tests

| Package | Test | What it proves |
| --- | --- | --- |
| `nodeclient` | `TestTerminalRelayRotationMakesBeforeBreaking` | Real mTLS against the real terminal broker. A request in flight when the certificate changes completes on the old connection. The successor uses the new certificate and is registered before the old connection breaks. New requests reach the successor. The old connection drains, and no relay failure is reported. |
| `nodeclient` | `TestRelaySupervisorRetriesSuccessorWithoutBreaking` | A failed successor dial keeps the stale connection serving. Only that failure is reported. |
| `nodeclient` | `TestRotateAcknowledgesOnlyAfterRelayHandoff` | The acknowledgement is deferred while a relay uses the old certificate and is sent after the handoff. It is also sent at the bound, which stays inside the overlap. |
| `terminalrelay` | updated `TestBrokerRoundTripAndReplacement` | A replacement drains the old connection instead of failing its in-flight work. |
| `terminalrelay` | `TestBrokerDroppedConnectionFailsFastAndReplacementServes` | Discovery waiters get `ErrReconnecting` in under 2 s, and dispatched PTY waiters get `ErrUnknown`. The replacement then serves. |
| `terminalrelay` | `TestBrokerDrainingConnectionsBounded` | The oldest draining connection is evicted beyond `MaxDraining`. |
| `desktoprelay` | `TestDesktopStreamSurvivesRelayReplacementAndDropFailsFast` | Open on the old connection; the replacement registers; discovery goes to the replacement and renewals go to the owning connection. The owner's drop fails its waiter fast, with the typed error. Ownership is released. |
| `filestreamrelay`, `previewrelay` | `…ReplacementDrainsAndDropFailsFast` | The in-flight request completes on the draining connection. A drop fails waiters in under 2 s with the typed error. A call between the drop and the redial gets the typed error, and the redial serves. |
| `noderelay` | `TestReconnectingAnswerAndLostWindow` | The HTTP answer and `Retry-After`, the reconnect window, and the drain bound being under 5 min. |
| `desktoprelay`, `filestreamrelay`, `previewrelay` | `TestOwnerRecordedOnlyForLiveConnections` (review fix) | A stream owner is recorded only for the node's current or a draining connection. Before the fix, an `Open` answer read just before its connection ended recorded the dead connection after its owner entries had been removed, so the entry was never cleaned and that stream's renewals and close went to the dead connection. |
| `userclient` | `TestFileTransferRetriesOnlyIdempotentRelayReconnects` | `prepare` and status are retried and the retries are bounded. `commit` and `release`, and any other `503`, are not retried. |

### PostgreSQL integration tests (`-tags integration`)

These are in `internal/httpapi/relay_rotation_integration_test.go`. Both use the
real store identity check per connection and the real rotation state transitions:
`active` → `overlap` → `retired`.

`TestFileStreamPrepareAcrossRelayRotation` (5.3 s) runs four steps:

1. A rotation during an in-flight `prepare`. Both certificates are accepted during
   the overlap. The prepare returns `200` in well under 5 s, not after 15 s, and its
   control requests move to the successor.
2. An abrupt drop answers `503 node_relay_reconnecting` with `Retry-After: 1`
   within 3 s. A retry before the redial gets the same typed answer, and the same
   prepare succeeds after the redial.
3. After the acknowledgement, the retired certificate is refused, both by
   `ValidateTerminalNode` and by the refusal snapshot. Its draining connection
   closes, and a new relay with it gets `401`.
4. After revocation, the current certificate is refused and its relay closes.

`TestDrainingRelayClosesWhenOverlapEndsWithoutAcknowledgement` (5.3 s, added in
review) ends the overlap without an acknowledgement. The old certificate's
draining connection closes through its identity check, and the certificate opens
no new relay (`401`). Delaying the acknowledgement therefore never extends a
certificate beyond the overlap.

`TestTerminalSessionAcrossRelayRotation` (5.3 s) checks an attached terminal
session:

- a PTY read in flight during the rotation completes;
- later reads use the successor;
- the session keeps working after the acknowledgement and never becomes
  `uncertain`;
- a ticket whose discovery waits on a dropped connection gets the typed `503` fast
  and succeeds after the redial.

### Dashboard JS tests (`node --test`, 161 of 161 pass)

New tests:

- file-stream controller:
  - bounded backoff of 1 s, then 2 s;
  - no retry for non-idempotent requests or other errors;
  - cancel during backoff;
  - a download that repeats the same `prepare` without repeating admission;
  - `commit` not retried.
- terminal controller: ticket retried and bounded; other errors not retried.
- desktop UI: ticket retried and bounded; other errors not retried.

### Regression runs

| Run | Result |
| --- | --- |
| `go build ./...`, `go vet ./internal/... ./cmd/...` | clean |
| Unit tests for the relay packages, `nodeclient`, `httpapi`, `userclient`, `vmctl`, `node-agent` and `control-plane` | pass |
| `-race` on the relay packages, `userclient` and `nodeclient` | pass |
| Full `httpapi` integration suite, including the authorization matrix and request-limit classification | pass (65 s). The first attempt failed because the Docker VM OOM-killed the test Postgres (`OOMKilled=true`). After Postgres was recreated, the two new tests passed 5 of 5 times and the full suite passed |

## Exec bound: recommendation, not changed here

The M3 workflow's `apt-get install hello=2.10-3build1` exec took 29.8 s. The
product's guest-exec bound is 30 s. A 0.2 s margin depends on mirror latency, so
the next run can time out for reasons unrelated to the product.

The bound is not a single setting. It is enforced in three places:

- `guestexec.Command.Validate` (`TimeoutMS ≤ 30000`, on the control plane and the
  node);
- the guest agent's `ExecRequest` validation (`internal/guestprotocol/server_linux.go`,
  `≤ 30000`), which is baked into the guest root filesystem;
- the host runtime deadline (`TimeoutMS + 2 s`).

`guestfile` has the same 30 s limit. Making the bound configurable therefore needs
a guest protocol version, a rootfs rebuild and compatibility handling. It cannot be
a control-plane flag.

Proposals:

1. **Change the workflow now (recommended).** The
   [Linux user workflow runbook](../runbooks/linux-user-workflow.md) already says to
   install the package *through the terminal*. A PTY session allows up to a 1 h
   lifetime, so `persistent_user_workflow.py` could do the install there.
   Alternatively, keep exec but split the install into short steps:
   1. start a detached `systemd-run --unit=… apt-get …`;
   2. poll `systemctl is-active` and `dpkg-query` with short execs.

   Each step stays far below 30 s, and every result remains a typed exec receipt.
2. **Product follow-up, needing a separate decision.** A versioned "long exec" mode,
   meaning a detached guest job with a durable job ID and status polling, bounded by
   the existing 5 min `CommandLifetime` or a new explicit limit. This is preferable
   to raising the synchronous bound, which also bounds how long a node helper slot
   and the exec reconciliation are held.

The 30 s bound is unchanged in this PR.
