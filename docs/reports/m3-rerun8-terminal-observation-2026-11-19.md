# M3 rerun 8: reading the failed generation-2 terminal on lab02

19 November 2026, 04:08–04:13 UTC. This is one read-only QGA observation of the
records left by [rerun 8](m3-lab02-step3-rerun8-2026-11-19.md)'s failed
`cold_restart` / `terminal_persistence` step. It answers the questions that
[the diagnosis](m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md) (PR #444)
left open. lab02 still runs release `f0544afa`.

**Outcome: the evidence supports path 11, through cost 1: the relay waited on the
node client lock.**

- The generation-2 terminal row is **`uncertain` at revision 4**, and its identity
  matches its incarnation. So the gateway dispatched the request to the node relay
  and got no valid reply. It was not refused before dispatch.
- The ticket was consumed 23.8 s before the failure. So the `Connected.` wait
  passed, and the marker wait failed. Rerun 8's inferred "fast close within one
  frame" is refuted.
- **The node's lifecycle loop stalled right across the attach.** One loop
  iteration ran from the 30 s timer at about 02:16:20.8 until "Heartbeat accepted"
  at 02:17:01.4: 40.6 s of work. No lifecycle command was pending, and normal
  iterations take about 2.5 s. The marker wait began at 02:16:20.4.
  - At `f0544afa`, `Heartbeat` holds `c.mu` for its whole run.
  - The terminal relay's read loop calls a `current()` that locks `c.mu` before it
    dispatches each request.
  - So any terminal request that arrived during the stall waited longer than the
    gateway's 8 s bound.
- **A slow generation validation alone did not cause this.** In the helper's
  lifetime, no validation has taken 10 s or more, and none has failed with
  `error`.
- **Effect on the plan.** The step-4 teardown and fresh install with #444's
  lock-free relay identity check stays the plan, and this evidence strengthens it:
  the fix removes exactly this wait. The ≥ 60 s settle after `runtime_start` (F2)
  does not address the observed stall, which is not tied to boot. Drop it as a
  control, or redefine it ([below](#effect-on-the-plan)).

Before and after the payload, `observe-state.sh` showed the same state. The only
differences are the node state file's hash, which changes on every heartbeat by
design, and `MemAvailable`. The payload printed no secret, and nothing was
redacted.

## What was sent

The work used a clean worktree on integration `0900ad34`, the PR #446 merge. Its
branch adds only this file. Each send went through the UUID-pinned runner:
`qga.py` `47478b0b…`, lab02 `cb9d447f-5fc1-4e42-9358-4db0d7925d83`, reached through
strict SSH to the LAN parent. No tunnel, product API, vmctl, or other payload was
used.

The Mac was in lid-closed DarkWake (`pmset -g systemstate` = `CPU Network`). Each
QGA call took about 1–2 s, so this did not matter for a read.

Evidence directory:
`~/.local/share/agents-cloud-tools/m3-rerun8-terminal-observation-20261119` (`0700`,
not in Git).

| UTC (Mac send → lab02 `date -u`) | Payload | SHA-256 | Guest PID, exit | Output SHA-256 |
| --- | --- | --- | --- | --- |
| 04:08:30 → 04:08:31 | `observe-state.sh` (before) | `e53b9aa926738e4a51e1cc8b0b27b59106e4e7f65c5b266355150ab921c2de5c` = pin | 64969, 0 | `54f06c08…` |
| 04:08:38 → 04:08:39 | `observe-terminal.sh`, composed | file `3eacb8c4fef422f22bc9e85c8efe72495c436410a627345c9ec0cb0874a50ee6` = pin (PR #446); composed `b74b023a5cb094a503df211871335a8c1d09ebfe6986c9964c85d3cae948f545` | 65003, 0 | `d0b02174a25cf292b9fac6bed394eec057d3ff1b2ff97b26d79270efcee6c222` (163 lines, stderr empty) |
| 04:12:32 → 04:12:33 | `observe-state.sh` (after) | `e53b9aa9…` = pin | 65099, 0 | `3b5c61f7…` |

`observe-terminal.sh` was sent **once**. Its argument checks passed on the first
send, so no second send was needed. The composed payload is the three prepended
lines below followed by the pinned file, unchanged. The runner's saved
`payload.sh` hashes to `b74b023a…`, and its lines from the fourth on hash to the
pin.

```sh
MACHINE=aac5b946bdeb3406f10c5590e30fb93c
SINCE="2026-11-19 02:08:30"
UNTIL="2026-11-19 02:18:00"
```

The payload selects the database itself: it requires exactly one `ac_m3_` database
matching `ac_m3_[0-9a-f]{12}`. It printed `database=ac_m3_fc288b41952c`, the name
the [install report](m3-lab02-install-2026-11-18.md) records at `cp-prepare`. Its
window line read `window_s=570`, and `rows_rc=0`.

### Secret check

The output was searched for `password`, `secret`, `token`, `bearer`, `BEGIN`,
`key=`, `postgres://` and `scram`, with no match. The output does contain full
machine, node and operation IDs inside the node and CP journal lines. Those are
identifiers, not secrets, and the earlier reports already record them. Nothing
was redacted.

## Output

Times are UTC on 19 November. IDs are shortened to 8 characters, as in the
payload's own output.

### Machine, incarnations, operations

| Field | Value |
| --- | --- |
| Machine `aac5b946` | Generation 2, `deleted`/`deleted`, current op `85dd1ba7`, node `a29b9f46`. Created 02:08:43.92, `runtime_started_at` **02:15:14.78**, `runtime_stopped_at` 02:17:37.00 |
| Incarnation 1 | op `b3cd3b85` (`machine.create`, succeeded), assignment `1181a345`, epoch 1, node generation `301f4f836951` |
| Incarnation 2 | op `85dd1ba7` (`machine.start`, succeeded, 02:14:19.71), previous `b3cd3b85`, assignment `0b5f530c`, epoch 1, node generation `301f4f836951` (same generation) |
| Operations | create 02:08:43.92, stop `5b6d319f` 02:14:02.41, start 02:14:19.71, delete `15a2fcff` 02:17:09.77 and its stop `2b62fec7` 02:17:09.77. All `succeeded` |

### Terminal sessions

| Terminal | Gen | Start op | Identity matches incarnation | Phase | Revision | Agent epoch | Idle input seq | Created | Attached |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `6e4705a9` | 1 | `b3cd3b85` | true | `open` | 3 | `d2a02559` | 7 | 02:11:10.10 | **true**, attachment expires 02:14:57.55 |
| **`5c56c955`** | **2** | `85dd1ba7` | **true** | **`uncertain`** | **4** | `7e010445` | **0** | **02:16:14.10** | false |

The generation-1 row still holds its attachment. This is the inert quirk the
diagnosis found in its reproduction: after the generation change, the old
attachment is not released. The lab shows it as well. Nothing on generation 2
reads it.

### The ticket against the two 20 s waits

| Event | Time | Interval |
| --- | --- | --- |
| Generation-2 terminal created (New shell) | 02:16:14.100 | |
| Control ticket issued | 02:16:16.545 | 2.44 s after create |
| **Ticket consumed** (attachment `ce80a41d`) | **02:16:16.597** | 25.8 s after the generation-2 running observation (02:15:50.78); 61.8 s after `runtime_started_at` |
| Marker wait began (failure time − 20 s) | 02:16:20.433 | |
| Failure (`page.waitForFunction` 20 s) | 02:16:40.433 | **23.84 s after `consumed_at`** |

The diagnosis's reading table puts 21–24 s in the band where **the marker wait
failed**. The `Connected.` wait started at the click, at about 02:16:14. Had it
failed, the failure would have come at about 02:16:34. So the open succeeded and
the status became `connected` between 02:16:16.6 and about 02:16:19.4, which
leaves 1–2 s for typing. Then a mutation got no reply.

Only one ticket row is left. The generation-1 tickets had expired, and the
project-scoped purge of expired tickets (`purgeTerminalTickets`,
`internal/machines/terminal_ticket.go:53`) deleted them when this ticket was issued.

### Heartbeat spacing

Each "Heartbeat accepted" line is printed at the end of one node-agent loop
iteration (`cmd/node-agent/main.go` at `f0544afa`):

1. `RotationDue`;
2. `Heartbeat`, which holds `c.mu` throughout;
3. `ReconcileLifecycle`;
4. the print;
5. then a 30 s timer.

So the spacing is 30 s plus the iteration's work.

| "Heartbeat accepted" | Spacing (s) | Work beyond 30 s | Lifecycle command in that iteration |
| --- | --- | --- | --- |
| 02:08:37.254 | | | |
| 02:09:55.172 | 77.92 | 47.9 | generation-1 `runtime_start` (45.4 s) |
| 02:10:27.672 | 32.50 | 2.5 | |
| 02:11:00.167 | 32.49 | 2.5 | |
| 02:11:32.745 | 32.58 | 2.6 | |
| 02:12:05.291 | 32.55 | 2.5 | |
| 02:12:38.155 | 32.86 | 2.9 | |
| 02:13:10.992 | 32.84 | 2.8 | |
| 02:13:43.526 | 32.53 | 2.5 | |
| 02:14:19.042 | 35.52 | 5.5 | `runtime_stop` |
| 02:15:50.825 | 91.78 | 61.8 | generation-2 `runtime_start` (59.3 s) |
| **02:17:01.409** | **70.58** | **40.6** | **none.** The next operation (`2b62fec7`) was created at 02:17:09 |
| 02:17:37.221 | 35.81 | 5.8 | `runtime_stop` and `runtime_delete` |

The runtime observation rows have the same cadence. They are received about 40 ms
before each print: 02:15:50.78 (`running`, revision 11), then **nothing until
02:17:01.36** (revision 12), then 02:17:33.95 and 02:17:37.03 (`stopped`). The
iteration that contains the attach began on the timer at about 02:16:20.83.
**For 40.6 s it did work that no lifecycle command explains.** The node journal,
the CP/helper journal, PostgreSQL and the kernel filter have no line for it.

### Helper generation metrics (process lifetime, helper PID 40035 since 2026-11-18 06:35:27)

The buckets have upper bounds 1 ms, 10 ms, 100 ms, 1 s, 10 s, 60 s, 600 s and +inf.
The outcomes are counted as success / error / canceled / deadline.

| Operation | Count | Total s | Mean s | Outcomes | Buckets | Calls ≥ 10 s |
| --- | --- | --- | --- | --- | --- | --- |
| `observation` (heartbeat probes) | 2271 | 5265.41 | 2.32 | 2271 / 0 / 0 / 0 | all 2271 in 1–10 s | **0** |
| `other` (PTY, exec and file requests) | 359 | 843.56 | 2.35 | 357 / 0 / **2 canceled** / 0 | 1 in 0.1–1 s, 358 in 1–10 s | **0** |
| `export`, `import` | 0 | | | | | |

- **`max_active` 3**: at some time, three validations overlapped.
- **Cancellation samples: 2.** One cancellation hit `rootfs` and one hit `data`,
  which is why the later artifact counts are 358 and 357.

These are lifetime aggregates over all reruns since install. Rerun 3's
rotation-time 503 is one known candidate source. So the two cancellations
**cannot be attributed** to rerun 8.

### Host and journals

- **Host now:** 4 CPUs, `MemAvailable` 15.46 GB of 16.38 GB, PSI `full avg10` 0
  for CPU, IO and memory. Helper and node `NRestarts=0`. No VMM is running.
- **CP/helper journal:** the window holds 17 control-plane lines and no helper
  line:
  - the three project `api_request` lines (create, stop, start) and the delete;
  - the desktop-gateway `data_ready`/`rfb_relay` pairs of `initial`;
  - three `TLS handshake error … EOF` lines at 02:11:07–09, just after the executor
    container was created at 02:11:06.

  None of these lines falls between 02:14:19 and 02:17:09.
- **PostgreSQL:** the unit has no entries, and the log file has no
  ERROR/FATAL/PANIC/WARNING/STATEMENT line in the window.
- **Kernel:** no vsock, OOM, hung-task, KVM or segfault line.
- **Node row:** the payload reads the raw `nodes` table. Its `state` column holds
  `Validating`, the enrollment value. "Ready" is computed by the `node_inventory`
  view (`migrations/0008`), so this is not a readiness change. The other values:
  `last_sequence` 2283, last heartbeat 04:08:21.37, generation `301f4f836951`,
  certificate not after 04:36:37.

## Against the diagnosis's hypotheses

| # | Path ([diagnosis table](m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md#every-path-from-a-passing-open-to-a-failing-first-mutation)) | Evidence here | Verdict |
| --- | --- | --- | --- |
| 1 | Row bound to the old generation or incarnation | `identity_matches_incarnation` true; start op `85dd1ba7` = incarnation 2 | **Refuted** on the lab |
| 2 | Generation-1 terminal ID reused | Distinct terminal `5c56c955`, generation 2, new agent epoch `7e010445` | **Refuted** |
| 3 | `RecordTerminalInput` check | Not reached (`idle_input_sequence` 0) | Not the cause |
| 4, 5 | Refused before dispatch, or by the maintenance ticker | Phase is `uncertain`, not `open` | **Refuted.** The observation 30 s before the attach was fresh |
| 6, 7 | Wrong route, or a guest PTY refusal | The open succeeded; a guest refusal would be a typed reply | Remain ruled out |
| 8, 9, 10 | Guest restart, busy activity fence, `Inspect` failure | Nothing observed; no exec or file call ran then (the last ended 02:16:13.45) | Not supported, not excluded |
| **11** | **Relay call over the gateway's 8 s bound** | `uncertain`, revision 4. A 40.6 s lock-holding loop iteration starts 0.4 s after the marker wait and covers the window in which a mutation was pending | **Supported, through cost 1** (the `c.mu` wait). Cost 2 (slow validation) alone is not: no `other` or `observation` validation has ever reached 10 s |
| 12 | Helper generation refusal | 0 `error` outcomes in the helper's lifetime | **Refuted** for the generation check |

The rows cannot say whether the pending mutation was the connect-time resize or
the first input. Neither is recorded unless an input returns `running`.

### Mechanism, and what is inferred

- **What the evidence shows.** At `f0544afa`, `terminalRelaySession` reads one
  request at a time. Before dispatching each one, it calls `current()`, which
  locks `c.mu` (`terminal_relay.go:182` at `f0544afa`). `Heartbeat` takes `c.mu`
  with `defer` for its whole body (`client.go:489`).
  - The iteration from about 02:16:20.8 to 02:17:01.4 held the node agent in
    `Heartbeat` and `ReconcileLifecycle` for 40.6 s.
  - A terminal request that reached the read loop after 02:16:20.8 therefore
    waited behind that holder. It also blocked every later request on the same
    relay connection, including the 100 ms reads, which explains the empty
    screen.
  - Once the wait passed 8 s, the gateway's `Call` timed out. The deployed gateway
    then marks the row `uncertain` and closes the socket silently.
  - A mutation could also have been in flight at 02:16:20.8. Its helper
    validation would then overlap the heartbeat's own validation, but it would
    have finished in under 10 s. Only the mutation after it would have hit the
    lock.
- **What is inferred, not observed: which work took 40.6 s.** No lifecycle command
  was pending, and the heartbeat's own generation probe never takes 10 s
  (`observation` buckets). The source's candidate for a long `c.mu` hold inside
  `Heartbeat` is the **qualification renewal**:
  - The CP grants acceptance for 15 minutes (`enrollment/qualification.go`).
  - `qualifyLocked` renews when less than 1 minute of validity remains. It runs a
    new challenge, a full challenged smoke microVM (bounded at 2 minutes and a
    150 s context) and the result POST, all under `c.mu`.
  - The [M2 renewal run](m2-active-fleet-qualification-2026-11-11.md) recorded
    renewals 14 min 19 s apart.
  - The heartbeat sequence fits. From the 02:20:06 node read (sequence 2091) to
    04:08:21 (2283), there were 192 heartbeats in about 6,495 s. That is 33.8 s
    each, against about 32.5 s for plain iterations. The extra is about 255 s
    (± one interval), or about 6–7 renewals of about 38 s each in 108 minutes.
  - This payload does not read `node_qualifications`, and the helper logs nothing
    for a smoke. So the renewal at about 02:16:21 is the best-supported reading,
    **not a direct observation**.
- **The time after start was not the trigger.** The attach came 25.8 s after the
  generation-2 running observation. The `initial` attach came about 75 s after
  its start. What differed was where each attach fell in the about 15-minute
  renewal cycle. A renewal stall of about 40 s every about 14.5 minutes overlaps
  a given terminal step of about 25 s in roughly 7 % of start times. That is
  consistent with the dashboard terminal steps of reruns 4 and 6 and of rerun 8's
  `initial` passing, though three passes say little on their own.

## Effect on the plan

1. **Step-4 teardown and fresh install with #444: unchanged, and better
   supported.** With #444, `current()` reads the published identity without
   `c.mu`, so the relay no longer waits behind `Heartbeat` or a renewal. Its
   revert-sensitive tests (`TestTerminalRelayDispatchDoesNotWaitForLifecycleLock`,
   `TestTerminalRelayConnectionServesWhileClientLockHeld`) model exactly this
   holder. #440's typed close reasons would make a repeat self-describing.
2. **F2, the ≥ 60 s settle after `runtime_start`: not supported as a control.**
   - The observed stall is periodic and independent of boot. A 60 s settle only
     moves the attach to another point in the renewal cycle.
   - The reference point is also ambiguous. `runtime_started_at` (02:15:14.78)
     was already 61.8 s before this attach; the running observation was only
     25.8 s before it.
   - If a control is wanted, the useful one is the renewal phase. Either record
     the renewal times next to the terminal step, or start the step right after a
     renewal.
3. **New follow-up, F4: `Heartbeat` holds `c.mu` across `qualifyLocked`**, which
   includes a smoke microVM, up to 150 s. #444 removes the terminal relay's
   per-request dependency.
   - The integration-head desktop, file-stream and preview relays take `c.mu` only
     per connection (`desktopRelaySession` and `RunDesktopRelay`, for example),
     not per request.
   - Reconnects, F3's `watchRelayIdentity`, and every lifecycle command still wait
     out a renewal. The [active-fleet qualification
     design](../architecture/active-fleet-qualification.md) already requires that
     "cleanup commands must not wait indefinitely behind a renewal lock or client
     mutex".
4. **F1 is unchanged.** The renewal smoke uses the 1-vCPU qualification reserve on
   a 4-vCPU host, and every PTY request still runs a full validation of about
   2.3 s. Overlap still makes validation slower, though nothing here took 10 s.
5. **A small fix to the payload, for a later revision.** The `NODE` row should read
   `node_inventory` (computed `Ready`/`Validating`), not the raw `nodes.state`. A
   `node_qualifications` read (accepted_at and valid_until in the window, with no
   receipt body) would turn the renewal inference into an observation.

## Before and after `observe-state.sh`

| Field | 04:08:31 (before) | 04:12:33 (after) |
| --- | --- | --- |
| Boot ID | `d7a1d856-0f6c-4926-9782-064907e41b68` | same |
| `reboot-required` | absent | absent |
| CP / helper / node PIDs, `NRestarts` | 39958 / 40035 / 40053, all 0 (since 2026-11-18 06:34–06:35) | same |
| Network unit | active/exited, `NRestarts` 0 | same |
| `identity.json` node ID | `a29b9f4691c8a799a6e3359ac8bf3351` | same |
| `identity.json` SHA-256 | `4fb761db…` | `15c13c6c…` (differs, expected; see below) |
| `complete.json` SHA-256 | `90c8cf1b…` | same (as in the install report and rerun 8) |
| Fleet entries | 13 | 13 |
| 18443 | `127.0.0.1` only | same |
| `ip_forward` | 1 | 1 |
| Data free | 93,849,524 KiB | same |
| `MemAvailable` | 15,455,620 kB | 15,423,248 kB |
| Established SSH sessions | 0 | 0 |
| VMM | `no_vmm` | `no_vmm` |
| Node journal, last 10 min, without heartbeats | empty | empty |

**Equal, apart from two expected differences.**

- `identity.json` is the node agent's state file. `Client.save()` writes it on
  every heartbeat, because `Heartbeat` increments `state.Sequence`. So its hash
  changes about every 32 s whatever else happens. Rerun 8 put its final hash
  change down to the rotated certificate. That was true, but it would have changed
  anyway.
- `MemAvailable` moves on its own.

Later before-and-after comparisons should compare the node ID inside the file, not
its hash.

## Scope

- Exactly one `observe-terminal.sh` send, plus `observe-state.sh` before and after.
- No other payload, product API call, vmctl command, tunnel or Docker workload ran.
- lab02 was not rebooted or changed, and neither were lab01 nor the parent.
- `docs/implementation-tracker.md` was not edited. This PR adds only this report.
