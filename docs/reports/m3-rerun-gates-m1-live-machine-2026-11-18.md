# M3 rerun gates and the persistent-M1 live machine (source only)

18 November 2026. This is a source-only change to the lab02 operator helpers in
`scripts/lab/m3_lab02_qga/`. It answers the three findings of
[rerun 5](m3-lab02-step3-rerun5-2026-11-18.md), which never started. Rerun 5
never started because the start conditions almost never held at the same time:

- the shared Colima VM had to be free of other projects' containers;
- the start had to fall in a ~3-minute slot after a node certificate rotation.

Follow-on B also had no committed way to obtain a live machine.

**No lab host was touched.** The change made no SSH, QGA or vmctl call against
lab02, and it touched no Colima or Docker state. Everything was tested with
fakes only, under macOS `/bin/bash` 3.2.57 and `/usr/bin/python3` 3.9.6. Nothing
here was run on the lab: not the new gate, not follow-on B and not step C. The
next rerun still needs its own reviewed task.

## Why the gates exist, and what changes

Two earlier failures explain the two gates:

- [Rerun 2](m3-lab02-step3-rerun-2026-11-18.md) died from a VM-wide global OOM in
  the 3.8 GiB Colima VM, which other projects share. The executor's own 768 MiB
  memcg limit was not the cause.
- [Rerun 3](m3-lab02-step3-rerun3-2026-11-18.md) failed when a node certificate
  rotation cancelled every relay mid-run. PR #407 fixes this, but release
  `f0544afa` on lab02 does not include it.

Both risks stay. This change measures memory directly, and it widens and
validates the start slot.

### 1. Memory-headroom gate (findings 1 and 2)

`gate-watch.sh` no longer blocks on container presence. Every
`GATE_INTERVAL_S`, it takes one reading of the VM's `/proc/meminfo` and
`/proc/pressure/memory` and of `docker ps`. A reading passes only when all of
these hold:

- `MemAvailable` ≥ `GATE_MEM_FLOOR_MIB`. The validator refuses a floor below
  **2048 MiB** or above 3584 MiB. The floor's basis:
  - the executor's initial admission needed 959 MiB (`768 − current + 256`);
  - the probe's non-reclaimable peak was 470 MiB;
  - the margin covers other projects growing during a run of up to ~15 minutes.

  In rerun 5, `MemAvailable` stayed at 2.22–3.00 GiB all afternoon while the
  old gate blocked, so a 2 GiB floor would have opened.
- PSI memory `full avg10` is exactly `0.00`.
- PSI memory `some avg60` is below `GATE_PSI_SOME_AVG60_MAX` (0.00–10.00; the
  example uses 1.00).
- `colima ssh` and `docker ps` both succeeded, and every value parsed: exactly
  one `MemAvailable` line and one `some` and one `full` PSI line.

The gate **fails closed**. A failed `docker ps` (the #420 review point), a
failed `colima ssh`, or a missing or duplicated value fails the reading and
resets the streak.

`GATE_READINGS` consecutive passing readings open the gate. The example uses
3 readings at 60 s; the validator allows 2–30 readings at 30–600 s. The gate
then writes `LOG_DIR/gate.passed`, bound to the operator config's SHA-256, mode,
floor and readings count. A new gate run first deletes any earlier pass.

Every reading logs the other projects' containers as `foreign=[…]`. The
optional `GATE_MODE=strict` keeps the old behaviour for strict runs: any
container outside the explicit `GATE_ALLOW_CONTAINERS` list blocks the reading.
For finding 2, the example now lists the seven long-lived containers that reruns
4 and 5 actually allowed, instead of two. This is a template value, not a pin.

The adapter's own admission and headroom guard is **unchanged**. Neither the
adapter nor `stage.py` was touched.

**Residual risk (documented in the runbook):** the gate shows headroom at the
start only. Another project can still allocate memory mid-run, and nothing
reserves VM memory. The adapter's per-phase admission (`host_memory_unavailable`),
its progress records and the sampler record any later pressure. A run that dies
from a global OOM is a **failed run**, never a pass, and is never retried in the
same directory.

### 2. Rotation start slot (finding 1)

Node certificates last one hour and are renewed 15 minutes before expiry
([nodes](../operator/nodes.md#certificate-rotation-renewal)). Rotations are
therefore ~45 minutes (2700 s) apart. A certificate that expires at `E` was
issued at `E − 3600` and is replaced at about `E − 900`.

New settings, each with a validated range:

| Setting | Example | Range |
| --- | --- | --- |
| `START_SLOT_S` (latest start after the rotation) | 900 | 120–1500 |
| `EXPECTED_RUN_S` | 900 | 300–2400 |
| `ROTATION_MARGIN_S` (before the next predicted rotation) | 600 | 300–1800 |

The validator refuses any config whose three values sum to more than 2700 s, so
a run started in the slot must end at least the margin before the next
rotation. Measured runs back the 15-minute `EXPECTED_RUN_S`: the probe's
workflow took ~2 minutes of browser time, and rerun 4 failed in its 4th minute.

`rotation-watch.sh` now also keeps two one-line files, each replaced
atomically:

- `rotation.current`, rewritten at every 15 s poll, or `error=` when a poll fails;
- `rotation.last`, the last rotation it saw happen: an expiry that changed from
  an earlier good reading.

The watcher deletes both files at start. A restarted watcher must therefore see
a new rotation before `run.sh` can start.

`run.sh` now validates with `operator_config.py --helper start` and refuses
(exit 2) **before it claims anything** unless every check below passes. Every
read error refuses.

- `gate.passed` is for this exact config and at most 300 s old.
- `rotation.current` was polled within the last 60 s, shows no error, and the
  node is `Ready`.
- `rotation.last` names the same expiry, so this watcher observed the current
  certificate being installed.
- The watcher saw that rotation within 120 s of `E − 3600`. Otherwise the
  1-hour lifetime assumption does not hold, and the run is refused.
- Now is 60 s to `START_SLOT_S` after the rotation.
- `now + EXPECTED_RUN_S + ROTATION_MARGIN_S ≤ E − 900`. With valid settings
  this follows from the slot. It is still checked against the observed expiry,
  and a unit test exercises it on its own.

A refusal leaves `run.started`, `run.pins` and `WORK_DIR` absent. The same
config can therefore start at the next rotation, which rerun 5 could not do
without a new directory. `run.pins` now records the start decision
(`START_ROTATION_AT`, `START_SINCE_ROTATION_S`, `START_NEXT_ROTATION_AT`,
`START_EXPECTED_END_AT`, `START_GATE_PASS_AGE_S`) and the gate pass.

The new procedure starts `gate-watch.sh` at the rotation. With 3 × 60 s, the
gate opens about 2 minutes after the rotation at the earliest. That leaves a
~13-minute window for `run.sh`, instead of rerun 5's ~3 minutes, and a
container from another project no longer blocks it.

### 3. Live machine for persistent M1 (finding 3)

**`vm.sh create`**, one more allowlisted mutation:
`create --project P --template T --request R --confirm R`.

- The role must be `M1_ROLE` and may not be `admin`.
- `P` and `T` must equal `M1_PROJECT` and `M1_TEMPLATE` from the config.
- `R` must equal `M1_REQUEST-create`, and `--confirm` must repeat `R`.
- vmctl keeps a request record, `request-<R>.json` in the profile directory.
  It writes the record before sending and adds the server's answer (response
  or rejection) when it has one. Unless the record already holds an answer,
  `vm.sh` first reads the project's inventory, and every machine in it must be
  `deleted` (desired and observed), or creation is refused. A read error or
  malformed inventory also refuses. (Review fix: the head under review skipped
  the check whenever the record existed.)
- If the record holds an answer, the call is a pure replay: the vmctl client
  returns the retained response or rejection and sends nothing. A record
  without an answer is resent with the same idempotency key, after the
  inventory check.

`vm.sh` still refuses every other action, including `node-revoke`.

**`operator/m1_live.py`** implements follow-on B as separate, ordered steps. It
runs only after a passing workflow run of the same config. Each step writes
`LOG_DIR/m1/<step>.json` with O_EXCL, once, with its own outcome:

| Step | Pass condition |
| --- | --- |
| `precheck` | `run.rc` 0 and `result.json` completed, cleaned up, accepted and at stage `complete`; no live machine in `M1_PROJECT`; `M1_NODE` `Ready` with an empty, drained plan and 0 retained disks; `M1_TEMPLATE` manageable. Refuses and records nothing otherwise |
| `create` | `vm.sh create` returns one machine scoped to `M1_PROJECT`/`M1_TEMPLATE`. A vmctl error records nothing; the same step is the exact retry |
| `running` | Create operation `succeeded`; the machine is desired and observed `running` with `runtime_current` on `M1_NODE`, and it is the only live machine. Records the identity snapshot |
| `rediscovered cp --restarted-at T` | After the QGA `m1-restart-cp.sh`: a machine `observed_at` **and** a node `last_heartbeat` newer than `T`, which is the payload's `date -u` before `systemctl restart`. `T` and the control plane's times come from the same lab02 clock. The machine keeps the same `id`, project, template, `node_id`, `generation`, `assignment_epoch`, `assignment_id`, `node_generation_sha256` and `runtime_started_at` (the same VMM incarnation), and is still `running` and current |
| `rediscovered node --restarted-at T` | The same checks after `m1-restart-node.sh`. It only runs once the cp step has passed |
| `delete` | The existing confirmed delete of exactly the created machine (`M1_REQUEST-delete`). Allowed after any earlier outcome |
| `settled` | Deletion operation `succeeded`, the machine `deleted`, plan `machines: []`, `runtime_drained`, 0 retained disks. It writes `b.result`, `pass` only if all seven steps passed |

Each step refuses to run again once recorded. A later step refuses while an
earlier one has not passed, except that delete and settlement are never
skipped. Poll errors, for example while the control plane restarts, are kept
in the record and retried until `--wait`.

**The restart payloads needed no change.** Their pins stay `72344094…` and
`d46d41bc…`:

- both print the restart time `m1_live.py` needs;
- both print the VMM list before and after;
- `m1-restart-node.sh` already skips the helper restart while a VMM runs.

The host-side half of the rediscovery evidence (same VMM PID, new unit
`MainPID`, `restart_rc=0`) comes from those outputs. After settlement, the
procedure sends the unchanged `observe-settled.sh`.

### Step C: node revocation (defined, not performed)

The task brief says revocation is API/dashboard only. That entry has since
been closed. [Known gaps](../operator/known-gaps.md#closed-since-the-first-draft)
lists it as closed: `vmctl user node-revoke --node ID --confirm ID` wraps
`POST /v1/nodes/{id}/revoke`, and release `f0544afa`'s vmctl has it
(`cmd/vmctl/user_node_admin.go` at `f0544afa`). No API-only helper is needed.
The new helper still keeps the command out of `vm.sh`.

**`operator/node_revoke.py`** (irreversible, tested with fakes, not run):

- **`revoke --node N --confirm N --acknowledge-irreversible`** refuses (exit 2)
  and calls nothing unless all of these hold:
  - `N`, `--confirm` and `M1_NODE` are the same ID, and the acknowledgement is
    given;
  - `b.result` is `pass` and `settled.json` passed;
  - neither `revoke.started` nor `revoke.json` exists;
  - live reads still show only deleted machines, and the node is `Ready` with
    an empty, drained plan and no retained disk.

  It then claims `revoke.started`, runs the pinned vmctl with the admin profile
  and the configured connection, and records `revoke.json`. A pass needs
  exactly `{"node_id": N, "revoked": true}`.
- **`verify [--observe 120]`** (read-only) records `revoke-verify.json`. The
  node reads `Revoked` and its `last_heartbeat` does not advance over four
  30 s heartbeat intervals.
- **New QGA payload `observe-revoked.sh`** (read-only, `SINCE` prepended). It
  collects the host evidence:
  - `heartbeats_accepted_since=0`;
  - the agent's `Control plane unavailable; retrying` lines and relay errors;
  - no lasting established node connection to `:18443`;
  - the same `identity.json` node ID.

  The control plane refreshes its relay refusal snapshot within 10 s.

Preconditions, command and evidence are in the runbook section "Persistent M1
step C". Revocation ends the only node identity, and nothing after it may
recreate identity. It needs its own explicit go-ahead after B passes.

## Files and pins

Changed: `operator_config.py`, `vm.sh`, `gate-watch.sh`, `rotation-watch.sh`,
`run.sh`, `operator.conf.example`, `test_m3_lab02_operator_helpers.py`, the
helper README, the [runbook](../runbooks/m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins)
(pin table, rerun procedure, B and C procedures, the memory section) and a pointer in
[the execution order](../runbooks/milestone-execution-order.md).
New: `operator/m1_live.py`, `operator/node_revoke.py`, `observe-revoked.sh`.

The changed and new rows in the pin table read `<pinned at merge>`. The
reviewer fills them from the merge commit in a follow-up, as for #420/#422.
Until then none of these files may be used on the lab. The test accepts the
placeholder and checks every other row against its file. The replaced #420
bytes are listed in the runbook as rerun-5 provenance that must not be reused.

Unchanged and still pinned: `sampler.sh` (`e6833355…`); `observe-state.sh`,
`observe-settled.sh`, `observe-tunnel-closed.sh` and `observe-window.sh`; and
both `m1-restart-*` payloads. The test asserts that these are byte-identical.
The executor, adapter, `stage.py` and runner are untouched.

`implementation-tracker.md` was not edited.

## Tests

`/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_operator_helpers.py`:
**59 tests, OK** (28 before); 69 after the review fixes below. The suite needs about 3.5 minutes, because some
gate and rotation tests wait out real 15–30 s intervals. Run under `/usr/bin/python3`
3.9.6, and the helpers ran under `/bin/bash` 3.2.57.

New coverage, all with fakes. The fake vmctl answers from a JSON scenario, and
the fake `colima` and `docker` sit on `PATH`.

- **Config:** every new setting has bounds, and each of the 20 out-of-range
  values is refused.
- **Config sum:** a slot + run + margin above 2700 s is refused.
- **Config M1:** `M1_ROLE=admin` and malformed IDs or request names are
  refused.
- **Reading evaluator:**
  - 1 kB below the floor fails;
  - `full avg10` 0.01 fails;
  - `some avg60` equal to the bound fails;
  - missing, duplicated or unit-changed values are unreadable.
- **Gate:**
  - it passes with foreign containers in headroom mode;
  - an ok reading followed by a low one resets the streak, and the gate times out;
  - each read error blocks (`docker ps`, `colima ssh`, the floor, both PSI checks);
  - strict mode blocks a container outside the allowlist;
  - an earlier `gate.passed` never survives a new gate run.
- **Slot (pure function):**
  - too early (< 60 s) and too late (> slot) are refused;
  - an inconsistent rotation time (±121 s) is refused;
  - the end-margin check holds even for a slot that validation would refuse.
- **`--helper start`:**
  - no pass, a stale pass, a future pass, a pass from another config or one
    for a different gate setting are each refused;
  - outside the slot or not `Ready` is refused;
  - a failed, stale (61 s), malformed or doubled `rotation.current` is refused;
  - a missing or mismatched `rotation.last` is refused;
  - a group-readable status file is refused.
- **`run.sh`:**
  - it refuses outside the slot, inside the first minute, with a stale pass
    and without a pass, and leaves no `run.*` file or `WORK_DIR`;
  - the same config then starts;
  - `run.pins` holds the decision.
- **`rotation-watch.sh`:**
  - the first poll is not a rotation;
  - an earlier `rotation.last` is cleared;
  - a real change is recorded with fractional-second expiry;
  - failed polls record `error=`.
- **`vm.sh create`:**
  - wrong role, project, template or request is refused before any vmctl call;
  - so are a missing or wrong `--confirm` and an extra flag;
  - any non-deleted machine or an unreadable inventory refuses, and only
    `machines` is called;
  - all-deleted creates without passing `--confirm`;
  - a replay of an answered request skips the inventory; an unanswered one
    is checked (review fix).
- **`m1_live.py`:**
  - a run that is not passing and every precheck condition are refused with
    no `m1/` directory;
  - the full B sequence passes, with each record `0600` and exactly one
    create and one delete with the configured request names;
  - order and once-only rules hold;
  - a vmctl create failure records nothing and the retry succeeds;
  - running fails on a wrong node or a failed operation;
  - a changed `runtime_started_at` fails cp rediscovery and blocks the node
    step, while delete and settle still run and `b.result` is `fail`;
  - an observation or heartbeat that is not after the restart fails;
  - a missing machine or non-current runtime fails;
  - a malformed, early or future `--restarted-at` is refused;
  - an undrained plan fails settlement.
- **`node_revoke.py`:**
  - it refuses without the acknowledgement, with a mismatched confirm or node,
    without a B pass or a settled record, or with a group-readable `b.result`;
  - it refuses with a live machine, a node that is not ready, a non-empty plan
    or a failed read;
  - it never calls `node-revoke` in any of those cases;
  - it calls exactly once, with the pinned admin connection, and refuses a
    second attempt;
  - `vm.sh` refuses `node-revoke`;
  - an unexpected vmctl result is recorded as fail;
  - verify fails while heartbeats advance or while the node is not `Revoked`.

**Revert sensitivity.** A scratch script applied 41 single-line mutations, one
at a time, to the new refusals in all eight helpers and ran the targeted
tests. It disabled each check or loosened each bound. All 41 were caught,
including `run.sh` falling back to `--helper run`.

## Review fixes (independent review before merge)

An independent source-and-fakes review (no lab access) found these defects and
fixed them on the PR branch. Each fix has a test that fails against the
reviewed head `e48af3b3`.

- **The gate could pass on another VM.** `colima ssh` reads the default
  Colima profile, while `docker` uses whatever context or `DOCKER_HOST` the
  shell has. A quiet default VM could open the gate for a run on a busy
  engine. Each reading now also takes `docker info` (`Name`, `MemTotal`) and
  the VM's hostname and `MemTotal`; they must agree, a streak counts one engine
  only, `gate.passed` names the engine, and `run.sh` refuses unless
  `docker info` reaches that engine before it claims anything.
- **Rediscovery could count pre-restart evidence.** `date -u +%FT%TZ`
  truncates to the second and is printed before `systemctl restart`, so an
  observation or heartbeat at `T + 0.5 s` could predate the restart and still
  pass `> T`. Evidence now counts only from `T + 1 s`.
- **A reused `M1_REQUEST` gave a false create pass.** vmctl replays a stored
  request name, and `vm.sh` skips its inventory check when the record exists,
  so a name from an earlier rerun recorded `create` as `pass` for an old
  machine without creating one. `precheck` now refuses when
  `request-M1_REQUEST-create.json`/`-delete.json` (or `.pending`) exist.
- **`observe-revoked.sh` could print `heartbeats_accepted_since=0` with no
  evidence.** Without `SINCE`, with a failed journal read, or with a window
  that is empty or in the future on lab02's clock (Mac/lab02 skew), the count
  was 0. The payload now refuses unless `SINCE` lies 90..86400 s before
  lab02's clock, reads `SINCE` as UTC, and prints `unreadable` on a failed read.
- **`verify` passed with no heartbeat time.** An absent `last_heartbeat` in
  both reads compared equal. It now needs a valid time in both.
- **Crash instead of a record.** A non-object JSON reply or a 300 s `vm.sh`
  timeout raised an uncaught exception in `m1_live.py`/`node_revoke.py`. Both
  are now read failures (retried inside a poll, recorded on timeout).
- **An unanswered create record skipped the inventory guard** (Codex review
  P2). vmctl persists `request-<R>.json` before sending, so a create that failed
  before admission left a record; the retry skipped the check and could create
  a second live machine if another had appeared meanwhile. `vm.sh` now skips
  the check only when the record holds the server's answer (`response` or
  `rejection`), read without following symlinks.
- **Isolation.** `operator_config.py`, `m1_live.py` and `node_revoke.py`
  refuse unless run with `-I`; the `#!/usr/bin/env python3` shebang would
  otherwise run them unisolated.
- **Test flake.** The `gate pass is -60` assertion failed when the second
  turned between writing and checking (`-59`).

Confirmed, no change: `vmctl user node-revoke --node N --confirm N` is in
release `f0544afa` (`cmd/vmctl/user_node_admin.go`), prints
`{"node_id":N,"revoked":true}` and takes no `--timeout`; `vm.sh` flag values
cannot start with `-`; vmctl's state lock and request records make two
concurrent `create` calls with the same request one machine.

## Next steps (each needs its own review)

1. The reviewer fills the `<pinned at merge>` rows from the merge commit.
2. A rerun-6 task: a new rerun directory and config with a new `M1_REQUEST`,
   restaged and revalidated, under the new gate and slot.
3. Only if that run passes: follow-on B with `m1_live.py`, reported per step.
4. Step C only after B passes, with explicit approval. Alternatively, a
   reviewed fresh install that includes #407 removes the rotation slot
   altogether.
