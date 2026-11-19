# lab02 QGA payloads and operator helpers (M3 step 3 and persistent M1)

Shell payloads sent to lab02 only through the UUID-pinned QGA runner
(`qga.py <new-evidence-dir> < payload.sh`). Each run's report records the payload
SHA-256; a payload must be committed here before it is sent.

- `observe-state.sh`, `observe-settled.sh`, `observe-tunnel-closed.sh` — read-only;
  byte-identical to the rerun-2/rerun-3 payloads (`e53b9aa9…`, `9d8c364b…`, `449c3b7f…`).
- `observe-window.sh` — read-only journal window; the operator prepends `SINCE`/`UNTIL` assignments.
  The prepended lines are shell and are part of the sent payload, so the run
  report records the composed payload's hash as well. `observe-settled.sh` and
  `observe-window.sh` keep the fixed `--since` times of their runs.
- `observe-terminal.sh` — read-only; one machine's terminal session, ticket,
  incarnation and runtime-observation rows from the CP database (one `READ ONLY`
  transaction as the `postgres` OS user; no secrets printed), the node's
  readiness from the `node_inventory` view and its qualification times, plus the
  node, CP/helper, PostgreSQL and kernel journals for a window. The operator prepends
  `MACHINE`, `SINCE` and `UNTIL` (UTC); it refuses (exit 2, nothing read) unless
  `MACHINE` is 32 lowercase hex and the window (zero-padded UTC timestamps) is
  1..7200 s and in the past. The database section is bounded to 400 lines.
  Optional `DB=ac_m3_<12 hex>` (from the installation's `cp-prepare` receipt)
  selects the product database when more than one `ac_m3_` database exists;
  without it the payload refuses unless there is exactly one.
  Written for the [rerun-8 terminal diagnosis](../../../docs/reports/m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md).
- `observe-service-cgroups.sh` — read-only; nothing prepended. For the CP, node
  and helper units and the unrelated lab object store
  (`agents-cloud-local-object-store.service`): `systemctl show` (MainPID,
  ControlGroup, ActiveState, NRestarts, Delegate), the main process's
  `/proc/<pid>/cgroup`, PPid/Uid/Gid, argv, exe path and exe SHA-256, every
  cgroup in the unit's tree with its `cgroup.procs` and one PPid/Uid/Gid/exe
  line per member. It then lists every process in exactly the cgroups the
  step-4 teardown treats as owned (`OWNED`, equal to `ownedCgroups` in
  `internal/m3teardown/teardown.go`, each with its subtree) as `owned_processes`,
  and every other process in a cgroup naming `agents-cloud` or `user-999.slice`
  as `other_processes`. Never reads a process environment, configuration or
  secret. Printed lists are bounded (32 cgroups, 32 PIDs each, 64 owned and 16
  other process lines); both counts are complete. Written to confirm the cause of the 19 November teardown
  plan refusal (the helper runs in its delegated `supervisor` leaf) before
  re-planning: [fresh-cycle B.2r](../../../docs/runbooks/m3-lab02-fresh-cycle.md#b2r-rerun-after-the-refused-19-november-plan).
- `m1-restart-cp.sh` — **mutating**: restarts `agents-cloud-control-plane.service` only, then observes.
- `m1-restart-node.sh` — **mutating**: restarts `agents-cloud-node.service`, and
  `agents-cloud-helper.service` too only when no firecracker/jailer process
  runs. The helper unit keeps the default `KillMode=control-group` and every
  microVM runs in its delegated cgroup, so a helper restart kills live VMMs.
  Restarting the helper with a live machine needs its own review.
- `observe-revoked.sh` — read-only host evidence after node revocation (step C);
  the operator prepends a `SINCE` assignment (UTC), as for `observe-window.sh`.
  It refuses (exit 2, no evidence lines) unless `SINCE` parses and lies
  90..86400 s before lab02's clock, and a failed journal read prints
  `heartbeats_accepted_since=unreadable`, never `0`. It reports how the agent
  stopped as `node_agent_behaviour=`: `stopped_on_revocation` (releases with
  #472: the stop line, `revoked.json`, unit `inactive`, `NRestarts=0`),
  `exited_until_start_limit` (earlier releases: exit 1 until systemd's start
  limit leaves the unit `failed`; it also needs a node-agent binary without the
  #472 stop line and the control plane's `nodes.revoked_at` before every exit
  line and the start-limit line, because that exit line follows any refused
  control-plane request) or `unclassified`; it refuses neither. The optional
  `DB=` assignment selects the product database for the `revoked_at` read, as
  for `observe-terminal.sh`; without it the host must hold exactly one
  `ac_m3_` database, or that read is reported unreadable (and the
  older-release label is not given).

Both restart payloads print `date -u +%FT%TZ` immediately before `systemctl
restart`. That lab02-clock time is the `--restarted-at` that
`operator/m1_live.py rediscovered` compares with the control plane's
observation and heartbeat times, which come from the same host clock.

The observe payloads are read-only. The restart payloads change no
configuration, identity, packages or network, but each restart drops the
node's relays, and they are not idempotent in effect: every send restarts the
units again. Send each one once, after a passing workflow, under the
[execution order](../../../docs/runbooks/milestone-execution-order.md#serialized-lab02-sequence).

Every payload and helper is pinned by SHA-256 in
[the runbook](../../../docs/runbooks/m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins).
Before any later use, check the file against that pin; a changed file needs
review and a new pin first.

`operator/` holds the Mac-side helpers. They hard-code no run: every
run-specific path comes from one owner-only config file per rerun
([`operator.conf.example`](operator/operator.conf.example)), which
`operator_config.py` parses (never sources) and validates before any helper acts.
Each helper takes that config's absolute path as its first argument and refuses
(exit 2) on any invalid, missing, unknown or duplicate key.

- `run.sh <config>` — one pinned runner invocation. Refuses unless `WORK_DIR`
  does not exist (empty or not, a spent directory is never reused), `LOG_DIR`
  holds no earlier `run.*` files, the runner in `RUNNER_CHECKOUT` matches
  `RUNNER_SHA256`, and `RUNNER_CONFIG` names the configured vmctl pair and
  `STAGE_DIR/executor.py` with the digest from `staging-manifest.json`. It also
  refuses outside the start conditions (`operator_config.py --helper start`):
  a `gate-watch.sh` pass for this exact config at most 300 s old, and now
  60..`START_SLOT_S` s after a certificate rotation that the running
  `rotation-watch.sh` observed, with `now + EXPECTED_RUN_S + ROTATION_MARGIN_S`
  before the next predicted rotation. `docker info` must also reach the same
  Docker engine (name and MemTotal) that the gate pass names. These refusals claim nothing, so the same
  config can start in a later slot. `run.pins` records the decision.
- `gate-watch.sh <config> [max-seconds]` — read-only Colima memory-headroom gate.
  Every `GATE_INTERVAL_S` it reads the VM's hostname, `MemTotal`,
  `MemAvailable` and PSI memory (`colima ssh`), the Docker engine's name and
  `MemTotal` (`docker info`) and `docker ps`. The engine must be the VM that was
  read (same hostname and MemTotal), so another Colima profile or Docker
  context never passes, and a streak counts readings of one engine only.
  A reading passes with `MemAvailable >= GATE_MEM_FLOOR_MIB`
  (at least 2048), PSI `full avg10` 0.00 and `some avg60` below
  `GATE_PSI_SOME_AVG60_MAX`. Any read error fails the reading. Other projects'
  containers are logged as evidence. They block only with `GATE_MODE=strict`,
  which also blocks any container outside `GATE_ALLOW_CONTAINERS`.
  `GATE_READINGS` consecutive passing readings write `LOG_DIR/gate.passed`,
  which names the config digest and the engine.
  A new gate run first deletes any earlier pass.
- `rotation-watch.sh <config> [seconds]` — read-only node view through `vm.sh`.
  It logs expiry changes to `rotation.log` and keeps `rotation.current` (every
  15 s poll) and `rotation.last` (the last rotation it saw happen) for `run.sh`.
- `sampler.sh <config>` — read-only 30 s sampler, started by `run.sh`.
- `vm.sh <config> <role> <action> [--flag value ...]` — `vmctl user` with the
  configured origin, CA and `state-<role>`, restricted to an allowlist:
  read-only `session`, `projects`, `templates`, `machines`, `operation`, `watch`,
  `nodes`, `node-maintenance-plan`, and two mutations:
  - `delete --project P --machine M --request R --confirm M`. The confirmation
    must repeat the machine ID.
  - `create --project P --template T --request R --confirm R`. This is the
    persistent-M1 machine only. The role must be `M1_ROLE`, and `P`, `T` and `R`
    must be `M1_PROJECT`, `M1_TEMPLATE` and `M1_REQUEST-create`. Unless vmctl's
    record of that request already holds the server's answer (a pure replay;
    vmctl sends nothing), the project's inventory is read first, and every
    machine in it must be deleted. vmctl writes the record before sending, so
    a record without an answer (a retry after a failed send) is checked too.

  Every other action, connection override (`--origin`, `--ca-file`,
  `--state-dir`, `--dev-loopback`) or unlisted flag is refused before vmctl runs.
  `node-revoke` is never on this allowlist.
- `m1_live.py <config> <step>` (run as `/usr/bin/python3 -I`) — persistent M1
  follow-on B, only after a passing workflow run of the same config. It runs
  the steps `precheck`, `create`, `running`, `rediscovered cp`,
  `rediscovered node`, `delete` and `settled`, with every product call going
  through `vm.sh`. Each step records `LOG_DIR/m1/<step>.json` once, with its
  own pass or fail outcome. `settled` writes `LOG_DIR/m1/b.result`. `precheck`
  refuses when vmctl already holds a request record for `M1_REQUEST-create` or
  `-delete` (vmctl would replay an earlier create instead of creating).
  Rediscovery counts evidence only from the second after the payload's
  truncated `date -u` restart time.
- `node_revoke.py <config> revoke|verify` (run as `/usr/bin/python3 -I`) —
  persistent M1 step C. It is **irreversible** and defined here, not yet
  performed. It refuses unless `b.result` is `pass`, the machine is settled, the
  node is ready and drained, `--node` and `--confirm` both equal `M1_NODE`, and
  `--acknowledge-irreversible` is given. It runs `vmctl user node-revoke` at
  most once per rerun. `verify` needs the node's `last_heartbeat` to be a valid
  time in both reads; a missing one is not evidence that heartbeats stopped.

`operator_config.py`, `m1_live.py` and `node_revoke.py` refuse to run unless
Python is in isolated mode (`/usr/bin/python3 -I`).

`scripts/lab/test_m3_lab02_operator_helpers.py` covers the validation, the
gate and slot refusals, the spent-directory refusals, the allowlist and the M1
steps, all with fakes. It needs about 3.5 minutes, because some gate and
rotation tests wait out real 15–30 s intervals. The rerun-4 bytes of these helpers (which
hard-coded that run's directories) remain at merge `930cfc6a`.
