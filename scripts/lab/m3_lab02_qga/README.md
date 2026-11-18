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
- `m1-restart-cp.sh` — **mutating**: restarts `agents-cloud-control-plane.service` only, then observes.
- `m1-restart-node.sh` — **mutating**: restarts `agents-cloud-node.service`, and
  `agents-cloud-helper.service` too only when no firecracker/jailer process
  runs. The helper unit keeps the default `KillMode=control-group` and every
  microVM runs in its delegated cgroup, so a helper restart kills live VMMs.
  Restarting the helper with a live machine needs its own review.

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
  `STAGE_DIR/executor.py` with the digest from `staging-manifest.json`.
- `gate-watch.sh <config> [max-seconds]` — read-only Colima quiet gate (every 180 s).
- `rotation-watch.sh <config> [seconds]` — read-only node view through `vm.sh`.
- `sampler.sh <config>` — read-only 30 s sampler, started by `run.sh`.
- `vm.sh <config> <role> <action> [--flag value ...]` — `vmctl user` with the
  configured origin, CA and `state-<role>`, restricted to an allowlist:
  read-only `session`, `projects`, `templates`, `machines`, `operation`, `watch`,
  `nodes`, `node-maintenance-plan`, and one mutation, `delete --project P
  --machine M --request R --confirm M` (the confirmation must repeat the machine
  ID). Every other action, connection override (`--origin`, `--ca-file`,
  `--state-dir`, `--dev-loopback`) or unlisted flag is refused before vmctl runs.

`scripts/lab/test_m3_lab02_operator_helpers.py` covers the validation, the
spent-directory refusals and the allowlist with fakes. The rerun-4 bytes of these
helpers (which hard-coded that run's directories) remain at merge `930cfc6a`.
