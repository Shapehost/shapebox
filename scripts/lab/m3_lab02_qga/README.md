# lab02 QGA payloads (M3 step-3 rerun 4 and persistent M1)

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

`operator/` holds the Mac-side rerun-4 helpers, byte-identical to the copies run
from the private run directory: `vm.sh` (ordinary `vmctl user` wrapper),
`gate-watch.sh` (Colima quiet gate, every 180 s), `rotation-watch.sh` (read-only
node view, logs each `certificate_expires_at` change), `sampler.sh` and `run.sh`
(one pinned runner invocation into a new work directory). They hard-code the
rerun-4 private directory and runner worktree, so a later run needs reviewed
copies with new pins. `vm.sh` passes any `vmctl user` action, including
mutating ones.
