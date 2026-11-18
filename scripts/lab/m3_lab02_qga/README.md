# lab02 QGA payloads (M3 step-3 rerun 4 and persistent M1)

Shell payloads sent to lab02 only through the UUID-pinned QGA runner
(`qga.py <new-evidence-dir> < payload.sh`). Each run's report records the payload
SHA-256; a payload must be committed here before it is sent.

- `observe-state.sh`, `observe-settled.sh`, `observe-tunnel-closed.sh` — read-only;
  byte-identical to the rerun-2/rerun-3 payloads (`e53b9aa9…`, `9d8c364b…`, `449c3b7f…`).
- `observe-window.sh` — read-only journal window; the operator prepends `SINCE`/`UNTIL` assignments.
- `m1-restart-cp.sh` — restarts `agents-cloud-control-plane.service` only, then observes.
- `m1-restart-node.sh` — restarts `agents-cloud-helper.service` and `agents-cloud-node.service`, then observes.

No payload changes configuration, identity, packages or the network.

`operator/` holds the Mac-side rerun-4 helpers, byte-identical to the copies run
from the private run directory: `vm.sh` (ordinary `vmctl user` wrapper),
`gate-watch.sh` (Colima quiet gate, every 180 s), `rotation-watch.sh` (read-only
node view, logs each `certificate_expires_at` change), `sampler.sh` and `run.sh`
(one pinned runner invocation into a new work directory).
