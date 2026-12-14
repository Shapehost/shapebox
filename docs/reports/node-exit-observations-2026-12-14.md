# Classified VMM exit observations, 14 December 2026

At `e462ff6e1`, [node reconciliation](../../internal/nodeclient/vmm_exit.go)
reports the first observed exit class for an operation to a local counter
before sending the observation to the control plane. Both reconciliation
paths use the same in-process record. The counter remains available if
the control plane is unreachable. The caller retains the original helper
lookup failure. No machine state, reservation or recovery policy changes.

[Panel 17](../../packaging/grafana/node-agent.json) shows lookup classes
and shutdown outcomes separately. A stop receipt and a later lookup can
refer to the same process. Never sum them to estimate distinct deaths.
A class change, removal and later return of an operation to the inbox,
or a node-agent restart can lead to another observation.

## Reproduction and limits

- The macOS ARM64 node-agent package passed under the race detector in
  1.685 seconds. Three focused race runs verified the dashboard queries,
  the node series limit and each of the six labels. An invalid label
  produced no series and lookup left the stop-receipt counter untouched.
- The [node client](../../internal/nodeclient/vmm_exit_test.go) needs
  Linux openat2 for journal fixtures. Native macOS attempts failed that
  prerequisite. A Linux ARM64 test binary ran in a network-isolated
  Linux container with a read-only root and disposable temporary storage.
  All 30 top-level runs passed with `-test.run VMMExit -test.count=3`.
  An HTTP 503 and delayed retry produced two deliveries and one observation.
  A changed classification counted again. Removing the observer did not
  change reconciliation. This Linux run used no race instrumentation.
- Both packages passed native and Linux ARM64 vet. No installed guest
  was terminated and no alert threshold was chosen. OPS-10 still needs
  installed verification, guest readiness timings and measured thresholds.
