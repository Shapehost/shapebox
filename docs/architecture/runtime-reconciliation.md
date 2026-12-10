# Runtime observation reconciliation — pending verification

This increment builds on persistent runtime [PR #32](https://github.com/Shapehost/shapebox/pull/32), merged `d0b07244edae38b3978f934dd717ee5e9bd32b80`, reviewed `44513466459feaa8e85cd1b56d5b76a182613ac8`. Final source-bound reconciliation run `service-split-eb9c81f5efd9` passed cleanup with 205 matching hashes; PR #33 merged `1ac16cb`, reviewed `6669943`.

Node reports must originate from actual helper status bound to the immutable command digest, machine/operation/assignment, node identity, assignment epoch and machine generation. A successful historical startup receipt proves that launch once succeeded; it does not prove current liveness after helper restart. Unknown or uncertain ownership cannot be reported as a currently running child.

Before transmission, the node writes the complete immutable observation into a protected durable outbox. Exact retries use the same observation identity and body. Lost replies and node restart must replay that report rather than invent a later observation or discard terminal evidence. Delivery acknowledgement removes or retires local pending work only after durable remote acceptance is known, according to the implemented retention contract.

The control plane authenticates current node identity and assignment and applies monotonic observed-state transitions. A delayed historical running report cannot revive a stopped machine. Repeated identical terminal observations replay their original result; conflicting content or stale assignment/generation fails. A late running report after stopped is accepted as immutable history with `applied: false`; it does not revive observed state. Running status must be distinguishable from stale historical startup evidence and from uncertain state.

Observed-state update, the corresponding durable operation transition and event publication must commit atomically. Partial event/operation changes on transaction failure are forbidden. Completing create requires actual qualified runtime evidence, not command ACK. Stop evidence may complete the appropriate operation only under its defined lifecycle contract. No desired-state rewrite may occur merely because a report arrives.

All reservations remain held even when stopped, until a separate verified delete workflow releases them. This intentionally conservative slice does not implement capacity reclamation, new-generation restart, arbitrary reassignment or automatic failover. The next delete contract must verify runtime exit and owned disk/resource removal before releasing reservation accounting.

## Acceptance required

Verify actual helper-inspected running and stopped reports, bound immutable identities, durable outbox retry after lost response/restart, exact replay and conflict rejection. Race running and stopped delivery and prove terminal monotonicity. Test foreign node/certificate, revoked identity, old assignment/generation, malformed evidence and rollback of state/operation/event mutations. Restart the helper and ensure a historical running receipt cannot substitute for current owned-child liveness.

Final runtime evidence must show the control plane's observed state and operation/events alongside the helper facts, while reservations remain allocated. Original M0 qualification, remaining M1, general M2 networking/delete/two-host behavior and M3–M7 remain open.

## Implemented contract — verification pending

`RuntimeObservation` carries `key`, operation identity, command hash, `ObservedAt` and helper status. The immutable control-plane receipt includes `reported_state`, `observed_state`, `applied` and `reservations_held`. `runtime_current` requires a running observation no older than two minutes plus fresh node heartbeat and matching valid generation/certificate. It is a freshness indicator, not physical attestation or protection against a dishonest node.

Create operation success requires complete historical startup proof. A clean failed startup that reaches stopped results in failed create; existing terminal operation state is preserved. Subsequent terminal observations cannot rewrite the original operation outcome. Reservations remain held.

The node keeps an atomically replaced per-operation report file containing report and ACK, bounded to 1,024 operations. It flushes a pending report before requesting newer helper status. Running refreshes have a minimum 15-second interval and terminal reports deduplicate. Safe cleanup covers abandoned unpublished temporary files; it does not discard published pending evidence.

`RuntimeCommand` reports its result automatically and checks helper lookup before obtaining a new grant when an operation is already owned or terminal. Helper lookup distinguishes absent from uncertain ownership; it can inspect historical other-operation state while a runtime is active under the appropriate workspace lock. Existing/terminal history never authorizes a new launch.

Configuration `runtime_reconciliation` opts the node run loop into reconciliation after heartbeat. An explicit `runtime-reconcile` CLI is also provided. Fresh tests/vet and final live evidence passed. See the [verification report](../reports/m2-runtime-reconciliation-2026-11-07.md).
