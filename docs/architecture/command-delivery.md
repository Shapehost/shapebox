# Immutable machine command delivery

Final tests and live verification passed after fixing an inbox-directory parent-fsync retry gap; see the [report](../reports/m2-command-delivery-2026-11-07.md). PR #31 merged `f2c5fd8d1844e5c290b262f50e0d7abf09657312`, reviewed `f74543d9a256b79e15eeda9d4e3ed1f726d7281f`. It delivers admitted machine assignments to the assigned node without executing them. Machine observed state remains pending; an acknowledgement is receipt evidence only.

A shared typed command envelope binds machine, operation, assignment, node identity, node-generation digest, assignment epoch, machine generation, immutable template/artifact set and reserved resources. Its canonical JSON digest identifies the immutable command independent of object-key ordering. The current action is `machine.create`; future lifecycle actions need their own reviewed contracts.

The control plane authenticates current node mTLS identity and checks assignment, generation, current Linux readiness, active pool artifact policy, quota pool, maintenance state and retained matching reservation before initial delivery/acknowledgement. A historical exact ACK may replay its immutable original receipt under current certificate authorization without treating it as fresh execution authority. Conflicting hashes and another node's identity must fail. Revoked identity must not retrieve historical acknowledgement by bypassing authentication.

The explicit node `receive-command` path durably writes the complete canonical immutable command to its protected inbox before sending ACK. The inbox is bounded to 1,024 entries; saturation must refuse receipt rather than silently evict unexecuted work. Exact retry reuses the same file and digest. The control plane may stop returning acknowledged commands, so future execution must consume local durable inbox entries across process restart independently of command delivery polling.

Acknowledgement scope is `assignment_received`, with `executed: false`. It does not mark a machine running, complete its create operation or release capacity. No dispatcher, general tenant boot, stop or deletion is provided here.

## Acceptance required

Test command validation and canonical digest, exact/conflicting replay, local durable-save failure before ACK, lost ACK response, process restart, full inbox refusal and malformed/tampered state. Verify cross-node certificate denial, concurrent duplicate ACK, revoked identity, and readiness/generation/policy/maintenance changes between fetch and first ACK. Migration upgrade must preserve existing admissions/reservations. Actual installed-agent delivery must retain the exact inbox and replay evidence while machine state stays pending.

Next implement persistent Linux start/inspect/stop against that inbox, with host-local capacity/profile rechecks, durable runtime ownership, assignment fencing and restart reconciliation. Revalidate execution authority at launch rather than treating a historical delivery receipt as perpetual permission. Verified cleanup is still required before reservation release; uncertain execution cannot be reassigned automatically.
