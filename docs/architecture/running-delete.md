# Running-machine deletion — verified bounded scope

Branch `codex/running-delete` extends Delete to a known running current incarnation through durable stop→delete orchestration. It does not weaken the helper's stopped-only deletion rule. Pending or unknown runtime ownership stays fail-closed.

A Delete request persists its immutable operation and chains an existing compatible stop operation or creates the required durable stop. Both stages bind the current head, assignment and generation. Delete authorization is unavailable before exact stopped proof; cold start is denied once delete intent exists. Reservations remain held until exact authenticated deletion completion. Late old-head proof cannot advance the chain or release current resources.

## Required acceptance

The `--running-delete` lab mode requires cold-restart setup and targets the actual generation-3 running guest. Stop only the node-agent while persisting Delete intent; verify premature delete grant and cold start are denied. Restart the control plane and node-agent, then prove automatic stopped→deleted completion, owned-resource cleanup and exact replay without double release. Do not stop the helper manually to make this flow pass.

Tests must cover concurrent Stop/Delete, reuse of an existing stop, proof-before-delete completion, partial failures, lost stop/delete acknowledgements and restart between stages. Verify immutable request replay and stale-generation rejection, while unknown/pending ownership remains blocked. Final run `service-split-8400aeb18dbc` passed cleanup and 237 matching hashes; PR #37 merged `b15ba0b`, reviewed `d11612c`. The [report](../reports/m2-running-delete-2026-11-11.md) records final source-bound evidence.

The fixed same-node/no-NIC profile remains. Persistent networking, user access, two-host scheduling and broader M0–M7 gates remain open.
