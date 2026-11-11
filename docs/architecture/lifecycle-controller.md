# Automatic desired-state lifecycle — verification pending

The opt-in `lifecycle_reconciliation` node run loop polls desired work using current node mTLS. A bounded round-robin batch of at most 32 items prevents one machine from monopolizing progress. This increment implements automatic desired-state create, stop and delete using existing trusted runtime boundaries; final source-bound run `service-split-a8d4b5f05557` passed cleanup with 228 matching hashes; PR #35 merged `5e3c358a3dbf33b09955e8075b51c280e6160372`, reviewed `64992732292685106ea52e06b62a2e6b7145327c`.

Create obtains fresh signed start authority and consumes the immutable admitted assignment. Stop has a separate durable operation and signed scope, with a durable node outbox delivering exact stopped proof. Delete uses the existing stopped-only deletion and tombstone path. Every side effect and report must remain bound to its operation, assignment and generation; retries cannot invent replacement identities or revive a terminal operation.

Stopping frees actual process memory after verified exit but conservatively retains both compute and disk reservations in control-plane accounting. Reservation release on stop and cold restart are still open gates; users must not infer that freed process RAM is newly schedulable capacity. Deletion releases reserved capacity only through its existing exact authenticated completion transaction.

No cold restart/new generation is implemented here. A terminal stopped start operation is not reused to relaunch a guest. No automatic cross-host failover, PID adoption or deletion of uncertain ownership is permitted. The fixed one-active/no-NIC runtime boundary remains.

## Acceptance required

Prove actual user desired-state create reaches running without manual runtime CLI, desired stop reaches stopped with exact durable stop completion, and desired delete reaches deleted through verified cleanup/tombstone. Exercise current mTLS authority, grant scope separation, lost replies and node restart, immutable outbox replay, stale proof denial, bounded fair polling and uncertain-runtime refusal. Verify reservations remain held after stop and release exactly once after delete.

Final full and affected race suites, vet, four builds and actual automatic lifecycle passed. Review's stop-outbox ordering blocker was fixed with regression coverage before the final run. The pending stop report drains before helper lookup, including changed desired state or unavailable helper. Root owns lab execution; see the report for exact timings and revision boundaries.

See the [verification report](../reports/m2-lifecycle-controller-2026-11-11.md). Full M2 and original M0/M1/M3–M7 gates remain open.
