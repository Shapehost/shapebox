# Transactional VM admission — M2 preparation

This admission increment passed final source-bound verification; [PR #30](https://github.com/Shapehost/shapebox/pull/30) merged `3f5210c` after review of `5e425a7`. See the [report](../reports/m2-machine-admission-2026-11-07.md). Admission records `desired: running` and `observed: pending`. There is no dispatcher or general VM runtime in this increment, so a successful admission response does not mean a guest exists or is running.

An administrator declares node budgets and project quotas. Each project quota has a mandatory `Pool` and permits exactly that pool. Creating from a template in another pool returns `ErrUnauthorized`; changing a quota pool while reservations remain outstanding returns `ErrConflict`. These are operator-selected allocation limits, not measured physical-capacity certification. Reservations account for vCPU, guest memory plus runtime overhead, and disk plus snapshot headroom. The immutable template must identify the exact artifact set covered by an active pool policy. Current smoke qualification validates that exact artifact set at its tested configuration; it does not validate arbitrary generalized resource profiles.

The admission transaction authorizes the project, locks the relevant node budget/project quota and policy/readiness state, and checks current effective readiness. It atomically creates machine intent, assignment, reservation, durable operation and outbox entry. Exact idempotent replay returns the original admission; reuse with a different request conflicts. No partial machine, orphan reservation or event may survive a failed transaction.

## Required acceptance

Prove concurrent requests cannot exceed node budgets or project quotas, including memory overhead and snapshot disk headroom. Cover insufficient CPU/memory/disk independently, invalid/overflowing resource values, absent budgets, inactive or mismatched policy/template, stale/revoked node, cross-project authorization and exact/conflicting idempotency. Test budget/quota updates and policy revocation racing admission under the same lock discipline. Existing reservation totals must not be bypassed by lowering a budget or changing a template.

Verify transaction rollback leaves no machine/assignment/reservation/operation/outbox fragments, and restart/retry does not duplicate allocation. Response and UI text must show pending observed state and an admitted operation, never a running machine. Source-bound PostgreSQL concurrency tests and actual API authorization/replay evidence are required before marking this slice verified.

## Runtime and release boundary

The next slice must deliver commands with assignment epoch, generation and operation identity to the selected host. Before launch, the host must independently recheck actual capacity, artifact identity, resource profile and current command authority, then persist owned runtime intent and reconcile restart/lost replies. Reservations may be released only after verified termination/cleanup; lease or heartbeat expiry is not proof that a runtime stopped. No automatic cross-host reassignment of ambiguous execution is allowed.

M2 still requires general start/inspect/stop/delete, restricted tenant networking, immutable template delivery, durable user-visible lifecycle events, two-host scheduling and project isolation. Original M0 qualification, remaining M1 packaging/authentication/recovery and later M3–M7 gates remain open. This bounded preparation does not waive prerequisite exit gates.

## Validation progress

Initial run `service-split-33d7c7571089` passed with cleanup before the final project-to-pool boundary fix. It is retained as earlier-revision evidence, not acceptance of the corrected boundary. Final run `service-split-e31048288c15` passed with cleanup and 174 matching hashes. Operator-declared capacity and observed-pending semantics remain unchanged. The next product increment is persistent Linux lifecycle execution with local admission rechecks and fenced reconciliation.

Final live acceptance admitted two machines with observed state pending, returned exact replay and rejected a third with `no_capacity`. Budget reduction, maintenance state, revoked policy and CSRF negatives passed. Final race tests passed for machines (15.676 s), HTTP (3.701 s) and migrations (11.869 s); the unchanged operations package passed its earlier race check (6.161 s), and final vet passed. The initial run remains separate from the final explicit-pool-boundary revision.

The 08:38:37Z parent observation retained eight baseline container identities and normalized firewall rules, with the existing rtkit discrepancy at 54/55 baseline services. No dispatcher or tenant boot was exercised. Next is immutable command delivery and persistent Linux start/inspect/stop with reconciliation. M2 is partial and M1/original M0 gates remain open.
