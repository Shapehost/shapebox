# Pool and operator APIs

[X10](../plans/completion/integrations.md#x10) reviews how a team responsible
for one host pool could diagnose placement failures and plan drains without
seeing another team's hosts or tenant workloads. **Keep delegation disabled.**
Today a pool is a free-text placement label. A platform administrator can
inspect nodes across pools. Project owners and operators have no such grant.
[X02](delegated-sessions.md) proposes only a single operation status read.

## Current compatibility contract

| Surface | Effective authority and behavior |
|---|---|
| [Node inventory](../../internal/httpapi/nodes.go) | Administrator GET `/v1/nodes` spans pools. Use [bounded pagination](api-compatibility.md). Adding `pool` to a paged request returns 400. Treat names and capabilities as untrusted. |
| [Enrollment](../../internal/enrollment/store.go) | Administrator POST `/v1/node-enrollments` binds pool and 60–3600 second TTL to issuer and key. The first reply carries the secret. An exact retry returns metadata and `token_available=false`. A changed pool or TTL conflicts. Cancel a lost issuance before replacing it. The separate node redemption route takes the ticket and CSR without browser credentials. |
| [Placement](../../internal/machines/admission.go) | Project authority, quota pool, template pool and active artifact policy must agree. Eligible nodes require configured available capacity, current Ready Linux microVM inventory, qualified generation, matching artifacts, runtime profile and network. A heartbeat or certificate alone is insufficient. |
| [Drain assessment](../../internal/machines/node_maintenance.go) | Administrator GET `/v1/nodes/{node}/maintenance-plan` returns a consistent assessment. It includes machine and project IDs and can include checkpoint provenance and transition actor. More than 1,000 machines prevents a complete plan. This privileged response cannot be forwarded to a scoped operator. |
| [Mode change](../../internal/machines/node_maintenance_mode.go) | Administrator POST `/v1/nodes/{node}/maintenance-mode` compares `from` and `to`. Enter draining or cordoned from active or switch between them. The latest exact transition can replay. Missing capacity returns a typed conflict. |
| [Reactivation](../../internal/machines/store.go) | Administrator capacity configuration can clear maintenance. It checks resource evidence and usage and records a capacity audit event and mode change. Placement still rechecks qualification. |
| [Revocation](../../internal/httpapi/nodes.go) | Administrator POST `/v1/nodes/{node}/revoke` can return 409 `checkpoint_holds_remain`. Explicit acceptance or the compromised-node exception can leave charged holds and an auditable record. Revocation by itself establishes neither runtime exit nor safe disk disposal. |

### Interpreting a refused create

For a fresh ordinary create, missing or exhausted project quota yields 409
`quota_exceeded`. A valid template from a different quota pool yields 403
`unauthorized`. Admission charges vCPUs, memory plus overhead and disk plus
snapshot allowance. It checks project usage and rechecks node fit under locks.
The machine, reservation, operation and outbox event commit together.

A 409 `no_capacity` can mean missing qualification, stale inventory, maintenance,
an incompatible template, insufficient resources, more than 1,000 candidate
nodes or exhausted contention retries. Never infer a specific cause or free
inventory from this response. Keep existing project responses stable. A future
operator view should report counts by reason within one authorized pool,
including an unknown category, measurement time and policy version. Label these
as current observations. Retrospective attribution requires durable admission
evidence. Suppress tenant IDs, resource names, private manifests, raw capability
payloads, credentials and audit details.

### Drain and removal

Draining refuses new placement while allowing an eligible bound machine to
resume on its host for orderly shutdown. Full cordon refuses that resume.
Both modes permit explicit stop and delete subject to their own checks.
A stale heartbeat leaves ambiguous runtimes and reservations bound. Reconcile
with fresh evidence or verified fencing. Never relocate a RAM checkpoint.
Re-read the plan after each action. Even a drained runtime can leave stopped
disks and other durable obligations. Check retained storage, checkpoint holds,
publication dependencies and teardown authority before host removal. Preserve
the [revoked-node release rules](checkpoint-revoked-node-release.md). A return
to active is a new audited decision. It cannot undo deletion or restore a
revoked identity.

## Proposed scoped authority

1. Introduce immutable pool IDs with a reviewed mapping from existing labels.
   Bind the registered client, person, explicit pool, role generation and exact
   action. Start with sanitized inventory and assessment reads. Keep issuance,
   mode changes, capacity, policy, revocation and host cleanup separately
   controlled. Require fresh step-up for any later approved mutation. Preserve
   local administrator recovery and server-side browser protections.
2. Check live assignment, grant, audience and pool ownership on every page,
   retry and action. Scope the query before pagination. Reject wrong-pool
   identifiers like missing ones. Lock and recheck ownership and lifecycle
   generation before a mutation commits. Invalidate outstanding authority on
   reassignment, including unredeemed tickets. No cross-pool fallback.
3. Serialize role changes and disablement against the pool's recovery roster.
   Refuse loss of the last enabled operator. Provide an audited, locally
   authenticated platform recovery path to appoint a replacement after lockout.
   Existing [account disablement](../../internal/auth/provisioning.go) protects
   platform administrators and sole enabled project owners. There is no pool
   roster today.
4. Keep quotas, reservations and node readiness authoritative in the core.
   Refresh eligibility before each admission. Never release a reservation based
   on an operator estimate. Keep ticket issuance and node redemption separate.
   Require explicit audit attribution and atomic rollback on audit failure.
   Disable the optional listener and revoke outstanding grants during rollback
   while retaining existing records and local administration.

## Evidence and limits

The [HTTP test](../../internal/httpapi/pool_operator_integration_test.go)
checks two project owners, an administrator, ticket replay and pool binding,
inventory and an unqualified new node. The
[placement test](../../internal/machines/pool_operator_integration_test.go)
uses two pools with matching approved artifacts. During drain and stale
heartbeat the first project keeps its reservation and cannot spill into the
other pool. The second project can use its own template. The test verifies
the audited return to active and retries a refused key after freshness returns.

Run against an isolated PostgreSQL database using `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -count=1 -tags=integration \
  -run '^Test(PoolOperator|NodeMaintenancePlanDrain|NodeDrainMode|AuditNodeMaintenance|PartitionedNodeRuntime|SchedulingParallelCreatesRace|RedeemExpiresAfterLockWait|CancelTicket|QualificationEpochReplay|AuditNodeRevoke|AuditEnrollmentTickets|DisableAccountRevokes|NodeAdminAuthorization|PasswordRecoveryEligibilityAndRollback|NodeRevokeCheckpointHoldGate)' \
  ./internal/machines ./internal/httpapi ./internal/enrollment ./internal/auth
```

These tests exercise existing core boundaries. The admission race checks database
serialization during drain. Installed drain under sustained load remains open. Before enabling scoped access, race
pool moves, role removal, ticket expiry and revocation against reads and writes
across replicas. Prove last-operator recovery, rollback after interrupted
migration and installed host removal with retained obligations. Verify existing
CLI and browser behavior with the integration both disabled and enabled.
