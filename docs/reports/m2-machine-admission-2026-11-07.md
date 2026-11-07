# Transactional machine admission and capacity reservations

Final installed-service/API run `service-split-e31048288c15` passed with cleanup. The control plane admitted two machines as `desired_state:running`, `observed_state:pending`, returned the same machine on exact retry and rejected a third request at the configured CPU budget. No tenant machine was dispatched or booted. Existing qualification microVM tests still ran separately to establish node readiness.

## Authorization and configuration

Browser endpoints retain session, same-origin and CSRF enforcement. Every store transaction rechecks current user and role state. Platform administrators configure budgets and immutable templates; project owners/admins/operators may create, and project viewers may list their own machines.

- `POST /v1/node-capacities/{node}`: `{vcpus,memory_mib,disk_mib,maintenance}`.
- `POST /v1/project-quotas/{project}`: `{pool,machines,vcpus,memory_mib,disk_mib}`. The single allowed pool is mandatory.
- `POST /v1/machine-templates`: `{key,spec:{name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib}}`. Overhead and snapshot headroom must be positive; resource values are bounded before arithmetic.
- `POST /v1/projects/{project}/machines`: `{key,template_id}`. HTTP202 returns `{machine,replayed}` with pending observed state.
- `GET /v1/projects/{project}/machines`: bounded project-authorized inventory.

Budgets are explicit operator declarations, not measured physical-capacity certification. A project's quota permits only its configured pool. Budget reductions below outstanding reservations and pool changes with outstanding reservations conflict. Templates are immutable, idempotently registered by administrators and bind an active approved artifact policy in the same pool. Template registration itself is not proof that arbitrary guest sizes are runtime-qualified.

## Transaction boundary

Admission authorizes the project before replay. An exact project/action/key replay returns the original admission without another reservation; changed request input conflicts. New admission locks the project quota, template and artifact policy, selected node and node budget. After lock acquisition it reevaluates effective Linux readiness, current node generation, exact artifact manifest, pool and maintenance state.

Reservations charge conservative vCPU totals, guest memory plus per-VM overhead, and disk plus snapshot headroom. Unreleased reservations count even while machines remain pending. The transaction commits machine intent, assignment identity/epoch, reservation, durable operation and outbox event together. A composite foreign key binds reservation node/project to its machine assignment. The immutable event includes machine/operation/assignment IDs, generation, node generation, template, exact artifact manifest and reserved resources.

Policy revocation and administrative budget changes serialize with admission. Candidate locking may conservatively return no capacity under contention; clients can retry the same key. This implementation does not release reservations on timeouts or heartbeat loss. There is no dispatcher, automatic reassignment, runtime adoption or execution command consumer in this increment.

## Validation

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/machines ./internal/httpapi ./migrations ./internal/operations ./cmd/control-plane
go vet -tags=integration ./internal/machines ./internal/httpapi ./migrations ./internal/operations ./cmd/control-plane
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification --readiness-policy --machine-admission
```

Initial focused suites passed. After adding the explicit project-pool boundary, affected machine/HTTP/migration race suites passed in 15.676, 3.701 and 11.869 seconds, with final vet and control-plane build successful. The unchanged operations suite passed in 6.161 seconds. Python syntax and diff checks passed.

Real PostgreSQL tests cover concurrent requests within and across projects, quota across multiple node fixtures, exact concurrent replay, conflicting input, viewer/disabled/foreign-project denial, positive overhead and snapshot charges, wrong project pool, stale/expired/revoked/mismatched node policy, maintenance, budget-lowering races and committed policy revocation. An injected outbox failure proves rollback leaves no machine, reservation, operation or event. HTTP tests cover authentication, CSRF, viewer listing versus mutation, cross-project access and rejection of client-supplied node assignment fields.

The [final live evidence](evidence/m2-machine-admission/service-split-e31048288c15.json) proves admission through real browser-session HTTP against a genuinely qualified lab node, exact replay, pending inventory, CPU-capacity refusal, forbidden budget reduction, maintenance and revoked-policy refusal. [174 source/module/SQL/harness hashes](evidence/m2-machine-admission/tested-source-sha256.json) match final tested files. The [initial passing run](evidence/m2-machine-admission/service-split-33d7c7571089.json) is retained before the explicit project-pool permission fix and is not final-source proof.

## Preservation and next gates

All runtime activity stayed in the isolated VM. The [read-only parent observation](evidence/m2-machine-admission/parent-observation.json) preserves eight container ID/name pairs and normalized firewall rules. The existing rtkit discrepancy remains 54/55 baseline services, with uuidd additionally running. No parent service was changed.

Next is authenticated delivery of the immutable assignment and persistent Linux start/inspect/stop with host-side capacity checks, durable ownership and restart reconciliation. Dispatch must recheck current authorization/readiness/generation; admission cannot certify future execution. Reservation release requires verified termination and cleanup. Tenant networking, dashboard lifecycle, resource-profile qualification, safe retention, original M0 independent-host/object-store/Android/active-I/O gates and remaining M1–M7 work stay open.

[PR #30](https://github.com/ccycv/agents-cloud/pull/30) merged as `3f5210c` after review of `5e425a7`. Admission remains desired-running/observed-pending; command delivery and runtime execution are subsequent increments.
