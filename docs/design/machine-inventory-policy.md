# Machine inventory and policy

[X06](../plans/completion/integrations.md#x06) reviews what a project
client can establish from existing reads. Keep the v1 response shapes and
authorization checks. The [server client proposal](server-client-trust.md)
does not grant machine inventory or lifecycle authority. A separate grant
and compatibility review would be needed before exposing these reads to
another service.

## Reconcile a machine

1. Read `GET /v1/projects/{project}/machines?view=active&limit=100` as a
   current project member. Follow `next_after` with the same project and
   view. [Pagination](api-compatibility.md#inventory-pagination) uses
   independent reads. Restart the scan to catch earlier inserts. Recheck a
   missing machine with `?id={machine}` alone, which includes history. An
   empty page or a lost permission cannot prove cleanup.
2. Compare `desired_state` with `observed_state`, `observed_at`,
   `observed_revision`, `generation` and `runtime_current`. The
   [inventory](../../internal/machines/admission.go) keeps a machine active
   until its observed state is deleted. A suspended or stopped machine can
   still hold storage. The template ID identifies configuration. The list
   provides no general balance of available CPU, RAM or storage.
3. Keep the original `operation_id` separate from `current_operation_id`
   for the incarnation and `lifecycle_operation_id` for the projected
   action. The latter can fall back to the current operation. For example,
   an ordinary delete has its own lifecycle ID while the stopped
   incarnation retains its current ID. Read the corresponding
   `GET /v1/projects/{project}/operations/{operation}` and check `ProjectID`,
   `ID`, `Action`, `Status` and `Revision`. Reconcile a changed generation
   or action before applying a result. Keep raw operation payloads private.
4. Use only reported failure classes. A [VMM exit](../../internal/machines/vmm_exit_integration_test.go)
   can coexist with observed running state and unchanged reservations.
   `checkpoint_damage` and `suspend_abortable` describe specific recovery
   conditions. An absent field leaves the cause unknown. A control hint
   conveys no permission. Each action rechecks authority and eligibility.
   Capacity and quota refusals can occur even after a successful read.

## Distinguish suspension from release

| Evidence | Client conclusion |
|---|---|
| Idle and maximum runtime deadlines absent | No current deadline is reported. Both policies are opt-in. A non-running machine can also have no deadline. |
| Live keepalive for the current generation | Idle suspension can be deferred. The maximum runtime deadline remains independent. Inventory reads and passive viewing do not record activity. |
| Lease expired and idle deadline reached | Renewal can fail. The coordinator serializes activity and suspension. Desired suspended with observed running and a checkpoint hold means work is pending. No deletion follows from lease expiry. |
| Suspension observed | Idle suspension allows eligible wake. User and maximum runtime suspensions require explicit resume. Capacity refusal leaves the checkpoint held. |
| Desired deleted, observed stopped | Cleanup is pending. A rejected completion keeps the reservation and the same pending operation. Reconcile and replay the original delete key after an uncertain reply. A pending operation alone cannot identify which cleanup step failed. |
| Ordinary deletion completed | The [accepted receipt](../../internal/machines/deletion.go) advances the observed revision and releases the machine reservation in the same transaction. An identical completion replay leaves both unchanged. Other resources such as retained snapshots have independent lifetimes. |

The machine-scoped [idle-policy read](../../internal/machines/idle.go)
requires a live controlling principal. A viewer can read inventory without
this additional authority. Use the [idle and wake rules](../idle-wake-orchestration.md)
for suspension reasons, bounded leases and authenticated activity. There
is no automatic machine deletion lease in this contract. A new expiry
policy would need separate authorization, an explicit action, a decision
under the machine lock, and durable evidence of release.

## Evidence and gaps

The [deletion cursor test](../reports/x06-inventory-cursors-2026-12-14.md)
continues an active scan after the cursor machine moves to history. The
history scan sees a later move ahead of its cursor. A fresh scan or exact
lookup finds the machine that moved behind it.

The [policy tests](../../internal/machines/inventory_policy_integration_test.go)
compare exact and paged reads with operation and reservation rows through
a wrong-profile completion, retry and accepted replay. They also expire a
keepalive using database time and check that repeated reconciliation admits
one suspension while compute and disk remain held. Existing
[HTTP inventory](../../internal/httpapi/api_compatibility_integration_test.go),
[store paging](../../internal/machines/inventory_page_integration_test.go)
and [idle tests](../../internal/machines/idle_integration_test.go) cover
changing membership, concurrent activity, maximum runtime and refused wake.

A generic cleanup failure reason, per-resource release timestamp and
future placement guarantee cannot be derived from this list. If an
independent client needs more, first define a project-scoped read with
typed, observed reasons and separate compute and storage release evidence.
Omit host placement, assignment identities, raw receipts, session details
and private operation bodies from any delegated projection. This review
adds no endpoint, migration, external service or installed qualification.
