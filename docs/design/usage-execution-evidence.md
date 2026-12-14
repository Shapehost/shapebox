# Usage and guest execution evidence

[X12](../plans/completion/integrations.md#x12) covers two questions an independent client might ask. How much capacity did a project reserve over a period? What happened to a particular guest command? The answers have different sources, access requirements and retention periods. Commercial pricing and workflow decisions stay with the consumer.

## Current visibility

Use the [v1 compatibility rules](api-compatibility.md) and [server-client trust model](server-client-trust.md). No additional principal, grant, route or permission is introduced here.

| Evidence | Access and limits |
| --- | --- |
| Machine inventory | Project members, including viewers, can read the current incarnation, observed state, runtime timestamps and reported hold indicators. A stale observation or absent stop time cannot prove continuous execution. |
| Project usage history | No v1 project usage route exists. Internal reservation rows support admission and release accounting. Repeated inventory reads can miss transitions. |
| Job start, status, cancellation and exact retry | Current project owner, admin or operator. A platform administrator also needs project write membership. A valid but inaccessible job, unknown job or wrong project or machine returns 403 `unauthorized`. An accepted retry can return the private observation to a current writer. Request keys are scoped to a project, so a key is never proof of ownership. |
| Execution commands and reports | Assigned node credentials, database authority and scoped grants protect the node path. Client-facing job records include a command digest and start operation ID. The private command, request key and requester ID stay out of those records. |
| Output | Treat tails, arguments, environment and command digests as sensitive. Exclude them from usage aggregates, logs and support bundles. Keep any authorized job response out of shared caches. |

A caller who loses write access must stop displaying private output and discard cached copies. Recheck authorization on every read and retry. A usage integration must not elevate a viewer into a job reader.

## Proposed interval semantics

An operator could reconcile retained capacity after reconnects without giving a consumer database access. This requires new durable evidence and a reviewed access decision. The following design is provisional.

1. Record each acquisition, quantity change and release in the same transaction as the underlying reservation. Identify a resource by project, machine, reservation kind, owning operation or incarnation, and component. Keep machine compute, machine disk, checkpoint disk and additional retained copies distinct. Suspend can release compute while disk remains held. A stop request, VMM exit or lost heartbeat cannot close a reservation.
2. Emit immutable versioned events with a stable event ID, resource identity, interval ID, transition, quantity, unit, source timestamp and committed position. Use a project-local position assigned under serialization through commit. A sequence allocated independently of commit can skip a late transaction. Open a new interval when quantity or ownership changes. Reject contradictory transitions and reconcile them with the authoritative records.
3. Represent each period as half-open `[start, end)` in UTC with microsecond precision. Clip to the requested reporting window before summing. For an open period, bound the provisional total at an explicit observation cutoff and mark it open. Missing history or inverted timestamps must yield incomplete evidence. Never silently extrapolate across a gap.
4. Multiply integer vCPU counts by microseconds and integer memory or disk MiB by microseconds using checked wide arithmetic. One MiB is 1,048,576 bytes. Sum before converting for display. For example, 1 vCPU and 768 MiB held for 1.25 seconds contribute 1,250,000 vCPU-microseconds and 960,000,000 MiB-microseconds. A separate 768 MiB disk held for two seconds contributes 1,536,000,000 MiB-microseconds. No CPU utilization or physical byte measurement follows from these reservations.
5. Freeze a high-water mark for each paged scan, bind continuation to scope and version, and recheck authority on each page. Consumers persist applied event IDs and progress atomically. Duplicate identical IDs have no effect. A conflicting duplicate, expired cursor or missing interval requires an explicit resync. Keep corrections append-only and reference the superseded record. Define retention, bootstrap coverage, rollback and migration before enabling any feed.

No current API promises this ledger, persistence across upgrades or a complete backfill. Approval must cover read scope, storage bounds, redaction and revocation. Test commit reordering, process crashes around acknowledgment, clock changes, repeated suspension, partial release and overlapping holds before exposing totals.

## Execution evidence today

Use the existing [guest job contract](../operator/guest-exec-jobs.md). Start with a project-scoped key and exact input, then retain the project, machine, start operation and job IDs. The server canonicalizes environment ordering. A changed request under the same key returns 409. A 202 response acknowledges admission. It cannot establish that the guest started or exited.

The guest must advertise both `protocol-v2` and `exec-job-v1` in its ready exchange. A missing capability yields `rejected / unsupported_by_guest` without falling back to bounded exec. A helper journal records start intent before delivery. Polling, reconnecting and cancellation use the same job identity. A canceled wait leaves the job running. Cancellation after a start grant requires a reported outcome.

The command bound is 32 KiB. Runtime is in milliseconds, from 1,000 to the configured maximum, default one hour and ceiling six hours. Each stream retains at most 8,192 bytes. Decode JSON base64 before measuring the tail. Total stream byte counts include discarded bytes. The guest's `elapsed_ms` is reported elapsed time and can exceed the requested bound. It cannot measure billed capacity or CPU time.

A final `exited` observation attributes a code from 0 to 255 to that job. Preserve the state separately from the code. A terminal report retry cannot rewrite the recorded outcome. Lost contact may yield `unknown` or `lost`. Neither supplies an exit code or proves physical cleanup. The guest enforces the runtime limit independently. The control plane separately bounds how long an unobserved job blocks admission. Confirm cleanup on the guest before claiming it.

The private deadline is admission plus the five-minute start window, maximum runtime, 32 seconds of grace and slack, and one hour. Reads hide the observation at expiry. Purge can follow later and skips reboot-fenced history. A terminal job can therefore retain its ID and state while losing its exit code, elapsed time and tails. A client must distinguish missing evidence from exit zero or an empty stream.

## Verification boundary

The [two-cycle reservation test](../reports/x12-reservation-replay-2026-12-14.md) confirms that suspension retains machine and checkpoint disk while releasing compute after a source exit receipt. Resume admission clears the current compute release timestamp. Reading this row after reconnecting cannot reconstruct the preceding held intervals.

The [HTTP fixtures](../../internal/httpapi/usage_execution_evidence_integration_test.go) use real session checks, synthetic node reports and isolated PostgreSQL. They verify current reservation quantities, status and replay after reopening the store, exit attribution, output bounds and visibility after a role change, expiry and purge. The [store tests](../../internal/machines/guest_exec_job_integration_test.go) cover cancellation, unsupported reports and lost observations.

[Linux helper tests](../../internal/hostruntime/guest_exec_job_test.go) and [guest tests](../../internal/guestprotocol/exec_job_linux_test.go) exercise capability refusal, one-shot delivery, timeout and process-group termination. Installed verification still needs approved image and binary pins, observed start counts across restarts, forced contact loss, process cleanup proof and an unsupported image with no command dispatched. No installed execution or usage-feed support is claimed.
