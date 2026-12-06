# Snapshot and recovery status projection

`GET /v1/projects/{project}/snapshot-recovery` returns a bounded, authoritative
read model for the dashboard and CLI. Existing snapshot/publication response
formats and mutation routes remain unchanged. Access matches existing snapshot
reads: active project owners, admins and operators. Viewer and foreign-project
requests are denied. Responses use `Cache-Control: no-store`.

The response contains `project_id`, `observed_at`,
`eligibility_scope: state_only_admission_rechecked`,
`retention_policy: manual_no_automatic_expiry`, and three arrays:

- `snapshots`: `{snapshot, consistency, durability, local_available,
  local_reserved_mib, restore_references, transfer_references, actions}`.
  `snapshot` is the unchanged snapshot object. Actions are `restore`, `delete`
  and `publish`.
- `publications`: `{publication, storage_label, off_host_durable,
  remote_reserved_mib, staging_reserved_mib, source_reference_held,
  restore_references, actions}`. `publication` is the unchanged publication
  object. Actions are `restore` and `cancel`.
- `restores`: `{machine_id, operation_id, publication_id, state,
  staging_reserved_mib, reference_held, failure, actions}`. The action is
  `abort`. `failure` is present once a node reported a failed import
  ([SNP-56](security/findings-register.md#snp-56)): `{last_class,
  terminal_failures, terminal_class, terminal}`, class names only, never error
  text or store details.

Each action is `{eligible, reason}`. Eligibility is advisory current-state
information, not an authorization or reservation: mutation admission rechecks
membership, node readiness, backend identity, references and capacity. No grant
or credential is returned. Unavailable actions have a reason. Import states
include machine observed state, `reference_released`, `abort_requested`,
`abort_drained`, `aborted`, and `abort_superseded`, and for a restore that
failed terminally (five `integrity_mismatch` or `store_missing` imports)
`failed_releasing` until its automatic abort is released, then `failed`.

All arrays are read in one repeatable-read transaction, with a maximum of1024
objects per category. A larger catalog fails rather than silently hiding records.
Amounts represent current reservations in MiB, not measured compressed object
sizes or bills. Local reservation uses `snapshot_reservations.released_at`;
publication remote and staging charges independently use their release columns;
import staging uses `publication_restore_references.released_at`. Active reference
counts use unreleased rows. Optional `local_released_at`, publication
`remote_released_at`/`staging_released_at`, and import `released_at` expose the
corresponding authoritative release timestamps. Existing embedded amount fields remain historical
admission amounts and must not be displayed as current charges.

`released` publication means source export release after verification. Remote
reservation may remain charged. Local deletion does not erase a verified
publication or make its remote charge zero. Cancellation requests and import abort
requests retain holds until their respective durable cleanup completion.

All supported scopes report `off_host_durable: false`: `local` is labeled local
storage, and `independent_unqualified` remains explicitly unqualified. A snapshot's
historical manifest durability does not imply current local availability; use
`local_available` separately. No automatic expiry, retention scheduler, remote
object deletion, live capture or off-host durability qualification is introduced.

Validation requires project-isolation tests, current-charge/release tests, local
snapshot deletion with retained publication visibility, import-abort hold tests,
and dashboard/CLI integration. Source compilation is not deployment acceptance.
