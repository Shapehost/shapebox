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
  and `publish`. A damaged manifest sets `manifest_invalid` and disables
  all three actions while keeping reservations and references visible.
- `publications`: `{publication, storage_label, off_host_durable,
  remote_reserved_mib, staging_reserved_mib, source_reference_held,
  restore_references, retention, actions}`. `publication` is the unchanged
  publication object. Actions are `restore`, `cancel`, `delete` and
  `delete-revoke`. The dashboard and `shapebox user snapshot-recovery`
  display `Retained` when the optional `retention` field is absent. A
  deletion progresses through `tombstoned`, `collecting` and `collected`.
  Only a tombstone awaiting collection can be undone. Before offering
  restore, the view validates the stored export command and its original
  verification receipt. A missing or inconsistent record disables restore
  while preserving the charge and existing import references in the view.
  The release receipt alone cannot establish verification.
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

After an accepted or definitively rejected recovery action, the dashboard
keeps the previous rows disabled until the next status read finishes.
If that read fails, the dashboard clears the stale rows and shows the
request outcome alongside the refresh error. Use **Refresh recovery** to
load current state. If the action reply itself is missing, use **Retry same
recovery request** to resend the original request with the same key.

After an import failure, both the dashboard and the human-readable CLI
show the last failure class and the count toward automatic abort. Only
`integrity_mismatch` and `store_missing` increment the count. A subsequent
`timeout` can appear as the latest failure while the count stays at two.
At five counted failures, the terminal class appears alongside the import
state. Check staging and reference holds until cleanup completes.

All arrays are read in one repeatable-read transaction, with a maximum of 1024
objects per category. The original route without a query returns a conflict
when any category exceeds this limit. Snapshot and publication limits apply
on every request.

[Schema 111](operator/upgrade.md#publication-restore-history-0111) indexes
both active and released references. The query selects up to 1025 references
before joining the associated records. The extra row determines whether
there is an older page. A missing project link or a machine whose original
operation differs from the restore causes a conflict even on that extra row.

The dashboard and CLI request `?restore_page=1` to read the latest 1024
imports. Each page displays imports oldest first, ordered by creation time
and then operation ID. When older imports exist, `next_restore_before`
contains the first operation ID on the page. Select **Older** or use
`?restore_page=1&restore_before=OPERATION_ID` for the preceding page.
The boundary is exclusive. A missing or foreign operation in an authorized
project returns HTTP 400. Each request checks project access again.

```sh
shapebox user snapshot-recovery --project PROJECT --restore-before OPERATION_ID
```

Use **Latest** or omit the CLI flag to return to the newest imports. Refresh
keeps the selected window. Each page reads a fresh snapshot of the database.
New imports can appear on the latest page while you read history. Snapshot
and publication reference counts cover all active holds, including those
outside the displayed window. An older page can omit active imports.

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
`local_available` separately. Remote collection follows the
[manual deletion and grace period](operator/publications.md). Automatic
expiry, live capture and off-host durability remain unavailable in this view.

Validation requires project-isolation tests, current-charge/release tests, local
snapshot deletion with retained publication visibility, import-abort hold tests,
and dashboard/CLI integration. Source compilation is not deployment acceptance.
