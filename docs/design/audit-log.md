# Tamper-evident audit log (design, SEC-07)

Status: **Proposed; partly implemented.** Slice S1 (without partitions), a hash-only `shapebox audit verify`, the S3/S4 producers of every platform-administrator path and the database role split (Q12) are built (§8). The owner decided K8 on 2026-12-05: implement S1–S4, fail closed, with the database role split (§7, §8).
Everything else is still design only. Several decisions belong to the human owner. §7 lists them, and every
section that depends on one marks it **HUMAN**.

Base: `codex/network-retention-integration` at `0e94fbd9` (after #676 and #635). Every `path:line`
citation is against that commit. On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

Finding: [SEC-07](../security/findings-register.md#sec-07), "No tamper-evident audit log"
(high). Sources: `docs/security/threat-model.md:120` (B3 node row: "Repudiation of node
actions … no tamper-evident audit log") and `docs/security/threat-model.md:233` (§5 item 11:
"no tamper-evident audit log for permission changes, exec/session creation or snapshot
access (plan §14)"). The requirement itself is
`firecracker-orchestrator-implementation-plan.md:449`: "Audit enrollment, permission
changes, exec/session creation, lifecycle actions, snapshot access and deletion. Redact
access tickets, API keys and guest environment secrets." The plan's table list already names
`audit_events` (`firecracker-orchestrator-implementation-plan.md:144`). No migration
creates it.

## Summary

- **Today.** The control plane (CP) has no audit table. Security-relevant actions leave
  *state* rows: sessions, tickets, operations, receipts, and some per-feature history tables.
  Several of those rows are mutable or pruned. Some record no actor at all, and none is
  protected against an edit by the database role. In the §1 inventory, nine groups of
  actions leave no durable record of who acted. These include node revoke, machine
  create/stop/start/delete, snapshot create/delete, quota changes, failed logins and
  host-stack disarm. Eight more
  are recorded only until a prune, overwrite or delete removes the record.
- **Proposal.** Add one append-only table, `audit_events`. Each event is written **in the
  same transaction** as the action it records, through one `internal/audit` package. Rows
  carry a SHA-256 hash chain and a per-row MAC keyed by a host-held secret. A periodic **signed checkpoint** covers the chain
  head, and each checkpoint is **exported off the CP host** as the anchor. A verifier tool
  recomputes the chain and checks it against the anchors. This is option (a) in §3. Event
  shipping to an external write-once sink, option (b), is a later, optional slice. Option
  (c), both, is the production target once the human chooses a sink.
- **Limits, stated up front.** Against an attacker with database access but not the CP
  host's key files, every edit, deletion and reorder is detected, and truncation is
  detected back to the last exported anchor. Against CP host root, which holds the keys,
  only rows covered by an exported anchor are protected: rows written after the most recent
  export can be rewritten undetected. It cannot detect an action whose event was never written because a
  compromised CP binary skipped it. §3.4 bounds both windows.
- **Rollout.** Seven slices (§6). The first migration takes the next free number at its
  implementation time (`0076` is taken by OPS-05 K2a). No node-protocol change is needed, and every new HTTP route and configuration key
  is optional. A REV_S3 node agent is unaffected.

## 1. Inventory: what exists today

Legend for the **Record** column:

- **durable**: an insert-only row that nothing in the product deletes or rewrites;
- **state**: a mutable state row; history is lost on update;
- **pruned**: deleted later by product code;
- **none**: no durable record.

**Actor** says whether the record names the authenticated user or node. A durable
row is still not tamper-evident: the CP database role owns every table. The CP applies its
own migrations at startup (`docs/operator/install.md:75`), and the Compose database user is
the PostgreSQL superuser (`packaging/compose.yaml:28`). Insert-only triggers such as
`checkpoint_transition_policy_immutable` (`migrations/0050_checkpoint_transition_preparation.sql:12`)
stop application bugs, not the role that owns the table.

### 1.1 Authentication: login, sessions and tokens

| Action | Entry point | Record today | Actor | Gap |
|---|---|---|---|---|
| Password login, success | `internal/httpapi/server.go:269`, `internal/auth/auth.go:330` | `auth_sessions` insert (`internal/auth/auth.go:249`) | user | **pruned**: each new login deletes the user's revoked and expired sessions (`:238`) and keeps only the newest 10 (`:242`), so the record of an old login disappears |
| Password login, failure | `internal/httpapi/server.go:269-323` | none. Failures are only charged to the in-process and shared rate limiters (`internal/httpapi/server.go:287`, `:293`); the refusal is answered at `:321` | — | **none**: no failed-login record |
| OIDC login | `internal/auth/oidc.go:130` | `auth_sessions` via `newSession` (`internal/auth/oidc.go:162`) | user | **pruned**, as for password login. The issuer and subject are not on the session row |
| Logout | `internal/httpapi/server.go:402`, `internal/auth/auth.go:422` | `auth_sessions.revoked_at` (`auth.go:436`) | user | **state, then pruned** at the next login (`auth.go:238`) |
| Password change (self-service) | `internal/httpapi/server.go:379`, `internal/auth/password.go:23` | `auth_password_changes` (`password.go:151`, `migrations/0032_auth_password_changes.sql:3`), method `self_service` | user | durable, but no session, source or request ID |
| Local administrator recovery | `cmd/shapebox/auth_recovery.go:112`, `password.go:92` | `auth_password_changes`, method `local_administrator` | target user only | the host operator who ran it is not recorded |
| OIDC bind and unbind | `cmd/shapebox/auth_oidc.go:84`, `:87`; `internal/auth/oidc.go:40`, `:80` | `auth_oidc_changes` (`internal/auth/oidc.go:206`, `migrations/0033_oidc_authentication.sql:10`) | target user only | the operator is not recorded (host CLI with direct database access) |
| Bootstrap token issue and renew | `cmd/shapebox/main.go:179`, `:177`; `auth.go:177`, `:486` | `auth_bootstrap` singleton row (`auth.go:213`, `:507`) | — | **state**: a single row is overwritten; no actor |
| Bootstrap redeem (first admin) | `internal/httpapi/server.go:298`, `auth.go:252` | `auth_bootstrap.consumed_at` (`auth.go:288`), plus a new user, project and membership | new user | state; no separate event |
| Terminal, desktop and preview tickets (issue and redeem) | `internal/machines/terminal_ticket.go:121`, `desktop_ticket.go:83`, `preview_session.go:124` | ticket rows | user and auth session | **pruned** after expiry (`terminal_ticket.go:54`, `desktop_ticket.go:63`, `preview_session.go:106`) |
| API keys | plan §5 lists `api_keys` (`firecracker-orchestrator-implementation-plan.md:140`) | not implemented: no `api_keys` table exists | — | n/a until API keys ship; the event model reserves `authn_method=api_key` |

### 1.2 Authorization and administration: users, projects, members, quotas

| Action | Entry point | Record today | Actor | Gap |
|---|---|---|---|---|
| `user.create`, `project.create`, `member.set`, `member.remove` | `internal/httpapi/provisioning.go:73`, `internal/auth/provisioning.go:104`; CLI `cmd/shapebox/user_provisioning.go:65` | `operations` receipt with `project_id='admin:<actor>'`, `action='admin.<action>'`, `status='succeeded'` (`internal/auth/provisioning.go:246`). The membership row itself is upserted or deleted in place (`:234`, `:236`) | admin (encoded in `project_id`) | Best record today, but not designed as an audit trail: no previous role, no session, source or request ID. The `operations` table is mutable (`migrations/0002_operation_transitions.sql:3`) |
| Admin inventory read | `internal/httpapi/provisioning.go:41`, `auth/provisioning.go:344` | none | — | **none**: reads are not recorded (the plan does not require it; §2.5) |
| User disable | — | not implemented: `auth_users.disabled_at` is read but never written by product code | — | n/a; reserve `user.disable` |
| Publication quota change | `internal/machines/publication.go:127` | upsert in place (`:159`) | — | **none**: no actor, previous value lost |
| Machine quota change | `internal/machines/store.go:232` (`ConfigureQuota`) | `project_quotas` upsert in place (`:253`) | — | **none**: no actor, previous value lost |
| Node capacity change | `internal/machines/store.go:155` (`ConfigureCapacity`) | `node_capacities` upsert in place (`:198`); a maintenance transition with actor only when the mode changes (`:203`) | admin, only for a mode change | **none** for the capacity values and resource-policy pin: no actor, previous value lost |
| Template registration | `internal/machines/store.go:306` (`RegisterTemplate`) | `machine_templates.issuer_user_id` (insert `:339`) | admin | durable, not chained |
| Publication collection reassign | `internal/machines/publication_collection_reassign.go:71` | `snapshot_publication_collection_assignments.requested_by` (`migrations/0059_publication_collection_followups.sql:24`) | admin | durable; now chained as `publication.collection.reassign` (§8) |
| Artifact policy create and revoke | `internal/enrollment/artifact_policy.go`; revoke at `:135` | `node_artifact_policies.issuer_user_id` (`migrations/0007_node_artifact_policy.sql:3`); `revoked_at` | creator only | the revoker is not recorded |
| Checkpoint transition policy create and revoke | `migrations/0050_checkpoint_transition_preparation.sql:2`, `:13` | insert-only tables with `issuer_id`, immutability triggers (`:12`, `:18`) | admin | durable; a model for the rest, but not chained |
| Node maintenance and drain mode | `internal/machines/node_maintenance_mode.go:78` (`SetNodeMaintenanceMode`); the plan read is `internal/machines/node_maintenance.go:269` | `node_maintenance_transitions` with `actor_id` and `source` (`migrations/0061_node_drain_mode.sql:12`, `:18`) | admin | durable |

### 1.3 Machine lifecycle and guest access: exec, terminal, files, desktop, preview

| Action | Entry point | Record today | Actor | Gap |
|---|---|---|---|---|
| Machine create | `internal/machines/admission.go:270`, `:274` | `operations` row `machine.create` (desired state is only the template ID, `:87-89`) and `machines` row | **none** | The `operations` table has no actor column (`migrations/0001_operations.sql:3-14`). Who created a machine is not recorded |
| Machine stop, start, delete | stop `internal/machines/stop.go:48` (operation `machine.stop`, `:113`); start `restart.go:15` (`Start`, operation `machine.start`, `:169`; there is no separate restart action); delete `internal/machines/deletion.go:49` (operation `machine.delete`, `:131`; a running machine also gets a `machine.stop` at `:147`; `machine_deletions` at `:163`) | `operations`, `machine_stops`, `machine_deletions` | **none** | as above |
| User cancels and aborts | checkpoint discovery cancel `internal/machines/checkpoint_cancel.go:18` (operation `machine.checkpoint.cancel`, `:115`); resume abort `internal/machines/checkpoint_prelaunch.go:155` (`machine.checkpoint.abort`, `:225`); checkpoint machine delete `internal/machines/checkpoint_cleanup.go:19` (`machine.checkpoint.delete`, `:252`); publication-restore abort `internal/machines/publication_restore_abort.go:134` (`machine.restore.abort`, `:230`); exec job cancel `internal/machines/guest_exec_job.go:269` (state update) | `operations` rows; `machine_exec_jobs.cancel_requested_at` | **none** | as for machine create: the `operations` row has no actor |
| Exec (one-shot) | `internal/machines/guest_exec.go:287` | `machine_execs` with `requester_user_id`, `command_sha256` and private command and result columns (`migrations/0016_guest_exec.sql:2-10`) | user | **pruned** by exec retention (`internal/machines/exec_retirement.go:314`; `docs/exec-request-retention.md`) |
| Exec job (long-running) | `internal/machines/guest_exec_job.go:230` | `machine_exec_jobs.requester_user_id` (`migrations/0066_guest_exec_jobs.sql:8`) | user | state |
| Terminal session open | `internal/machines/terminal_session.go:221` | `terminal_sessions` with `user_id` and `auth_session_id` (`migrations/0019_terminal_sessions.sql:8`) | user and session | state (phase updated at `:261`, `:300`, `:321`) |
| Terminal attach and detach | `internal/machines/terminal_ticket.go:214`, `:280` | `terminal_sessions.attachment_id` overwritten | user | **state**: only the current attachment is kept |
| Desktop session create and revoke | `internal/machines/desktop.go:232`, `:317` | `desktop_sessions` (`migrations/0029_desktop_authority.sql:5`) | user and session | state |
| Desktop attach | `internal/machines/desktop_ticket.go:143` | `desktop_attachments` insert | user | state |
| Guest file read and write (bounded API) | `internal/machines/guest_file.go:163` | `machine_files.requester_user_id` (`migrations/0018_guest_files.sql:5`) | user | state |
| File stream transfer | `internal/machines/file_stream.go:211` | `file_transfers.user_id` (`migrations/0030_file_stream.sql:5`) | user | state |
| Preview route create and revoke | `internal/machines/preview.go:252`, `:407` | `preview_routes` (`migrations/0031_preview_authority.sql:5`) | user and session | state |
| Preview browser session and attach | `internal/machines/preview_session.go:176`, `:310` | `preview_browser_sessions`, `preview_attachments` | user | **pruned**: attachments are deleted at detach (`:389`) |
| Operation events read (SSE) | `internal/auth/operation_events.go:33` | none | — | not an access to guest data; not audited (§2.5) |

### 1.4 Snapshots, publications and checkpoints

| Action | Entry point | Record today | Actor | Gap |
|---|---|---|---|---|
| Snapshot create | `internal/machines/snapshot.go:152`, `:291`, `:294`, `:334` | `operations` `snapshot.create`, `disk_snapshots`, `snapshot_operations` (`migrations/0020_disk_snapshots.sql:2`, `:24`) | **none** | no actor column on any of the three |
| Snapshot delete | `internal/machines/snapshot_delivery.go:53`, `:128` | `operations`, `snapshot_operations` action `delete`, `disk_snapshots.deleted_at` | **none** | as above |
| Snapshot restore (into a new machine) | `internal/machines/snapshot_restore.go:17` | `operations`, `snapshot_restore_references` | **none** | as above |
| Snapshot read (get and list) | `internal/machines/snapshot.go:62`, `:81` | none | — | reads are not recorded (§2.5 decides which reads to audit) |
| Snapshot download | — | not implemented: the CP serves no snapshot bytes. Off-host access is publication plus publication restore | — | n/a; reserve `snapshot.download` |
| Publication create (upload off-host) | `internal/machines/publication_admission.go:17`, `:177`, `:181` | `operations`, `snapshot_publications` | **none** | no actor |
| Publication restore | `internal/machines/publication_restore.go:26`, `:281-282` | `publication_restore_references.issuer_user_id` (`migrations/0024_publication_restore.sql:9`) | user | state (`released_at`). Now chained as `publication.restore` (§8) |
| Publication cancel, tombstone, tombstone revoke | `publication_cancel.go:16`, `publication_retention.go:222`, `:318` | `operations` and tombstone rows | partial | the tombstone revoker is not recorded separately. Now chained as `publication.tombstone` and `publication.tombstone_revoke` (§8) |
| Checkpoint suspend and resume | `internal/machines/checkpoint.go:251-254`, `checkpoint_resume.go:53` | `machine_checkpoints.issuer_id` (`migrations/0034_managed_checkpoints.sql:11`), `checkpoint_resume_attempts` | user | state; attempts are insert-only with preserve triggers (`migrations/0048_checkpoint_resume_attempts.sql:33`) |

### 1.5 Checkpoint and host operator actions: disposal, sanction, disarm, abandon

| Action | Entry point | Record today | Actor | Gap |
|---|---|---|---|---|
| Checkpoint disposal, repair, retirement, cold recovery (CP routes) | for example `internal/machines/checkpoint_ordinary_disposal_repair.go:72` (admin check `:86`, insert `:193`), `internal/machines/checkpoint_cold_disposal.go:17`, `internal/machines/checkpoint_resume_retirement.go:21` | per-family tables with `issuer_id` and preserve or immutable triggers (`migrations/0049_checkpoint_resume_disposal.sql:26-27`, `0054_checkpoint_ordinary_resume_disposal.sql:25-26`) | admin | durable per family, but in about 20 differently shaped tables, so there is no single timeline. Transition cancel (`checkpoint_transition_cancel.go:154`, admin) is in this group |
| Resume retirement refusal settle (CKP-103, node receipt) | `POST /v1/nodes/checkpoints/resume-retirement-refuse` (`internal/httpapi/checkpoint_resume_retirement.go:77`); `internal/machines/checkpoint_resume_retirement_refusal.go:33` | `checkpoint_resume_retirements.refusal`, immutable once set (`migrations/0075_checkpoint_resume_retirement_refusal.sql:12`, preserve function `:31`); the checkpoint returns to `resuming` | node | durable, not chained. A node-actor completion event (§4.1) |
| Host-stack sanction | root `shapebox node host-stack-sanction` on the host; `internal/hoststack/hoststack.go:222` | host-local baseline file with `source` and `sanctioned_at` (`hoststack.go:143`, `:147`) | **none** | CP-invisible; the baseline is overwritten on the next sanction |
| Host-stack disarm | `shapebox node host-stack-sanction --disarm`; `hoststack.go:279` (`RemoveBaseline`) | none: the file is unlinked | **none** | **none**. The CP sees only the resulting guard state (`internal/machines/node_maintenance.go:96-102`) |
| r4 / M-x teardown abandon | lab tool `internal/m3teardown/m5_abandon.go` | plan, receipt and journal files written by the tool | operator, out of band | lab tooling, not a product path; out of scope except as an import (§2.5) |
| Helper and node journals | `internal/hostruntime` journals | host-local journals | node | node evidence, not an audit trail; out of scope (§2.5) |

### 1.6 Nodes: enrollment, revocation, certificates, qualification

| Action | Entry point | Record today | Actor | Gap |
|---|---|---|---|---|
| Enrollment ticket issue | `internal/enrollment/store.go:135` | `enrollment_tickets.issuer_user_id` (`migrations/0004_node_enrollment.sql:16`, `:19`) | admin | state (consumed in place) |
| Enrollment ticket cancel | `internal/enrollment/ticket_cancellation.go:52` | `enrollment_ticket_cancellations` (`migrations/0060_enrollment_ticket_cancellation.sql:9`) | admin and reason | durable |
| Enrollment redeem (node created, first certificate issued) | `internal/enrollment/store.go:207` | `enrollment_tickets.consumed_at`, `node_id`, `certificate_der`; `nodes` row | ticket, so issuer transitively | state |
| Node revoke | `internal/enrollment/store.go:417`, `:496` | `nodes.state='Revoked'`, `revoked_at` | **none** | **none**: no actor and no reason. Highest-value single gap |
| Fenced DR restore (revokes every node, session and ticket) | `internal/cprecovery/restore.go:238-250` | restore receipt (counts) | operator, out of band | not in the restored installation's history |
| Certificate rotation | `internal/enrollment/rotation.go:119`, `:227` | `node_rotation_receipts` (`migrations/0005_node_rotation.sql:23`); `node_certificates` (never deleted) | node | durable; `superseded_at` is updated in place (`migrations/0041_node_certificate_recovery.sql:19`) |
| Certificate recovery issue, redeem and cancel | `internal/enrollment/certificate_recovery.go:67`, `:141`; cancellations `migrations/0073_node_certificate_recovery_cancellation.sql:25` | `node_certificate_recoveries.issuer_user_id` (`migrations/0041_node_certificate_recovery.sql:4`) | admin | state plus a durable cancellation |
| Execution-grant signing (CP to node or helper) | `internal/executiongrant/checkpoint.go:151`, `snapshot_export.go:29` | per-family grant tables | — | grants are authority, not actions. Audit the action that caused each grant, not the grant |
| Qualification challenge and accept | `internal/enrollment/qualification.go:55`, `:136` | `node_qualifications` (`migrations/0006_node_qualification.sql:5`) | node | **pruned** to tombstones and anchors (`internal/enrollment/qualification_retention.go:113`; `migrations/0069_qualification_row_retention.sql:9`, `0071_qualification_anchor_retention.sql:21`) |
| Qualification retire | `internal/enrollment/qualification_recovery.go:80` | tombstone | node | durable tombstone |

### 1.7 Logs

Every CP response carries a request ID, `X-Shapebox-Request`
(`internal/telemetry/correlation.go:25`). The CP logs one `api_request` event for admitted
lifecycle, snapshot and checkpoint operations, for refused node calls and for every 5xx
(`docs/observability.md:387-391`). By design these lines carry **no user or project ID**
(`docs/observability.md:390-393`). They go to stdout and the container log driver, so they
are neither durable nor tamper-evident. The request ID is the correlation key the audit
event reuses (§2.1).

### 1.8 Gap summary

- **No durable actor (9 groups):** failed login, bootstrap issue and renew, quota and
  capacity changes (publication quota, machine quota, node capacity values), artifact policy
  revoke, machine create/stop/start/delete with the user cancels and aborts of §1.3,
  snapshot create/delete/restore, publication create, node revoke, host-stack sanction and
  disarm.
  OIDC bind and local recovery name the target user, not the operator. OIDC unbind
  now records an `operator_cli` event (§8).
- **Record lost later (8):** sessions (pruned at login), logout (pruned), tickets (pruned),
  terminal attach (overwritten), preview attach (deleted at detach), exec rows (retention),
  qualification rows (retention), bootstrap row (overwritten).
- **Never recorded (by design today):** reads of snapshots, admin inventory and guest data.
- **Not tamper-evident:** everything. Every table is owned by the role the CP runs as.

## 2. Event model

### 2.1 Fields

One row per event. Column types are PostgreSQL. `seq` and the hash columns are covered
in §3.

| Field | Type | Meaning |
|---|---|---|
| `seq` | `bigint` | Chain position, gap-free, assigned under the chain head lock (or by the sealer fallback, §4.1). Primary key |
| `event_id` | `text`, 32 hex | Random ID, the external reference |
| `schema` | `smallint` | Event schema version, `1` |
| `occurred_at` | `timestamptz` | `clock_timestamp()` inside the action's transaction |
| `actor_kind` | `text` enum | `user`, `node`, `operator_cli` (a host CLI with direct database access), `system` (a controller, retention or reconciler), `anonymous` (a failed login) |
| `actor_id` | `text` | User ID, node ID, the literal `local` for `operator_cli`, a component name for `system`, empty for `anonymous` |
| `authn_method` | `text` enum | `password`, `oidc`, `bootstrap`, `session` (cookie of an earlier login), `node_mtls`, `ticket` (terminal, desktop, file or preview one-shot ticket), `local_cli`, `api_key` (reserved), `none` |
| `auth_session_id` | `text` | The `auth_sessions.id` that authorized the action, when there is one. Never a token or hash |
| `node_cert_fingerprint` | `bytea` | SHA-256 of the presenting node certificate, for node actors |
| `platform_admin` | `bool` | Whether the actor acted with platform-admin authority |
| `action` | `text` | Dotted verb from a closed registry, for example `member.set`, `node.revoke`, `terminal.attach`, `snapshot.delete` (§2.2) |
| `outcome` | `text` enum | `succeeded`, `refused` (authorization or validation failure), `failed` (admitted, then failed), `accepted` (asynchronous: admitted, with an operation ID) |
| `reason_code` | `text` | Closed-vocabulary refusal or failure code (`unauthorized`, `throttled`, `conflict`, …) or operator reason code (`compromised`, `decommission`, …). At most 64 bytes, `[a-z0-9_.]` only |
| `project_id` | `text` | Project scope, when there is one. Indexed for tenant reads (§5) |
| `target_kind` | `text` enum | `user`, `project`, `membership`, `machine`, `snapshot`, `publication`, `checkpoint`, `node`, `certificate`, `ticket`, `session`, `policy`, … |
| `target_id` | `text` | Opaque target ID. For a membership: `<project>/<user>` |
| `operation_id` | `text` | The `operations.id` when the action created or advanced one |
| `request_id` | `text` | `X-Shapebox-Request` of the HTTP request (`internal/telemetry/correlation.go:25`). Empty for CLI and controllers |
| `source` | `jsonb` | Bounded source context: `{"route_class": "...", "client_commitment": "<hex>"}`. The plain client address goes to the side table in §4.4, not into the hashed row |
| `details` | `jsonb` | Action-specific, schema-checked, at most 2 KiB. For example `member.set`: `{"role":"viewer","previous_role":"admin"}`; `exec.start`: `{"command_sha256":"…"}`; `node.revoke`: `{"previous_state":"Validating"}` |
| `prev_hash`, `row_hash`, `row_mac` | `bytea` | Chain and per-row MAC (§3.1) |

`occurred_at` is not used for ordering; `seq` is. Clock skew across CP processes therefore
cannot reorder the chain.

### 2.2 Action registry

`internal/audit/actions.go` holds the closed list. Each entry fixes the `target_kind`, the
allowed `details` keys and their types, and whether the event is **atomic** (written in the
action's transaction, §4.1) or **refusal** (written in its own transaction, §4.2). Coverage
for the first release, keyed to §1:

- **authn:** `auth.login` (password, oidc and bootstrap; succeeded or refused), `auth.logout`,
  `auth.password.change`, `auth.password.recover_local`, `auth.oidc.bind`,
  `auth.oidc.unbind`, `auth.bootstrap.issue`, `auth.bootstrap.renew`, `auth.bootstrap.redeem`,
  `auth.session.revoke_all` (password change and unbind revoke every session).
- **authz and admin:** `user.create`, `project.create`, `member.set`, `member.remove`,
  `quota.publication.set`, `quota.machine.set`, `node.capacity.set`, `template.register`,
  `artifact_policy.create`, `artifact_policy.revoke`, `transition_policy.create`,
  `transition_policy.revoke`, `node.maintenance.set`, `publication.collection.reassign`.
  The private [two-administrator inventory gate](teardown-inventory-issuer.md#two-administrators-for-each-export)
  records `node.inventory.export` before releasing a combined history.
  The event targets one node and records the secondary administrator and
  approval digests without copying the customer history. No live export
  endpoint is installed.
  [Upgrade heartbeat coordination](upgrade-report.md#operator-http-transport)
  records `node.upgrade.heartbeat.register` when the administrator arms
  an observation and `node.upgrade.heartbeat.confirm` when the administrator
  consumes it. Each successful mutation requires its event in the same
  transaction. Pending polls are reads. Both actions require a platform
  administrator session and target the node. The four shared details are
  `direction` (`forward` or `rollback`), `authorization_sha256`, `plan_sha256`
  and `generation_sha256`. The generation identifies the expected running
  target or restored source. New rollback confirmations also require
  `confirmation_sha256`, the digest of the [version 1 operator archive](upgrade-report.md#independent-custody-of-rollback-confirmation-digests).
  Registrations and forward confirmations forbid this field. Historical
  rows retain their original bytes. Keep handles, invocation IDs and credentials
  out of the details. Neither event certifies custody, readiness or a terminal outcome.
- **lifecycle:** `machine.create`, `machine.stop`, `machine.start`, `machine.delete`,
  `machine.suspend`, `machine.resume`, `checkpoint.discovery.cancel`,
  `checkpoint.resume.abort`, `checkpoint.damage.fence`, `checkpoint.machine.delete`,
  `publication.restore.abort`; the control plane's `checkpoint.damage.incident` (a D4 or
  D7 damage fence, CKP-10 Q5).
- **guest access:** `exec.start`, `exec_job.start`, `exec_job.cancel`, `terminal.open`,
  `terminal.attach`, `terminal.close`, `desktop.create`, `desktop.attach`, `desktop.revoke`,
  `file.read`, `file.write`, `file_stream.start`, `preview.create`, `preview.revoke`,
  `preview.attach`. Ticket issue is not a separate event; the attach that redeems the ticket
  is.
- **snapshots:** `snapshot.create`, `snapshot.delete`, `snapshot.restore`,
  `publication.create`, `publication.restore`, `publication.cancel`, `publication.tombstone`,
  `publication.tombstone_revoke`, `snapshot.download` (reserved).
- **checkpoint operator:** one action per CP operator route family (`checkpoint.dispose`,
  `checkpoint.repair`, `checkpoint.retire`, `checkpoint.cold_recover`,
  `checkpoint.transition.*`, `reboot.*`), with the family in `details.family`. Node-receipt
  settlements that change what an operator may do next, such as the CKP-103 refusal settle
  (`checkpoint.retire.refused`), are node-actor completion events (§4.1).
- **nodes:** `enrollment.ticket.issue`, `enrollment.ticket.cancel`, `enrollment.redeem`,
  `node.revoke`, `certificate.rotate`, `certificate.recovery.issue`,
  `certificate.recovery.redeem`, `certificate.recovery.cancel`,
  `qualification.accept`, `qualification.retire`, and `node.host_stack.changed` (an
  observation; §2.5).
  - **Proposed, not built (needs design review):** `certificate.rotate.acknowledge`, the
    acknowledgement that retires the predecessor certificate after a rotation
    (`POST /v1/nodes/rotate/ack`, `internal/enrollment/rotation.go`
    `AcknowledgeRotation`). The actor is the node under the **new** certificate it
    presents, with `node_mtls`, because the acknowledgement requires that certificate. The
    target is the node, like the other certificate events. The details are
    `retired_fingerprint` and `fingerprint` (hex SHA-256 of the predecessor and the new
    certificate). The rotation key is node-chosen text and is not recorded; the
    `certificate.rotate` event that the acknowledgement completes is found by
    `fingerprint`. Only the first acknowledgement records an event; a repeat finds
    `acknowledged_at` set and records nothing. Questions for the review: whether this
    should instead be a completion event of `certificate.rotate` (§4.1) linked by an
    operation ID, which rotations do not have today; and whether the retirement of an
    overlap certificate that is never acknowledged (it expires) needs a `system` event.
- **audit itself:** `audit.read`, `audit.export`, `audit.checkpoint`, `audit.prune`.

A registry test (§6, slice S1) fails when an `INSERT INTO operations` call site, or an admin
or member authorization helper, is added without being in an allowlist that maps it to an
action or to an explicit "not audited" reason. It is modelled on the route-literal guard of
the authorization matrix.

### 2.3 Redaction rules

These are enforced by type, not by review: `details` is built from typed structs per
action, and the encoder refuses unknown keys.

1. **No secrets.** Never store passwords, password hashes, session tokens, ticket tokens,
   bootstrap tokens, enrollment or recovery tokens, CSRF values, CSRs, private keys, signed
   grant bodies or their signatures. Store only IDs, and SHA-256 digests where a digest
   already exists in the schema (`command_sha256`, `csr_sha256`, certificate fingerprints).
   This extends the rule in `internal/auth/provisioning.go:21-22`.
2. **No guest data.** Never store exec argv, environment, stdin, stdout or stderr, terminal
   bytes, file paths, file contents, desktop frames, preview URLs, HTTP bodies, or the
   private columns of `machine_execs` (`migrations/0016_guest_exec.sql:10`). An exec event
   carries `command_sha256` only; a file event carries a byte count and direction, not the
   path. This matches the plan: "Audit who opened a session, not shell contents by default"
   (`firecracker-orchestrator-implementation-plan.md:365`).
3. **Bounded tenant-controlled strings.** Free text is not stored. Project names, machine
   names, emails and OIDC subjects are referenced by ID. Where a string must be kept (an
   email at `user.create`, an OIDC issuer at `auth.oidc.bind`), it goes into the side table
   (§4.4) and the hashed row keeps only a keyed commitment. The row columns are length-capped
   by `CHECK` constraints: IDs at most 128 bytes, `details` at most 2 KiB, `reason_code`
   at most 64 bytes in a closed alphabet.
4. **No unbounded identifiers from unauthenticated input.** A failed login records
   `actor_kind=anonymous` and a commitment to the normalized email, not the email, so an
   attacker cannot write chosen strings into the chain.
5. **Commitments are salted.** Every commitment, including `source.client_commitment`, is
   computed with a random per-entry salt that lives only in the side-table row (§4.4). An
   unsalted keyed hash of an email or IP address would stay a stable pseudonym after
   erasure: anyone holding `k_commit` could test a guessed value against it.

### 2.4 Versioning and canonical encoding

- `schema` is `1`. A new field or action is a new schema version. The verifier accepts every
  version it knows and refuses unknown ones (fail closed).
- The hashed form of a row is a canonical byte encoding defined in `internal/audit`: a fixed
  field order, length-prefixed fields, `details` as RFC 8785 (JCS) canonical JSON, and
  timestamps as microseconds since the Unix epoch in UTC. PostgreSQL `jsonb` reordering and
  `timestamptz` display therefore cannot change a hash. Golden vectors are pinned in tests,
  in the style of the canonical manifest decoders (`docs/testing/fuzzing.md`).
- Old rows are never rewritten. A schema change starts with a checkpoint whose `details`
  records `schema_from` and `schema_to`.

### 2.5 Out of scope, stated so it is not mistaken for coverage

- **Reads.** The plan requires "snapshot access". This design treats access as restore,
  publication and (future) download, not get or list. Recording every read turns read
  transactions into write transactions and multiplies volume. **HUMAN** (Q6): whether to
  audit admin inventory reads and snapshot listing.
- **Host-local root actions** (host-stack sanction and disarm, teardown tools, helper
  journals) cannot be written into the CP transaction. The node agent already reports the
  host-stack guard state. Slice S4 records a `node.host_stack.changed` observation when the
  reported baseline digest changes: that is evidence that something changed, not who did it.
  Out-of-band operator tools such as r4 may later sign their receipts with the audit key
  and import them. Not in this design.
- **Terminal contents and command history.** Excluded by redaction rule 2.

## 3. Tamper evidence

### 3.1 The chain

```
row_hash(n) = SHA-256( "agents-cloud/audit/v1\x00" || canonical(row n) || prev_hash(n) )
prev_hash(n) = row_hash(n-1);   prev_hash(1) = 32 zero bytes, or the epoch anchor (§3.5)
```

`seq` is part of `canonical(row)`. A single-row table, `audit_chain_head(seq, row_hash)`,
holds the tip. Each writer locks it, appends, and updates it (§4.1).

The hash alone carries no secret: anyone who can write the table can re-hash it. Each row
therefore also carries `row_mac = HMAC-SHA-256(k_row, row_hash)`. `k_row` is derived by
HKDF from the audit MAC secret, `audit_mac_key_file`, a host file that is never stored in
the database. A SQL-only attacker (A1 below) cannot produce a valid `row_mac`, so every row
is protected from the moment it is written, not only from the next checkpoint. The
verifier needs the same secret to check MACs. Without it, the verifier checks only hashes
and signatures, and its receipt says so (`mac: unchecked`). Without the MAC check, A1 can
rewrite and re-hash every row after the last exported anchor, exactly as A2 can.

The MAC helps only while the database cannot read the secret. The CP's database role
cannot read a file on the CP host through SQL. A PostgreSQL **superuser** can, however, run
OS commands and read files as the database server's OS account (`COPY … FROM PROGRAM`,
`pg_read_file`, `pg_read_server_files`). The Compose database user is a superuser (§1). So
A1 is "database write access plus code execution as the database server's OS account". The
MAC defends against A1 only if no key file is readable from that account. That means the
key file is not mounted into the database container, and on a shared host it is owned by
the CP account with mode `0600`. Slice S2 checks this at CP start-up: it refuses to load a
key file that the database server's account can read (same host) or that sits under the
database data directory. §3.5 ("Database role") proposes taking superuser away from the CP
role.

A **checkpoint** is a row in `audit_checkpoints(seq, row_hash, event_count, created_at,
key_id, mac_key_id, next_key_id, next_public_key, next_mac_key_id, signature)`. It signs
`"shapebox/audit-checkpoint/v1\x00" || installation_id || seq || row_hash || created_at
|| key_id || mac_key_id || next_key_id || next_public_key || next_mac_key_id` with Ed25519.
Each field is length-prefixed, and the three `next_*` fields are empty except on a rotation
checkpoint. The successor key is therefore inside the old key's signature: a database
writer who swaps in a key of their own breaks that signature. Checkpoints are made every N minutes and at least every M events. **HUMAN**
(Q4) sets N and M; the proposal is 5 minutes and 10,000 events. One is also made before any
prune, export or schema change. The anchor exporter copies each new checkpoint off the
host (§3.3).

### 3.2 Options compared

The attacker classes are:

- **A1:** database write access without the CP host's key files. Examples: SQL injection, a
  leaked database URL, a database superuser on a separate database host, or a tampered
  backup that is later restored. Because the CP role is a superuser today, A1 includes
  code execution as the database server's OS account. §3.1 sets the key-file rule that
  keeps A1 away from the keys;
- **A2:** CP host root. That means database write access plus every key file on the host:
  the MAC secret and, under custody option (i) in §3.5, the checkpoint key;
- **A3:** an operator acting within their authority.

| | (a) PG chain, signed checkpoints, off-host anchor | (b) Write-only external sink | (c) Both |
|---|---|---|---|
| Edit of a row | detected: hash and MAC mismatch. A2 can re-MAC rows after the last exported anchor (see the rewrite row) | detected if already shipped: the sink copy differs | detected |
| Deletion of a row | detected: `seq` gap and chain break. A2: as for edit | detected if shipped: the sink has a `seq` the database lacks | detected |
| Reorder | detected: `prev_hash` and MAC mismatch. A2: as for edit | detected: `seq` order | detected |
| Truncation of the tail | detected only back to the last **exported** checkpoint | detected back to the last **shipped** event | the later of the two |
| Whole-chain rewrite by A2 before the next export | **not detected** for rows after the last exported anchor. Rows before it are detected, because the exported signature cannot be re-made to match without changing the anchor already held off-host | not detected for unshipped events. Shipped events cannot be rewritten if the sink is write-once and the CP's credential cannot delete | window = min(export lag, shipping lag) |
| Event never written (compromised CP binary, or a code path missing its event) | not detected (inherent) | not detected (inherent) | not detected. Mitigated by the registry test (§2.2) and reconciliation (§3.6) |
| Atomicity with the action | yes: same transaction | no: shipping is asynchronous (outbox), so an event can lag or be lost on crash before shipping, unless it is shipped from the database table | yes: the database is the source, and the sink is a copy |
| New external dependency | small: somewhere to put roughly 300-byte anchors every 5 minutes (an object-store bucket, a second host, or even the operator's mail) | a log service or a WORM bucket with object lock, write-only credentials, ordering and retention | both |
| Cost at beta scale | about 1 KiB per event in the database (§4.3) | the sink's storage and egress for every event | both |
| Read and investigation | SQL in place, plus API (§5) | the sink's tooling | both |

### 3.3 Recommendation

**Implement (a) for beta. Design (b) as an optional exporter from the same table, which
together gives (c).**

Why (a) first:

- it keeps the same-transaction guarantee the requirement needs: no action without its event
  and no event without its action;
- it needs only a tiny external anchor store;
- it detects every A1 edit, deletion or reorder outright, through the row MAC, and A1
  truncation back to the last exported anchor;
- it bounds A2 to the export interval.

(b) on its own would trade atomicity for off-host durability. Built later as an outbox-style
shipper that reads `audit_events` in `seq` order, it adds off-host copies without changing
the write path. When the human chooses a sink (Q2), adding it moves the deployment to (c)
with no schema change.

**Anchor export.** In the first version a `system` job in the CP writes each checkpoint as
a small JSON object (`installation_id`, `seq`, `row_hash`, `created_at`, `key_id`,
`signature`) to an **anchor target**. The anchor target is configured separately from the
database. Options are an S3-compatible bucket with object lock, using a put-only credential
(the publication object store is *not* reused, because its credential can delete); a file
path on a separate mount; or none.

With no anchor target configured, the CP still chains and signs, and both the verifier and
`/readyz`-adjacent status report `anchor: none`. Every exported anchor is also printed by
`shapebox audit checkpoint --print`, so an operator can store it by hand. **HUMAN** (Q2): which
anchor target.

### 3.4 What the recommendation still cannot detect

1. **Rows written after the last exported anchor**, rewritten by A2 with the key. The window
   is the export interval plus export lag, 5 minutes as proposed. The verifier reports the
   unanchored tail as `unanchored_events` with its `seq` range, so an operator sees the
   window rather than assuming it is zero. **A1 can truncate the unanchored tail too.** It
   needs no key: it deletes the rows and resets `audit_chain_head` to the last remaining
   row, and the CP then keeps chaining from there. Rows before the cut keep valid MACs, so
   the cut is invisible to the chain. Two partial guards come with S2. Each CP process
   refuses to append, and raises an alert, when the head it reads is below the highest `seq`
   it has written or exported. The anchor exporter also keeps its last exported `seq` in a
   host file and refuses to go backwards. Neither guard survives the loss of the CP host, so
   the window is still the export interval.
2. **Omitted events.** If the CP binary is compromised, the chain faithfully records what
   the binary chose to write. Release signing (REL-02) and binary provenance are the
   control here. The chain is not.
3. **Key compromise with no off-host anchor.** If the checkpoint key is on the CP host and no
   anchor target is configured, A2 can rebuild and re-sign the whole chain. Signatures
   alone then defend only against A1. This is why the anchor target matters more than the
   signature.
4. **A3 inside their authority.** An operator who can delete a project can do so. The event
   records it; nothing prevents it. Two-person approval is out of scope.

### 3.5 Key custody (ties to D-04 and REL-02)

- **A new, dedicated Ed25519 key, `audit_signing_key_file`.** It is not the execution-grant
  key and not the node CA (`docs/runbooks/disaster-recovery.md:31`, `:222-224`). A leak of one
  key must not forge another key's artifacts, and the audit key's verifiers (operators and
  auditors) are not the grant key's verifiers (helpers). It must never be the release
  signing key (REL-02, `SECURITY.md:37`).
- **MAC secret, `audit_mac_key_file`.** A 32-byte symmetric secret on the CP host, mode
  0600, in the same custody class as the checkpoint key. It is symmetric, so whoever verifies
  MACs could also forge them. Operators run the full verifier on a trusted host that holds
  the secret. An external auditor without it checks hashes, signatures and anchors only.
  A fresh secret starts each epoch (see Disaster recovery below).
- **Public key distribution.** The verifier pins the key by fingerprint, given on the command
  line or in a file the operator holds off-host. It is not read from the database under
  test.
- **Where the private key lives.** This is a **HUMAN** decision under D-04 (Q1). The options,
  weakest first:
  - (i) a file on the CP host, like the execution key. Signatures then defend against A1
    only, and the anchor target does the rest;
  - (ii) a separate signer process or host that the CP calls to sign checkpoint digests.
    This gives A2 resistance for checkpoint authenticity;
  - (iii) a KMS or HSM.

  The proposal is (i) for beta, with an anchor target required, and (ii) or (iii) for
  production.
- **Rotation.** A key change is a checkpoint signed by the **old** key whose signed payload
  carries the new `next_key_id` and `next_public_key` (§3.1). Later checkpoints are signed
  by the new key. The verifier follows the chain of keys from the pinned first key. It
  accepts a new key only from a `next_public_key` under a valid signature of the key before
  it, and checks that `next_key_id` is that key's fingerprint. Revocation of a compromised key is a
  manual operator step: re-pin the verifier at a known-good anchor and start a new epoch.
  **Old events are never re-signed or re-MACed.** They stay verifiable under the key that
  covered them. The verifier therefore keeps every retired public key for the retention
  period, and the operator keeps every retired MAC secret.
- **MAC secret rotation.** A rotation checkpoint names the new MAC secret by `mac_key_id`, a
  fingerprint of the secret's HKDF output, never the secret. Every row after that checkpoint
  is MACed under the new secret, and `k_commit` changes with it. The verifier accepts several
  `--mac-key-file` values and picks one per range by the rotation checkpoints. After a
  suspected MAC-secret compromise, rows from the leak onward are protected only by anchors
  exported before it. The operator rotates the secret and treats the unanchored range as
  untrusted.
- **Database role.** The CP role is the PostgreSQL superuser in Compose and owns every
  table (§1). The split is built (Q12 decided yes, K8; §8 "Database role split"). A
  separate owner (migration) role owns every table, trigger and function and applies the
  migrations (`shapebox db migrate`). The CP runtime role gets only `INSERT` and `SELECT` on
  `audit_events`, `SELECT` and `UPDATE` on `audit_chain_head`, and, when §3.1's
  checkpoints are built, `INSERT` and `SELECT` on `audit_checkpoints`; no `TRUNCATE`,
  `REFERENCES` or `TRIGGER` anywhere and no `CREATE` on the schema. There is no separate
  checkpoint or anchor writer role: the checkpoint job runs in the CP. The S1 triggers are
  then a real control against SQL injection through the CP: the CP's own credential can
  neither change nor delete audit rows, nor switch the triggers off. Taking superuser away
  from the CP role also removes the file-read and command paths of §3.1. The split is
  configuration (`database_runtime_role`, `migration_database_url_file`); an installation
  without it keeps one role and logs `audit_role_split: off` at every start.
- **Disaster recovery.** A restored installation must **not** continue the source chain with
  the source key, because that is the same shared-authority problem as OPS-05. On restore,
  the CP starts a new **epoch**: the first row of the new chain has `prev_hash` set to the
  last verified anchor of the source and `details.restored_from` set to the backup manifest
  digest, and it is signed by a fresh key and MACed with a fresh secret. The source chain stays verifiable from its own
  anchors. A backup is older than the source's newest anchors, so the restored database
  lacks the source rows written after the backup. The verifier ends the source epoch at the
  backup's last checkpoint. It reports any later source anchors as `lost_with_source`, a
  separate result from tamper, and names their `seq` range. The key bundle export (`docs/runbooks/disaster-recovery.md:31`) includes the
  audit key only if the human decides that continuing the source chain is wanted (Q1b).

### 3.6 Verifier tool and operator procedure

`shapebox audit verify --database-url-file F --public-key K [--mac-key-file M]
[--anchors DIR|--anchor-url U] [--from-seq S] [--export FILE.ndjson]`

The verifier:

- uses a read-only database role. It refuses a role with write privilege on `audit_*`
  unless `--allow-writer` is given;
- streams `audit_events` in `seq` order in pages, recomputes every `row_hash` (and every
  `row_mac` when `--mac-key-file` is given), checks that `seq` is contiguous, checks each checkpoint signature and that its `(seq, row_hash)` is on
  the chain, follows key rotations, and compares every exported anchor with the database
  checkpoint at the same `seq`;
- checks retention consistency: the oldest retained row's `prev_hash` must equal a retained
  prune checkpoint (§4.3);
- verifies an export file offline with the same code, given `--export` and no database;
- writes a typed receipt (JSON, with its own SHA-256): `result` (`pass`, `fail`,
  `pass_unanchored_tail`), `first_seq`, `last_seq`, `last_anchored_seq`, `key_ids`, `mac`
  (`checked` or `unchecked`), and the first failure with `seq` and `kind`
  (`hash_mismatch`, `mac_mismatch`, `commitment_mismatch`, `seq_gap`, `signature_invalid`,
  `anchor_mismatch`, `anchor_missing`, `schema_unknown`), plus the non-failure `lost_with_source` range of a restored epoch (§3.5);
- exits `0` on pass (including `pass_unanchored_tail`, which the receipt distinguishes), `4`
  on verification failure and `1` on usage or I/O error.

**Reconciliation**, a separate subcommand, `shapebox audit reconcile`, checks presence rather
than integrity. For a sample of source rows that carry an actor (for example
`project_memberships`, `node_maintenance_transitions`, `machines`), it checks that a
matching event exists. This catches a code path that forgot its event (§3.4 item 2, partly).

**Operator procedure** (a runbook comes with slice S2):

1. Daily, and before and after every upgrade, run `verify` against the anchor target. File a
   receipt.
2. On `fail`: stop treating the CP as trustworthy for the affected range. Keep the database
   and the anchors. Compare the failing `seq` against the sink if (c) is deployed. Then
   escalate as a security incident. Never "repair" the chain in place.
3. On `pass_unanchored_tail` growing beyond two intervals: the anchor exporter is stuck. Fix
   the export before anything else.
4. Before a retention prune and before a DR backup: force a checkpoint, export it and verify
   it.

## 4. Write path

### 4.1 Same-transaction append

The append runs inside the action's transaction, **as the last statement before
`Commit`**, through `audit.RecordAndCommit` (rules below). For each event:

1. Validate `ev` against the registry and encode it canonically.
2. `SELECT seq, row_hash FROM audit_chain_head FOR UPDATE` (first event only; later events chain from the previous one).
3. `INSERT INTO audit_events (seq = head+1, …, prev_hash = head.row_hash, row_hash = …)`.
4. `UPDATE audit_chain_head` (once, after the last event), then `COMMIT`.

If the action's transaction rolls back, the event rolls back, and the reverse also holds.
The head lock is taken last and released at commit, so it never waits on another lock while
held. Lock order is therefore always "action locks, then head", which cannot deadlock with
other audited transactions. Code must enforce that ordering, not just document it, so S1
adds these rules:

- **Record and commit are one call.** The API is
  `audit.RecordAndCommit(ctx, tx, events ...audit.Event) error`. It appends every event of
  the action under one head acquisition and then commits, so no caller can run another
  statement, take another lock, or make a network call while it holds the head. An action
  with two events, such as `member.set` plus `auth.session.revoke_all`, passes both in that
  one call. A second acquisition in the same transaction is refused. A guard test
  (§2.2) fails when an audited call site appends and then commits the transaction itself.
- **READ COMMITTED only.** Under `REPEATABLE READ` or `SERIALIZABLE`, `SELECT … FOR UPDATE`
  on a head row that another transaction changed fails with `40001`. Every audited action
  would then fail under concurrency. `RecordAndCommit` refuses a transaction that is not
  READ COMMITTED (it reads `transaction_isolation`). Today the only writing
  `REPEATABLE READ` transaction is the fenced DR restore (`internal/cprecovery/restore.go:553`).
  It writes its epoch row in a separate READ COMMITTED transaction after the restore commits.
- **Bounded wait.** The head is taken with `SET LOCAL lock_timeout = '2s'`. On timeout the
  action fails with a retryable `503` and its effects roll back, so the design is fail
  closed (**HUMAN** Q11). A wedged head therefore costs each waiting action at most 2 seconds
  of its own locks, not an unbounded convoy. Refusal events (§4.2) take the head with
  `NOWAIT`. On contention they are dropped and counted, so unauthenticated traffic never
  queues ahead of lifecycle transactions.
- **Autocommit actions get a transaction.** A few actions are one autocommit statement
  today, for example logout (`internal/auth/auth.go:436`) and preview detach
  (`internal/machines/preview_session.go:389`). S3 and S4 wrap each one in a transaction.
- **CLI writers need the MAC secret.** `shapebox` paths that write directly to the database
  (bootstrap, OIDC bind and unbind, local recovery, user provisioning) call the same
  `RecordAndCommit`. They therefore need `audit_mac_key_file`, and they run where that file
  is readable. When the secret is missing, a CLI refuses the action. It never writes an
  un-MACed row. Until S2 adds the MAC no writer has one, so OIDC unbind records its events
  without it, like the API producers (§8).

**Actions that complete on a node receipt** have no single CP transaction. Machine
create, stop, delete, snapshot, publication and checkpoint actions are admitted in a user
transaction and finish when a node posts a receipt, in a later transaction. They record two
events, linked by `operation_id`:

- the admission, `outcome=accepted`, with the user actor, in the admission transaction;
- for registry actions marked completion-audited, the terminal outcome, `succeeded` or
  `failed`, with the node actor and certificate fingerprint, in the receipt transaction.

Each event is still atomic with the state change it describes. Host-local actions with no
CP transaction at all (§2.5) are only observations.

Idempotent replays, where an existing operation receipt is returned
(`internal/auth/provisioning.go:136-146`), record **no** new event. The original event
stands. Replays are visible through `request_id` in the logs.

**Contention bound.** Every audited transaction serializes on the head for the duration of
its commit (one WAL flush). With PostgreSQL commit latency of 1–5 ms on local SSD, that gives
about 200–1,000 audited commits per second per installation. Audited actions are human-rate
or node-rate. The busiest are attaches and ticket redeems, already limited per principal
(`docs/operator/request-limits.md`). Slice S1 measures p99 added latency, with a budget of
≤ 2 ms at 50 concurrent writers on the lab host, and the head lock wait under the
authorization-matrix load. That budget holds only when commits are fast. On a slow disk
(a qcow2 or network volume with 20–50 ms fsync), the head caps all audited commits at
20–50 per second per installation, and every waiting transaction keeps its action locks
while it waits. S1 measures this on the lab02 database volume, not only on a local SSD.

If the budget fails, the fallback is a **sealer**, which removes the global lock from
action transactions:

- the action's transaction inserts its row with an `id` from a PostgreSQL sequence and no
  hash, so atomicity is kept and no shared row is locked;
- a single CP job, holding an advisory lock so only one sealer runs, chains the committed
  rows afterwards;
- sequence values leave gaps when a transaction rolls back, and they commit out of order.
  The chain position is therefore a separate `seq` that the sealer assigns, contiguous and
  in seal order, not the sequence value;
- before each pass the sealer reads the sequence's high-water mark and the current
  snapshot. It waits until `pg_snapshot_xmin` of a new snapshot passes that snapshot's
  `xmax`, so every transaction that could hold a lower sequence value has finished. It then
  seals every row at or below the high-water mark in sequence order. A missing value is a
  rolled-back transaction, not a deletion;
- the verifier checks contiguity on `seq`, not on the sequence value.

The sealer adds seconds of unsealed exposure, and the verifier reports those rows as
unsealed. A per-partition chain, for example one per project, would also remove the global
lock. It is not proposed, because a deletion would then show only within its partition,
and cross-partition order would need checkpoints over every partition head.

### 4.2 Refusals and failures

A refused request rolls back its transaction, so refusals cannot be atomic. Refusal events
(`outcome=refused`) are written in their **own** short transaction, after the response is
decided. They are best-effort: if the write fails, a metric is incremented and the request
is not failed.

Refusals are bounded twice. Only refusals for actions on the registry's "record refusals"
list are written: login, admin mutations, node revoke, and node-route authorization
failures that name a real node. In addition, at most one refusal event per `(action,
actor or client commitment, reason_code)` is written per 60-second window; later ones in the
window increment a counter in the next event's `details.suppressed`. Throttled requests
(`429`) are never written individually. The existing request-limit counters already cover
them.

For `node.upgrade.authorize`, the [staged recorder](../../internal/audit/upgrade_refusal.go)
requires the verified administrator's session, a node ID and either
`conflict` or `unauthorized`. The only detail is `suppressed`. The issuer
must share one recorder per administrator across sessions and nodes.
Reservation starts a 60-second window per reason. A two-second write
budget is independent of request cancellation. If no transaction starts,
the count carries forward. A failed recording after begin can lose the
count because the commit outcome may be unknown. The recorder counts
failures and never retries the same reservation.

This process-local implementation loses state on restart. A production
issuer still needs a single writer or coordination across replicas and
must export the failure metric. Only the authenticated policy layer can
classify a refusal. Internal storage errors and retries do not qualify.

### 4.3 Storage and retention

- **Size.** About 350 bytes of row plus about 250 bytes of indexes, roughly 0.6 KiB per
  event, plus 1 KiB per side-table entry (§4.4).
  - A beta installation with 50 active users and 1,000 events per user per day writes about
    50,000 events per day: about 30 MiB per day, about 11 GiB per year.
  - The lab02 database volume has headroom for that. Slice S6 adds a capacity line to the
    capacity evidence doc.
- **Proposed layout.** Range-partition `audit_events` by `seq`, one partition per million rows,
  so a prune is a partition drop, not a long `DELETE`.
- **Retention (Q3).** The owner chose 400 days from each event's `occurred_at`
  and a separate 90-day period for the proposed side table. S6 must handle
  partitions that span the cutoff. Waiting for a million rows could keep
  older events past their deadline. The proposed `audit.prune` action would
  1. choose the boundary `B`, the first `seq` of the oldest partition that is kept, so whole
     partitions below it are dropped;
  2. force a checkpoint at `B-1`, the **last removed row**, and export it. That checkpoint's
     `row_hash` equals `prev_hash(B)`;
  3. record `audit.prune` naming `B` and that checkpoint;
  4. detach and drop the partitions entirely below `B`. The checkpoint row at `B-1` lives in
     `audit_checkpoints` and is retained.

  The oldest retained row's `prev_hash` then matches a retained, exported checkpoint, and the
  verifier starts there. A checkpoint at `B` would not do, because `prev_hash(B)` is the
  hash of row `B-1`. Prune runs as a CP `system` job, refuses to run when the last export failed,
  and never runs on a restored installation's source epoch.
- **Interaction with existing pruning.** Sessions, tickets, exec rows and qualification rows
  keep their current retention. The audit row is the history; those tables stay state.

### 4.4 Personal data and GDPR-style deletion

- The hashed row holds **no direct personal data**: user, project and node IDs are opaque
  random IDs, and strings are replaced by commitments (§2.3).
- The side table `audit_event_subjects(event_seq, field, salt, value, expires_at)` holds plain
  values that an investigation may need: the client IP, the email at `user.create` or at a
  failed login, the OIDC issuer and subject. Each value is bound into the hashed row as
  `commitment = HMAC-SHA-256(k_commit, field || 0x00 || salt || value)`, where `salt` is 16
  random bytes per entry, stored only in the side-table row.
  - `k_commit` is derived by HKDF from the same `audit_mac_key_file` secret as `k_row`
    (§3.1), with a different label. It is kept on the host, never in the database. This
    differs from the request-limit secret, which is stored in a table
    (`migrations/0065_shared_request_limits.sql:32`).
  - The verifier checks each side-table value against its commitment when the value is
    present, and accepts its absence.
- **Erasure.** Deleting a user's side-table rows, or letting them expire, leaves the chain
  intact and verifiable. This is how erasure and tamper evidence fit together: the chain
  hashes only the commitment, and erasure deletes the value and its salt. Without the salt
  the commitment cannot be tested against a guessed email or address, even by a holder of
  `k_commit`. What remains is pseudonymous: an opaque user ID whose `auth_users`
  row may itself be deleted. Linking failed logins for one email is possible only while
  the side-table rows exist. The §4.2 suppression key uses an unsalted in-memory digest that
  is never stored. The product has no user-erasure path today (§1.2). When one is
  added, it deletes the side-table rows for that user. The chain needs no change.
- **Account deletion (Q3b).** On 14 December 2026 the owner confirmed legal
  approval to retain pseudonymous audit events after account deletion for
  up to 400 days from each event. For example, an event already 390 days
  old has ten days left. Neither deletion nor restore resets its age.
  Pseudonymous IDs can still be linkable. This decision covers no direct
  identifiers, side-table values, raw logs, backups or other data. It grants
  no separate approval for project or machine deletion. Operators must assess
  their own deployments.

## 5. Access

- **Operators (platform admins):**
  - `GET /v1/admin/audit-events`, with filters `after_seq`, `before_time`, `after_time`,
    `actor_id`, `project_id`, `action`, `target_id`, `outcome`;
  - keyset pagination on `seq`, 200 events per page at most, and a `next_after_seq` cursor;
  - the route uses the same query-string exception mechanism as the node inventory
    (`internal/httpapi/server.go:173`), or a JSON body on `POST …/query` to keep the
    no-query rule. The JSON body is the proposal.

  Every read records `audit.read`, with the filter digest in `details`. The route is
  browser-only, so the node-route matrix does not apply, but the browser authorization matrix
  gains rows: viewer, member, owner and admin of another project are refused.
- **Export:**
  - `shapebox audit export --from-seq --to-seq` writes NDJSON plus every checkpoint in range and
    records `audit.export`. The file verifies offline (§3.6);
  - the export is the hand-off format for an auditor and for the (b) sink;
  - side-table values are included only with `--include-subjects`, which is recorded as
    such.
- **Project admins and owners for their own project:** **HUMAN** (Q5). If yes:
  - `POST /v1/projects/{id}/audit-events/query` returns events whose `project_id` is that
    project, for the `owner` and `admin` roles;
  - operator-only fields are stripped: node IDs, certificate fingerprints, `source`,
    side-table values, and `details` keys marked operator-only in the registry;
  - such a view **cannot be chain-verified by the tenant**, because it is a filtered subset.
    Offering tenant-verifiable proofs (per-project sub-chains or Merkle inclusion proofs)
    is a larger design and is not proposed;
  - the route joins the cross-project authorization matrix (`TestAuthorizationMatrix…`), with
    the standard foreign-project, viewer and revoked-session rows.

## 6. Rollout

Migration numbers are assigned at implementation time. `0076` was the next free number at
`0e94fbd9`; OPS-05 K2a ([#700](https://github.com/Shapehost/shapebox/pull/700)) has since taken it, so S1 takes the next free number when it is built. Every slice is its own reviewed PR. None changes the node protocol. New
configuration keys (`audit_signing_key_file`, `audit_mac_key_file`, `audit_anchor`) are
optional; with none set the CP chains unsigned and reports so. A REV_S3 node agent talks to
a CP with any of these slices unchanged. The REV_S3 freeze is not reopened: these slices ship
in a later release.

| Slice | Content | Tests |
|---|---|---|
| **S1** schema and library | Migration `00NN` (next free number): `audit_events` (partitioned), `audit_chain_head`, `audit_checkpoints`, `audit_event_subjects`; `BEFORE UPDATE OR DELETE` row triggers and a `BEFORE TRUNCATE` statement trigger that refuse on `audit_events` and `audit_checkpoints` (for application bugs; §1 explains why this is not the tamper control). `internal/audit`: registry, canonical encoder, `RecordAndCommit`. No producers yet. Registry guard test (§2.2), initially allowlisting every existing site as "pending S3/S4" | Unit: golden canonical vectors; JCS edge cases; unknown key and over-length refusals; hash domain separation. Fuzz: the canonical decoder. PG: concurrent `RecordAndCommit` from 50 goroutines gives a contiguous `seq` and a valid chain; rollback leaves no row and no head advance; triggers refuse UPDATE, DELETE and TRUNCATE; latency budget measured on local SSD and on the lab02 database volume (§4.1); `RecordAndCommit` refuses a REPEATABLE READ or SERIALIZABLE transaction and a second head acquisition; a held head makes a waiting action fail with `503` after the lock timeout and roll back; a refusal event under contention is dropped and counted; guard test fails on a call site that commits after appending |
| **S2** checkpoints, anchors, verifier | Checkpoint job, Ed25519 signing, key rotation checkpoint, anchor exporter (file and S3-compatible put-only), `shapebox audit verify`, `checkpoint`, `export`; runbook | **Tamper-detection test** (PG): build a chain of 1,000 events with checkpoints and anchors, then as the database owner (a) edit one `details` byte, (b) delete a middle row, (c) swap two rows' `seq`, (d) truncate the tail below the last anchor, (e) truncate the tail above the last anchor, (f) rewrite and re-hash the whole chain without the keys, (g) rewrite, re-MAC and re-sign it with both keys, (h) edit and re-hash one row after the newest checkpoint without the MAC secret. Expect `fail` with the right `kind` for (a) through (d), (f) and (h, `mac_mismatch`); for (e), `pass_unanchored_tail` showing the shortened range; for (g), `fail` `anchor_mismatch` for anchored rows and nothing for the unanchored tail (the documented A2 window). Unit: receipt golden output; exit codes; refusal of a read-write role. PG: (i) A1 deletes the unanchored tail and resets `audit_chain_head`; the CP refuses to append and alerts; (j) a MAC-secret rotation checkpoint, then verify with both secrets passes and with only the new one fails `mac_mismatch` on the old range; (k) a database writer replaces `next_public_key` on a rotation checkpoint and signs later checkpoints with its own key: `fail` `signature_invalid`. Start-up refuses a key file readable by the database server's account |
| **S3** authn, authz, admin and node producers | Events for §1.1, §1.2 and §1.6 (login success and refusal, logout, password, OIDC, bootstrap, provisioning with `previous_role`, quota, artifact and transition policy, maintenance, enrollment, **node revoke with actor and optional reason code**, rotation, recovery, qualification). CLI paths record `operator_cli` and refuse the action without the MAC secret | PG per producer: the event is present with exact fields iff the action committed; replay writes none; refusal throttling. **Cross-node authorization matrix:** node-route handlers that now write events (enrollment redeem, rotation, recovery redeem, qualification) are re-run under `TestAuthorizationMatrixCrossNode`, which gains an assertion that a refused cross-node call writes no `succeeded` event naming the victim; `TestAuthzNodeMatrixCoversEveryNodeRoute` is unchanged because no route is added |
| **S4** lifecycle, guest-access, snapshot and checkpoint producers | Events for §1.3 to §1.5, including actor for machine create, stop, start, delete, the user cancels and aborts, and snapshot create, delete, restore (closes the "no actor" gap without altering `operations`); node-actor completion events for completion-audited actions (§4.1); `node.host_stack.changed` observation | PG per producer as in S3. Redaction tests: an exec with a known secret in argv and environment, and a file write with a known path, produce events in which no byte of the secret or path appears (searched across the row and side table). Browser authorization matrix unchanged (no new tenant route) |
| **S5** read API and export | `POST /v1/admin/audit-events/query`; optional tenant route (if Q5 = yes); `audit.read` and `audit.export` events | Browser authorization matrix rows for both routes (viewer, member, foreign owner, revoked session, non-admin); pagination stability under concurrent appends; export round-trip verifies offline |
| **S6** retention and subjects | Partition management, `audit.prune`, side-table expiry, capacity line | PG: prune keeps the chain verifiable from the checkpoint at `B-1` when `B` is the first row of a partition; prune refuses with a failed last export; side-table expiry keeps `pass`; a tampered side-table value gives `fail` `commitment_mismatch` |
| **S7** (optional) external sink | Outbox-style shipper from `audit_events` in `seq` order to the chosen sink, at-least-once, dedupe by `seq` | Shipper crash and restart produces no gap and no reorder in the sink; verifier `--anchor-url` against the sink copy |

The threat model (`docs/security/threat-model.md:120`, `:211`) and the register row are
updated by the slice that closes each part, not by this design.

## 7. Open HUMAN questions

Items marked **[security design]** decide the security properties. The others are
operational.

1. **[security design] Checkpoint key custody (D-04).** Where does the audit signing key
   live for beta: (i) a host file, (ii) a separate signer, or (iii) KMS or HSM? Who holds the
   pinned public key off-host? Who holds copies of the MAC secret (`audit_mac_key_file`),
   which every full verification needs and which can forge MACs? The proposal is (i) plus a
   mandatory anchor target for beta, and (ii) or (iii) for production. Must never equal the
   release key (REL-02).
   - **1b.** After a DR restore, does the new installation start a new epoch with a new key
     (proposed), or continue the source chain with the source key in the wrapped bundle?
2. **[security design] External anchor target and sink.** Which off-host anchor target for
   beta: a WORM bucket with a put-only credential, a separate host, or manual? Is a full
   event sink, option (b) and slice S7, wanted, and which one?
3. **[security design] Retention period, decided.** See §4.3 for Q3.
   - **3b.** The owner confirmed the limited account-deletion approval
     in [§4.4](#44-personal-data-and-gdpr-style-deletion) on 14 December 2026.
4. **Checkpoint cadence.** N minutes and M events, 5 and 10,000 proposed. This sets the A2
   detection window in §3.4.
5. **[security design] Tenant visibility.** May project owners and admins read their own
   project's events? If so, which fields are operator-only?
6. **Reads.** Should admin inventory reads, snapshot get and list, or operation-event
   streams be audited (not proposed)?
7. **Refusal recording.** Is the refusal list and 60-second suppression in §4.2 enough, or
   must every refused login be recorded individually?
8. **[security design] Beta: implement or accept.** May beta ship with SEC-07
   `accepted-risk` instead of slices S1–S4? The register's conditional-blocker row makes this
   depend on whether "beta tenants are promised auditability"
   (`docs/security/findings-register.md:153`). If the risk is accepted, the proposal is to
   still land the single most valuable gap fix: an actor and reason on node revoke. A
   further option is S3 without the chain (durable events with no tamper evidence),
   accepted as "auditable, not tamper-evident".
9. **Host-local operator actions.** Should host-stack sanction and disarm and teardown tools
   sign receipts and import them into the chain (not proposed here)?
10. **Two-person approval.** Is it required for any action, such as node revoke or `member.set
    owner`? It is out of scope here; the audit log records but does not prevent.
11. **[security design] Fail closed or open.** When the audit event cannot be written (head
    lock timeout, MAC secret missing, encoder refusal), does the action fail (proposed, §4.1)
    or proceed unaudited? Failing closed makes audit availability part of lifecycle
    availability.
12. **[security design] Database role split.** Should the CP stop running as the PostgreSQL
    superuser and table owner, with a separate migration role owning `audit_*` and the CP
    granted append-only privileges (§3.5)? Without it, A1 through the CP's own credential can
    run code as the database server's OS account, and the S1 triggers stop only bugs.
    **Decided yes (K8, 2026-12-05); built (§8, "Database role split").**

## 8. Implementation status

### Detached checkpoint verification on 15 December 2026

The [internal verifier](../../internal/audit/checkpoint.go) accepts a
separately trusted installation identifier, the pinned initial Ed25519
public key and an independently retained sequence of signed checkpoints.
It verifies the signatures and follows signed key changes before reading
the database. A review from genesis compares each signed digest with the
corresponding verified event. A [retained review](#reviewing-a-later-expiry-boundary)
uses earlier signatures to establish key succession, starts with the signed
hash at the previous boundary and checks only subsequent rows. Both reviews
require a reader role and use one read-only repeatable snapshot.
The [detached comparison](../operator/audit.md#compare-detached-checkpoints)
has its own report. The original CLI receipt remains hash-only. All database verification paths
now require permanent base tables and refuse reads subject to row filtering.

The optional [retention comparison](../operator/audit.md#compare-the-retention-boundary)
uses the same snapshot for event ages and signatures. The [paging test](../../internal/audit/retention_checkpoint_integration_test.go)
commits a fresh event during verification. The first review sees only
the original 1,000 expired events. A subsequent review sees the new event
and an older event behind it. The candidate stays at sequence 1,000.
A signature on a later event alone cannot establish the exact boundary.
No comparison checks legal holds, creates a checkpoint or removes events.

The [offline replay constructor](../../internal/audit/checkpoint.go)
accepts independently retained signed checkpoints ending at the chosen
boundary. It verifies key succession and signatures, then requires the
first retained event to follow that sequence and name the signed hash.
With no retained events, the head must equal the signed sequence and
digest. The receipt counts only replayed events. Its hash-only result
leaves the suffix unanchored. This check cannot prove the omitted events,
the selection of the boundary, completeness of the supplied checkpoints
or the export's freshness.

The [database regression](../../internal/audit/retention_checkpoint_integration_test.go)
simulates an export by selecting only events after the boundary. All rows
remain present. Dropping the first retained row produces `seq_gap`.
Supplying a differently signed predecessor hash produces `chain_break`.
[Unit tests](../../internal/audit/checkpoint_test.go) also cover key
rotation, sequence exhaustion and the genesis hash. The verifier rejects
a checkpoint with no representable successor. A final event at the
largest signed 64-bit sequence cannot wrap back to a negative sequence.

When later checkpoints are available, [VerifyRetainedExport](../../internal/audit/checkpoint.go)
checks each one during offline replay. It requires a signature exactly
at the supplied boundary and reports the number of unsigned events after
the last signed sequence. [Tests](../../internal/audit/checkpoint_test.go)
cover rotation at the boundary, truncation through a signed row and a
rewrite that still passes hash-only replay. An interrupted stream returns
no coverage. The PostgreSQL paging test streams both retained events with
and without a signature on the final event. This library check does not
establish export freshness, select the correct cutoff or authorize removal.

[ReviewRestoredSource](../../internal/audit/checkpoint_restore.go) checks the
initial source epoch immediately after restore, before any new append.
The caller supplies the complete detached source history and independently
identifies the exact signed checkpoint associated with the verified backup
manifest. Every signature must verify, including rotations after the
backup. Every checkpoint through the backup must match a row in one
read-only snapshot. The restored chain must end at the backup checkpoint.
A mismatched checkpoint, missing row or extra event fails the review.

The [`shapebox audit review-restored-source` command](../operator/audit.md#review-the-restored-source)
uses the combined review to check signatures and count event ages in one
read-only snapshot. It requires the same source trust inputs as
`verify-checkpoints` plus a single signed record in `--backup-checkpoint`.
`--backup-sha256` pins the bytes of that file. The operator must independently
associate that record with the verified backup manifest. Neither file digest
proves this association. A passing review can report overdue events and
later source signatures. It never expires events or initializes a new epoch.

Both this review and [ReviewRestoredSourceRetention](../reports/audit-restore-retention-2026-12-16.md) report later signed checkpoints as
`LostWithSource`. The count and sequence range refer to checkpoints.
The review cannot verify the omitted rows, establish that the source
was destroyed or detect an omitted final checkpoint. The ordinary
verifier still refuses a missing tail covered by a signature.
The [restore test](../../internal/cprecovery/audit_retention_restore_integration_test.go)
pins a checkpoint at sequence three and the manifest digest before the
source is removed. Three more events lead to checkpoints at four and six.
After fenced restore the source review reports those two checkpoints
separately. The verifier uses the source public key. Production backup
binding, fresh signing and MAC keys for the restored epoch and its first
linked event remain open.

The database verifier covers the initial epoch. Sequences start at one,
so a successful review from genesis counts as many events as the head
sequence. A retained review counts the head sequence minus the previous
boundary, even when earlier rows remain in the database. The internal
framing follows §3.1 with the §2.4 length prefixes. The installation ID
is 32 bytes. Sequence and creation time in Unix microseconds use eight
big-endian bytes each. Row hashes, public keys and key fingerprints are
32 raw bytes each. Missing successor fields have length zero. Signing
and MAC key changes may occur independently. A new signing key is checked
against its SHA-256 fingerprint under the prior signature. A subsequent
signature demonstrates use of that key. The MAC key ID records lineage
only. The library never receives a MAC secret.

The [PostgreSQL test](../../internal/audit/checkpoint_integration_test.go)
uses disposable keys and 1,003 rows. It rejects a substituted successor,
a missing signed row, and rewritten histories that pass ordinary hash
verification. Rewriting and shortening the unsigned tail still passes.
The caller must establish the freshness and completeness of the retained
set independently. A missing final checkpoint cannot be inferred from
the remaining signatures. The verifier grants no deletion authority.

S2 remains open for production signing and custody, per-row MACs, storage
and comparison of database checkpoints, off-host export, restore epochs
and operator integration.

### Original implementation

Built by [#715](https://github.com/Shapehost/shapebox/pull/715) (base
`codex/network-retention-integration`). These parts need no answer to §7:

- **Schema** (`migrations/0078_audit_events.sql`). It adds the `audit_events` table with the
  §2.1 columns except `source` and `row_mac`, which join with S2 as schema 2. It also adds
  `audit_chain_head`, a single row the migration inserts at seq 0 with 32 zero bytes. That
  row is the genesis: the first event links to it. Earlier actions are pre-chain. They stay
  in their own state tables and are not backfilled, because most of them have no actor. The
  triggers refuse `UPDATE`, `DELETE` and `TRUNCATE` on both tables. They also require each
  insert to link to `seq-1` (seq 1 links to genesis), and they let the head move only
  forward, onto the newest event. As §1 says, they stop bugs, not the role that owns the
  tables.
- **Not yet in the schema:**
  - partitions, which are needed only for prune (S6, Q3). The backup inventory also refuses
    a partitioned table (`internal/cprecovery/inventory.go`). A plain table can later be
    attached as the first partition without a rewrite;
  - `audit_checkpoints` (S2, Q1, Q4) and `audit_event_subjects` (S6, Q1, Q3).
- **Library** (`internal/audit`):
  - the closed registry (`actions.go`), with a typed details value per key. Strings are
    tokens of at most 128 bytes; integers must be within ±2^53;
  - RFC 8785 canonical details and the §2.4 canonical row and hash, pinned by a golden
    vector that an independent implementation computed.
- **`RecordAndCommit`** follows §4.1 and the #678 review. It checks the transaction is READ
  COMMITTED and that it has not already taken the head. It runs `SET CONSTRAINTS ALL
  IMMEDIATE`, so a deferred foreign key cannot wait on a row lock while the head is held. It
  then takes the head `FOR UPDATE`, appends every event with one `clock_timestamp()`,
  advances the head and commits. Any refusal rolls the action back.
- **Lock timeout.** `audit_head_lock_timeout_ms` is optional, from 100 to 60,000 ms, and has
  **no default**. The 2 s in §4.1 belongs to Q11. Unset, a waiter is bounded by its request
  deadline. On timeout the action rolls back with `audit.ErrHeadBusy`, which the API answers
  as `503 temporarily_unavailable`. Failing closed is the only mode built. It keeps "no
  action without its event", and it is how any database error in the action's transaction
  behaves today. A fail-open mode would need Q11 answered "open".
- **Verifier.** `shapebox audit verify (--config F | --database-url-file F) [--from-seq N]
  [--allow-writer]` recomputes every hash. It also checks that `seq` is contiguous, that
  each `prev_hash` names the row before it, and that the head names the last row, all in one
  read-only `REPEATABLE READ` snapshot. Its typed receipt carries its SHA-256 and states the
  limits: `mac: unchecked`, `signatures: none`, `anchor: none`. The result is
  `pass_unanchored_tail` or `fail`, with the first `seq` and a `kind`: `hash_mismatch`,
  `chain_break`, `seq_gap`, `schema_unknown`, `row_invalid` or `head_mismatch`. The exit code
  is 0, 4 or 1. It refuses a role that can write the audit tables unless `--allow-writer` is
  given.
- **Producers**, each in its action's transaction. Idempotent replays, refusals and no-op
  repeats record nothing:
  - `node.revoke` names the administrator and the node's previous state, with an optional
    reason (`compromised`, `decommission` or `other`). It comes from the revoke route's
    optional `reason` and from `shapebox user node-revoke --reason`;
  - `artifact_policy.revoke`;
  - `quota.machine.set`, `quota.publication.set` and `node.capacity.set`, with the previous
    values. The pool name is free text, so only `pool_changed` is kept;
  - the admissions of `machine.create`, `machine.stop`, `machine.start`, `machine.delete`
    (naming any implied stop), `snapshot.create`, `snapshot.delete`, `snapshot.restore` and
    `publication.create`, with outcome `accepted` and the operation ID;
  - `auth.login` (password, OIDC or bootstrap) and `auth.logout`. Logout is now one
    transaction;
  - `exec.start`, with the command digest only;
  - `terminal.attach` and `preview.attach`;
  - `qualification.accept`, with the node as actor and the SHA-256 of its certificate.

  An HTTP request adds the authenticated user's auth session to the user's own events. Every
  event carries the request ID. The registry guard (`internal/audit/guard_test.go`) maps
  every `INSERT INTO operations` site to its action or to a pending slice. It also fails
  when a file outside `internal/audit` names an audit table, or when code calls `Commit`
  after `RecordAndCommit`.

- **S1b producers**, built by
  [#750](https://github.com/Shapehost/shapebox/pull/750). Each is written in its action's
  transaction by `RecordAndCommit`, after the action's own locks. Replays and refusals
  record nothing.
  - **The user cancels and aborts.** `checkpoint.discovery.cancel` is synchronous, so its
    outcome is `succeeded`. `checkpoint.resume.abort`, `checkpoint.machine.delete` and
    `publication.restore.abort` are `accepted`, with the operation ID.
    `publication.cancel` is `succeeded` when the publication was not yet dispatched, and
    `accepted` when the node must drain it.
  - **The checkpoint operator routes.** There is one action per route family:
    `checkpoint.dispose`, `checkpoint.repair`, `checkpoint.retire`,
    `checkpoint.cold_recover`, `checkpoint.transition` and `reboot.collect`. The exact
    operations action goes in `details.family`. The outcome is `accepted`, the target is
    the machine, and `platform_admin` is set when the route requires an administrator.
  - **Node-receipt completion events** (§4.1). The registry marks an action
    completion-audited with `Spec.Completion`. A node-actor event for such an action
    takes its outcomes and details from that entry only, and it must name an operation.
    `machine.stop`, `machine.delete`, `snapshot.create`, `snapshot.delete` and
    `publication.create` record a second event in the receipt transaction. That event
    has the node actor, the certificate fingerprint, `succeeded` and the receipt's
    SHA-256, and it is linked to the admission by `operation_id`. The stop implied by a
    delete has no `machine.stop` admission: its completion links to the
    `machine.delete` admission through `details.stop_operation_id`. A receipt whose
    completion event cannot be written does not settle the operation (the test
    `TestAuditCompletionRollsBackWithItsReceipt`): the node gets the retryable
    `503 temporarily_unavailable` of any store failure, keeps its receipt and posts it
    again, and the operation settles once the event can be written. A test races
    concurrent quota changes against copies of one delete receipt: one copy settles,
    the others replay without an event, and the chain verifies
    (`TestAuditMixedProducersConcurrently`).
  - **Provisioning** through the admin API: `user.create`, `user.disable`,
    `project.create`, `member.set` and `member.remove`. The operation is the
    provisioning receipt. `member.set` and `member.remove` carry `previous_role`, read
    under the project lock. The email and the project name are not recorded; they wait
    for the side table (§2.3 rule 3).
  - **Enrollment:** `enrollment.ticket.issue` (ticket ID, reserved node ID and TTL) and
    `enrollment.ticket.cancel` (typed reason). `enrollment.redeem` has the new node as
    actor, with its certificate fingerprint, the `ticket` authentication method, the
    ticket ID and the CSR digest. Tokens, their hashes and pool names are never recorded.
  - **The guard** now reads an operations insert in any letter case and spacing, quoted
    or prefixed with `public.`. Spacing includes SQL comments and the escaped `\n` and
    `\t` of a Go string, and a quote may be escaped. It fails on any spelling whose
    action key it cannot read, and on any insert whose table is built by concatenation,
    a format verb or a template.
    A test pins the spelling variants. An insert inside a helper that does not commit
    maps to `<action> via <file> <helper>`, the caller that records it. A site whose
    action is a variable maps to `a|b|…`.

- **S3 node-identity producers**, built by
  [#807](https://github.com/Shapehost/shapebox/pull/807). Each is written in its action's
  transaction by `RecordAndCommit`; replays and refusals record nothing.
  - `certificate.rotate`: the node is the actor under the certificate it presented. The
    details are the new certificate's fingerprint, the CSR digest and the SHA-256 of the
    issuing CA certificate. The rotation key is node-chosen text and is not recorded.
  - `certificate.recovery.issue`: the administrator, with the ticket ID, the prior
    fingerprint, the CSR digest and the TTL. Never the token or its hash.
  - `certificate.recovery.redeem`: authorized by the administrator's one-use ticket, so,
    like `enrollment.redeem`, the actor is the node under its replacement certificate,
    with the `ticket` method. The details are the ticket ID, the prior and new
    fingerprints, the CSR digest and the issuing CA digest.
  - `certificate.recovery.cancel`: the administrator, the typed reason and the ticket
    state (`pending` or `expired`).
  - `artifact_policy.create`: the administrator and the manifest digest. The pool name is
    free text and is not recorded.

  The certificate events target the node (`target_kind` `node`), so a node's identity
  history reads from one index range. The acknowledgement that retires the predecessor
  after a rotation is not recorded yet; §2.2 proposes `certificate.rotate.acknowledge`
  for design review.

- **S3 account and registration producers**, built by
  [#811](https://github.com/Shapehost/shapebox/pull/811). Each is written by
  `RecordAndCommit` as the last step of its action's transaction, after the action's own
  locks. Replays, refusals and no-op repeats record nothing.
  - `auth.password.change`: the user, under the auth session that authorized the
    self-service change, naming the `auth_password_changes` row. Never a password, a
    password hash, a token or the email. The change is not idempotent by design
    (`internal/auth/password.go`): a repeat is refused, because the session is revoked
    and the old password no longer matches, so it records nothing.
  - `auth.oidc.unbind`: the first `operator_cli` producer. The actor is the literal
    `local` with the `local_cli` method, because `shapebox auth oidc unbind` writes to the
    database directly and the host operator is not known to it. The event names the
    `auth_oidc_changes` row; the issuer and subject stay in that table and wait for the
    side table (§2.3 rule 3). The exact retry after a completed removal records nothing.
    `shapebox` applies the configured `audit_head_lock_timeout_ms`. A held head fails the
    command with nothing committed, and the command already says that exact retries are
    safe. The command reads the database secret, so it has the same access as the other
    CLI writers. It does not yet read a MAC secret, because the MAC does not exist yet (S2,
    Q1).
  - `auth.session.revoke_all`: the second event of a password change, an unbind and a
    user disable, written in the same `RecordAndCommit` call as the first, so the two
    events have adjacent `seq` and one `occurred_at`. `details.sessions_revoked` counts
    only the sessions that the action revoked. A session already logged out keeps its
    first `revoked_at`, as before.
  - `transition_policy.create`: the administrator, with the policy digest and the source
    and target helper digests. `transition_policy.revoke`: the administrator, recorded
    only by the first revocation. The pool name is free text and is not recorded.
  - `template.register`: the administrator, with the stored sizes, the artifact policy,
    and, when set, the network mode and the runtime profile digest. The template name and
    pool are free text and are not recorded. The request digest is not recorded either,
    because it covers the name.
  - The local administrator recovery (`auth.password.recover_local`), OIDC bind, the
    bootstrap issue and renew and CLI provisioning still record nothing. They wait for
    the CLI MAC secret (Q1).

  No wire, route or migration change. Every path answers a held head as before: the
  browser and `shapebox user` routes give `503 temporarily_unavailable`, and `shapebox auth oidc
  unbind` gives its "outcome unknown; exact retries are safe" error. Retrying is safe on
  every path. Template registration and policy approval are keyed, and the `shapebox user`
  client keeps the key. A policy revocation is idempotent. A 503 password change commits
  nothing, so the browser's "try the new password, then the previous one" message still
  holds, and the change can be repeated.

- **S4 suspend, resume and completions**, built by
  [#836](https://github.com/Shapehost/shapebox/pull/836). Each event is written by
  `RecordAndCommit` as the last step of its action's transaction, after the action's
  own locks: idle lock, membership, request lock, quota, node capacity, then the
  head. Replays, refusals and conflicts record nothing.
  - `machine.suspend`: the admission, `accepted`, targeting the machine, with the
    suspend operation and `details.checkpoint_id`. On the browser route the actor is
    the user under their session. The idle controller suspends on the policy
    issuer's behalf, so its actor is the `system` component `idle_controller` (method
    `none`), the reason is `idle` or `max_runtime`, and `details.issuer_id` names the
    issuer. A later pass over the suspended machine records nothing.
  - `machine.resume`: the admission, `accepted`, with the resume operation,
    `details.checkpoint_id` and `details.retry` (whether it retries a retired
    attempt). A wake from the idle, terminal or preview route is a resume by the user
    whose access triggered it, under that session, with reason `wake`. A wake refused
    for capacity records nothing, and concurrent wakes admit one resume with one
    event.
  - **Completion events** (§4.1). The node's suspend receipt and resume receipt
    each record the node-actor `succeeded` event, with the certificate fingerprint
    and the receipt's SHA-256, linked by operation ID. So does the release receipt
    of a dispatched `publication.cancel`, which settles the cancel operation after
    the drain. The drain itself records nothing.

  No wire, route or migration change. A held head fails each path with
  `ErrHeadBusy`, and nothing commits. Every client retries safely. The browser
  answers `503 temporarily_unavailable` and the idle UI keeps its suspend or resume
  key until a success, so the retry commits once and a further retry is a replay.
  A wake carries no key: its retry re-reads the state. The node client
  (`checkpointPost`, `execPost`; the same at `REV_S3` `3cadf7d1` and `REV_S4`
  `1931f0d5`) marks a 5xx retryable. It keeps the journaled receipt and posts the
  same bytes again, without running the helper again. The idle controller's
  pass returns the error, logs "Idle reconciliation deferred" and retries on its
  next tick. The candidate has already been rotated to the back of the page.

- **S4 publication retention and restore**, built by
  [#931](https://github.com/Shapehost/shapebox/pull/931). Each event is written by
  `RecordAndCommit` as the last step of its action's transaction, after the action's own
  locks (membership, the publication project lock, node rows, publication and tombstone
  rows), then the head. Every event
  targets the publication. Replays, refusals and conflicts record nothing.
  - `publication.tombstone`: the user who requested the deletion, under their session,
    `succeeded` (the tombstone operation settles in the same transaction; remote
    collection is later node work), with the operation, `details.grace_seconds` and
    `details.publication_state` (`verified`, `released` or `canceled_dispatched`; the last
    is collected as a sweep).
  - `publication.tombstone_revoke`: the user, `succeeded`, with the revoke operation and
    `details.tombstone_operation_id`, the tombstone it ended. This is the record of the
    revoker that §1.4 found missing.
  - `publication.collection.reassign`: the platform administrator (`platform_admin`),
    `succeeded`, with the operation. The disposition the administrator asserted is the
    reason code, `source_revoked` or `source_declared_lost`. The details are
    `tombstone_operation_id`, `from_node_id`, `to_node_id` and `collection_started`.
  - `publication.restore`: the admission, `accepted`, with the restore operation and
    `details.machine_id`, the new machine, like `snapshot.restore`. Its completion is in
    the remainder below.

  Both `pending:` sites of the operations guard are now actions. The tombstone, its revoke
  and the reassignment share the insert helper `syncOperation`; the guard maps it to one
  clause per calling file and fails when another file calls the helper without a clause.
  No wire, route or migration change. A held head fails each path with `ErrHeadBusy`, and
  nothing commits: the routes answer `503 temporarily_unavailable`, and the browser's retry
  with the same key commits once.

- **S4 administrator paths, fail closed**, built by [#961](https://github.com/Shapehost/shapebox/pull/961) (SEC-07, after the owner's
  K8 decision of 2026-12-05). Every platform-administrator path in the CP now records its
  event, as the last step of its transaction, or is listed as a read. Each event below is
  written by `RecordAndCommit` after the action's own locks. Replays, refusals and
  conflicts record nothing in the action's transaction, and with the head held each path
  fails with `ErrHeadBusy` and commits nothing. Refusals of these administrator mutations
  are on the §4.2 refusal list (K9 accepted it with 60-second suppression), so the
  refusal-event slice (Q7 below), which is not built for any producer yet, must cover them
  too, in its own transaction.
  - `node.maintenance.set`: the platform administrator's typed maintenance transition
    (`POST /v1/nodes/{node}/maintenance-mode`), targeting the node, `succeeded`, with
    `from_mode`, `to_mode` and the `sequence` of its `node_maintenance_transitions` row. The
    exact retry replays and records nothing. Leaving maintenance is a capacity change and
    records `node.capacity.set` as before.
  - `reboot.root.register`: the administrator's recovery root registration
    (`POST /v1/recovery/roots`), targeting the node, `succeeded`, with the registration ID
    and the SHA-256 of the registration and of its graph. It is an observation, not
    execution authority; the node confirms it later.
  - `reboot.retire`: the project writer's reboot retirement
    (`POST .../machines/{m}/reboot-retire`), which fences the machine after the writer
    acknowledges the loss of process state. `accepted`, with the operation, the
    registration ID, the fence epoch and, when it replaces a pending retirement after a
    later boot, `superseded_operation_id`. Platform-admin rights are not needed, but the
    route had no event and fences a machine, so it is recorded here.
  - `reboot.collect.repair`: the administrator's collection repair window
    (`POST /v1/recovery/collections/repair`), `accepted`, linked to the `reboot.collect`
    admission by its operation ID, with the window's generation and SHA-256.
  - `checkpoint.transition.prepare`: the administrator's attestation of transition
    evidence (`POST .../checkpoint-transition-prepare`), `succeeded` (the preparation is
    stored; the node accepts it later), with the preparation, checkpoint, policy and
    artifact policy IDs and the evidence SHA-256. No operation exists yet; the admission
    that follows (`checkpoint.transition`, `details.family`
    `machine.checkpoint-transition`) names it.
  - `checkpoint.transition.observe`: the administrator's ownership observation
    (`POST .../checkpoints/{id}/transition-ownership-observation`). The read changes no
    machine state, but it issues a signed grant for a helper read on the host, so each
    grant is recorded, `accepted`, with the resume operation it observes, the checkpoint
    and the challenge ID. Each request issues a new challenge, so each records one event.
    A grant whose event cannot be written is not returned.
  - **The administrator guard** (`internal/audit/guard_admin_test.go`). The operations guard
    above sees only `INSERT INTO operations`; these paths write other tables. The new guard
    parses every function of `internal/machines` and `internal/enrollment` that calls the
    package's `admin` helper and requires an `adminSites` entry for it: an action that the
    function, or a function of the package it calls or that calls it, names and records
    with `RecordAndCommit`; or `read: <why>`, and then neither it nor any function it calls
    names SQL that writes; or `recheck: <why>`, and then it takes no actor (it re-checks the
    stored issuer of an admitted command on a node path). A new administrator path, a
    stale entry, a read that writes or a recheck that takes an actor fails it; a self-test
    pins each. A second test fails when a product file outside its known list names the
    administrator flag at all (`platform_admin` in SQL, or `PlatformAdmin` in Go, in any
    spelling), so an administrator check in a new file, in any clause order or on the
    session principal, cannot bypass the `admin` helpers; its self-test pins those shapes.
    The review of #961 widened it from the `platform_admin AND` SQL pattern, which missed
    `... AND platform_admin` and Go checks. The node CA
    cut-over is listed as a read: it is refused until K3 builds it.

  No wire, route or migration change. A held head answers `503 temporarily_unavailable`
  on each route; the maintenance transition, the preparation, the registration, the
  retirement and the repair are compare-and-set or keyed, so the retry commits once and a
  further retry replays. The observation has no key: its retry issues a new challenge.
  Tests ran on lab PostgreSQL 16 (one test per producer with exact fields, refusals and
  replays recording nothing and held-head rollback; the maintenance route's HTTP 503 and
  retry). A mutation pass killed 16 of 16 mutants, each by a test failure. The review killed
  15 of 15 more, including a held-head observation that returns its signed grant (now
  asserted) and the flag guard narrowed back to `platform_admin AND`.

- **Database role split** (Q12, K8), built by [#980](https://github.com/Shapehost/shapebox/pull/980) (migration `0092`,
  `migrations/runtime_role.go`, `shapebox db migrate`, `cmd/control-plane/database_role.go`;
  operator page [audit log](../operator/audit.md#database-role-split)).
  - **Roles.** The owner (migration) role owns the schema and every object in it and
    applies the migrations. The CP logs in as the runtime role, named by
    `database_runtime_role`. `migration_database_url_file` holds the owner's URL for
    `shapebox db migrate` and `control-plane-recovery restore`; it belongs to another OS
    account, and the CP refuses to start if it can open it, so code running as the CP
    account cannot reach the owner credential either.
  - **Grants.** `migrations.ApplyForRuntime` runs the migrations and the REL-05 floor check
    as the owner and then, in the same transaction and under the same advisory lock,
    reconciles the runtime role: `REVOKE ALL` and the listed `GRANT` on every relation of
    the schema (a restore carries no grant, and a hand-made grant is removed); `SELECT,
    INSERT, UPDATE, DELETE` on ordinary tables and views; `SELECT, INSERT` on
    `audit_events` and `node_service_upgrades`. Migration 0099 also allows
    `SELECT, INSERT, UPDATE` on `node_upgrade_heads` and `node_upgrade_outcomes`.
    The other grants include `SELECT, UPDATE` on `audit_chain_head`; `SELECT` on `schema_migrations`
    and `release_security_floor`; `USAGE, SELECT` on sequences; `USAGE` on the schema. It
    also revokes from `PUBLIC` what the start check refuses (`CREATE` on the schema,
    `TRUNCATE`, `REFERENCES` and `TRIGGER`, and everything on the audit, upgrade and read-only
    tables). Migration `0092` revokes `PUBLIC`'s privileges on the two audit tables and pins
    the `search_path` of the audit trigger functions (schema, then `pg_temp`): they run as
    the caller and name `audit_events` unqualified, and a temporary table of that name, which
    `TEMP` on the database (granted to `PUBLIC` by default) lets the runtime role create,
    would otherwise answer their link and head checks. Role names differ per installation,
    so no migration grants to a named role.
  - **Refusals.** Both the run and the CP start refuse a runtime role that is a superuser,
    has `CREATEROLE`, is a member of the owner of the schema or of any relation (even
    without `INHERIT`), is a member of `pg_read_server_files`, `pg_write_server_files` or
    `pg_execute_server_program` or of any superuser or `CREATEROLE` role, holds `CREATE` on
    the database, owns a function in the schema, or may set `session_replication_role`; an
    audit trigger function without that pinned `search_path`; an `audit_*` table
    without a rule (so `audit_checkpoints` must be given its privileges when it is built); a
    view over an audit table (DML through a view runs as its owner); and a `SECURITY
    DEFINER` function. The run also refuses a relation the owner cannot grant on, instead
    of letting PostgreSQL skip it with a warning, and the whole transaction rolls back.
  - **Start.** With the split the CP and `shapebox bootstrap` never migrate. The CP checks, in
    one read-only transaction, that `database_url_file` logs in as the configured role and
    that its privileges equal the grants above (an extra one, at table or column level, held
    directly or through `PUBLIC`, refuses; a missing one refuses with "run shapebox db
    migrate"), then that the schema is current, then reads the floor. Without the split
    nothing changes except one start-up line, `audit_role_split: off: …`.
  - **Restore.** With the split the restore logs in as the owner, so every restored object
    belongs to it. The archive holds no grant; `shapebox db migrate` writes them before the
    restored CP starts. Backups run as the runtime role, which reads every table.
  - **Tests** (lab PostgreSQL 16.16): the runtime role appends and advances the head, and
    PostgreSQL refuses it (SQLSTATE 42501, not the triggers) every `UPDATE`, `DELETE` and
    `TRUNCATE` of either audit table, every `DISABLE TRIGGER`, `DROP TRIGGER`, function
    replacement, new trigger, ownership change, `SET session_replication_role` and `SET
    ROLE` to the owner, with 24 concurrent producer events still verifying; each forbidden
    grant and each lost grant refuses the start and is reconciled by the next run; each
    unsafe role or schema object is refused by both; the browser and node authorization
    matrix, the node revoke route and five machines audit producer tests run as the runtime
    role; a backup through the runtime role restores as the target's owner role, the
    restored chain verifies, and after `ApplyForRuntime` the restored runtime role appends
    and cannot change it; `shapebox db migrate` and the CP start are tested end to end.
    A mutation pass killed 20 of 20 mutants, each by a test failure (one first failed to
    compile and was rewritten; one first survived, because other checks also refuse a
    one-key configuration, and is killed now that the test pins the "set together" message).
  - **Temporary tables** ([SEC-91](../security/findings-register.md#sec-91), follow-up of
    the #980 review). With SQL injection the runtime role could create a temporary
    `audit_events` in its own pooled session; PostgreSQL searches the session's `pg_temp`
    first for unqualified names, so later CP appends on that connection would have gone to
    it (no stored row changes, but new events hidden until the connection was recycled).
    Three layers now stop it. (a) `ApplyForRuntime` revokes `TEMPORARY` on the database
    from `PUBLIC` and the runtime role (only the database owner can, so the owner role
    must own the database, as the set-up already says), and both the run and the CP
    start refuse a runtime role that may create temporary tables, itself or through any
    role it can `SET ROLE` to (a temporary table outlives `RESET ROLE`). (b) The writer
    (`audit.RecordAndCommit`) names `audit_events` and `audit_chain_head` qualified by a
    schema in every statement: the CP fixes it at start, before it serves, from a fresh
    connection (`audit.SessionSchema`, `Recorder.Schema`); a recorder without one uses the
    transaction's own current schema and refuses a temporary one (`audit.ErrSchema`). The
    verifier does the same and casts through `pg_catalog` types (a temporary table also
    makes a type of its name, and `pg_temp` is searched for types before `pg_catalog`).
    The writer also calls only `pg_catalog` functions (`clock_timestamp`, `set_config`,
    `current_setting`): an injected `search_path` that lists a schema the role may create
    in before `pg_catalog` cannot back-date events or fake the isolation, held-head or
    lock-timeout checks (found by the independent review of #983). This holds with or
    without the split, and even where `TEMPORARY` is granted. (c) No connection-level
    `search_path` is set: an injected `SET search_path` overrides it, and with (a) no
    temporary object can exist while (b) does not depend on the path, so it would add
    nothing and could break an operator's own `search_path`. The CP uses no temporary
    table (no `CREATE TEMP` outside tests). Tests: the runtime role's `CREATE TEMP` of
    tables, views, sequences and `pg_temp.` names is refused (42501) after the run;
    `TEMPORARY` granted to the role or `PUBLIC` refuses the start and is revoked by the
    next run; membership of a role with `TEMPORARY` (without `INHERIT`) and a database
    the owner role does not own are refused by both; and with `TEMPORARY` granted back
    and temporary `audit_events` and `audit_chain_head` in the only pooled session, the
    configured writer, the schema-less writer and the verifier use the real tables, and
    an injected `search_path` with `pg_temp` first is refused without a configured
    schema and ignored with one. The fixture (`internal/rolesplittest`) now gives each
    split its own database owned by the owner role, as the set-up does, and both the run
    and the start name a runtime role that is a member of the database owner before its
    privileges. A mutation pass killed 17 of 17 mutants, each by a test failure (the
    control-plane recorder mutant first failed to build and was rewritten). The review's
    own pass (unqualified writer functions and casts, the insert placeholder, the
    temporary-schema test, database-owner membership) is in the register row.

**Until S2 the chain is not tamper-evident against a database writer.** With the role
split the CP's own credential is no longer such a writer; the owner role and a superuser
still are. The chain shows an edit,
deletion, insertion or reorder only when the writer does not re-hash every later row. A
deleted tail with a reset head is not detected at all; a test pins this. Remaining, by
blocker:

- **Q1, Q2, Q4:** the per-row MAC, signed checkpoints, off-host anchors and key custody.
- **Q1, Q3, Q7:** the subject side table, refused logins and refusal events (§4.2; K9
  decided Q7: the refusal list with 60-second suppression, which includes the refused
  administrator mutations of every S3/S4 producer above).
- **Q1:** the other CLI writers (bootstrap issue and renew, OIDC bind, local recovery,
  provisioning). §4.1 makes them need the MAC secret. OIDC unbind is recorded now, like
  every API producer, without a MAC; once S2 adds the MAC it must refuse without the
  secret, like the others.
- **S3/S4 remainder.** No §7 question blocks these, but each needs a written rule
  before it is built. Project-writer guest-access mutations without an event (idle policy,
  keepalive leases, desktop and file-transfer sessions, preview create and revoke, exec
  jobs) are the §2.2 guest-access list and wait for the same kind of rule (which session
  events count):
  - completion events of machine create, start, snapshot restore and publication
    restore. These settle through runtime observations, which also settle other command
    versions. They need a rule for which report counts, and for whether a `failed` boot
    records a completion;
  - completion events of the checkpoint operator families (about 20 receipt handlers)
    and the `failed` outcomes (a resume failure, a refused retirement, a discovery cancel
    that ends a suspend). The registry has no failed-completion shape (`Completion`
    allows `succeeded` only), and which receipt results map to `failed` is not written
    down;
  - `node.host_stack.changed` (§2.5): an observation whose actor (the reporting node or
    a `system` component) and trigger (which reported baseline digest change counts) are
    only sketched;
  - the rotation acknowledgement: `certificate.rotate.acknowledge` is proposed in §2.2 and
    needs design review before it is built;
  - positive event attribution on successful one-shot token redemption
    remains separate from the certificate tests. The [cross-node matrix](../../internal/httpapi/authz_node_matrix_integration_test.go)
    checks that refused requests leave the audit table unchanged. Where the
    caller may write its own state, it checks that no new accepted or
    successful event names the other node as actor or target or uses its
    certificate fingerprint. The caller also rotates its own certificate
    with a valid signing request. The test matches the event to the
    presented and issued certificate fingerprints, then verifies that
    replay returns the same certificate without adding a second event.
    Browser attempts include both redemption
    routes. Those routes use a token and ignore the node certificate.
- **S5 (Q5):** the read API and export.
- **S6 (Q3 and Q3b) remains open.** The [writer](../../internal/audit/record.go)
  assigns `occurred_at` from the PostgreSQL clock. [Migration 0078](../../migrations/0078_audit_events.sql)
  creates an unpartitioned table with triggers that refuse updates, deletes
  and truncation. No automatic 400-day expiry, subject table or account
  erasure workflow exists. Rows can remain past the approved period.
  Test expiry on both sides of the cutoff, mixed-age partitions, clock
  corrections, failed checkpoint export and restored data. Verify that
  pruning preserves chain verification and account deletion never extends
  retention. The [append-only tests](../../internal/audit/record_integration_test.go)
  cover the existing guards only. The [actor removal fixture](../../internal/audit/retention_account_integration_test.go)
  removes an isolated user row in PostgreSQL. Before and after removal,
  the 401-day event remains in the expired prefix and the 390-day event
  remains inside the retention window. Both timestamps, pseudonymous
  IDs and the chain boundary stay unchanged. The review authorizes no
  deletion. This fixture has no memberships, sessions or subject rows.
  A separate [fenced restore test](../../internal/cprecovery/audit_retention_restore_integration_test.go)
  removes the source database before restoring its backup. Events aged
  401, 390 and 402 days keep their timestamps and sequence order.
  Only the first event belongs to the expired prefix. The third remains
  blocked by the younger event at sequence two.
- **Q12 (decided yes, K8):** built (the role split above). Development Compose still runs
  the CP as the server superuser without the split and logs `audit_role_split: off`.
- **Q11 (decided closed, K8):** fail closed is the only mode built; no fail-open mode will
  be added.

### Reviewing a later expiry boundary

At `02deac9eb`, [offline expiry review](../../internal/audit/expiry.go)
also accepts an initial-epoch suffix after an independently supplied
previous boundary. Supply the entire fresh signed checkpoint history,
including both boundaries and the head, and all rows after the previous
boundary. Counts cover only the supplied suffix. Setting the proposed
boundary equal to the previous one retains every supplied event.
The [fixture](../../internal/audit/expiry_retained_test.go) checks the
400-day event clock to the microsecond across key succession and missing
actor lookup. The audit package passed native race tests. This review
cannot authenticate omitted events, establish freshness on its own,
resolve holds, erase accounts or authorize deletion.

The [PostgreSQL rehearsal](../operator/audit.md#rehearse-a-later-cut-in-postgresql)
uses the same signed predecessor and limits the query to later events.
The [database test](../../internal/audit/retention_checkpoint_integration_test.go)
kept all rows intact. It checked the empty suffix, key changes, a wrong
predecessor, missing signatures and a new append between pages. The next
snapshot required the new head signature. The reader refused a writer
role. The command reports the absolute signed head even when the retained
event count is zero.

Both retention readers reject a zero timestamp or a time that cannot
round-trip through Unix microseconds. The [database fixture](../../internal/audit/retention_time_integration_test.go)
verified that a signed event with a zero timestamp passes ordinary chain
verification but yields no retention evidence. The review does not
establish that older rows were removed, or that a clock is accurate.
