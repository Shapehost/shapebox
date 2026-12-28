# Snapshot publications: deletion, retention and collection

Status: DRAFT. This page describes behaviour in source on
`codex/network-retention-integration`. It is local source and contract
evidence only ([M4 retention report](../reports/m4-remote-retention-gc-2026-11-17.md),
[collection follow-ups report](../reports/m4-collection-followups-2026-11-17.md)).
No independent object-storage provider has been qualified, so nothing here is
an off-host durability or retention guarantee. See [CLI settings](#reading-the-recovery-view) before running any example.

## Delete a publication

A project member with write access (owner, admin or operator) can delete a
publication. Deletion records a **tombstone**; it does not remove objects at once.

```sh
shapebox user publication-delete --origin "$ORIGIN" --project "$PROJECT_ID" --publication "$PUBLICATION_ID" --request "$DELETE_REQUEST"
shapebox user publication-retention --origin "$ORIGIN" --project "$PROJECT_ID" --publication "$PUBLICATION_ID"
```

To undo a specific deletion, review the publication ID and set
`TOMBSTONE_OPERATION_ID` to the deletion's `tombstone.operation_id` from
the retention response. The recovery view also lists it as
`tombstone_operation_id`. Check that the selected publication still
offers **Undo delete**.

```sh
shapebox user publication-delete-revoke --origin "$ORIGIN" --project "$PROJECT_ID" --publication "$PUBLICATION_ID" --request "$UNDO_REQUEST" --tombstone-operation "$TOMBSTONE_OPERATION_ID"
```

`--request` names a locally persisted request. Reuse the same name to retry
after a lost reply; the control plane replays the recorded result. A name
already bound to other inputs is refused.

The dashboard sends the reviewed deletion ID automatically. If that
deletion has been undone and a new one created, a stale request fails
with a conflict. An exact retry can return the original success without
affecting the new deletion. Refresh recovery before deciding what to do
next. Older clients that omit the ID target whichever deletion is active
when the server acquires its lock. Do not remove the ID to retry a conflict.

For an export canceled after dispatch, recovery withholds **Delete** if
the cancellation release receipt is missing. Preserve the remote charge
and have the operator reconcile the release evidence. Before starting
collection, the collector rechecks the deletion operation, grace period
and retry schedule after taking the project and publication locks.

In the desktop dashboard, the project's snapshot-recovery list shows **Delete**
and **Undo delete** on each publication when they are eligible. Delete asks for
confirmation first.

What happens:

- New restores of the publication are refused at once. Restores admitted before
  the tombstone keep their authority, and their reference defers collection.
- Remote objects are kept, and the project's remote reservation stays charged,
  for the grace period. The grace period is control-plane policy
  (`publication_retention_grace_seconds`, default 7 days, 1 hour to 1 year);
  tenants cannot choose it.
- During grace, `publication-delete-revoke` (or **Undo delete**) cancels the
  deletion. Once collection starts, the tombstone cannot be revoked.
- After grace, the collector node collects the publication under the fences
  described in the [retention report](../reports/m4-remote-retention-gc-2026-11-17.md#product-behavior).
  The remote reservation is released exactly once, when the collector reports a
  verified collection.

`publication-retention` returns the latest tombstone, including
`collector_node_id`, `deferred_reason` (why collection is waiting),
`stranded_reason` (why a due tombstone is not handed out at all, see
[stranded tombstones](#stranded-tombstones)), and
`collection_started_at` / `collected_at`.

### Which publications can be deleted

- A verified publication (`verified`, or `released` after its source export
  was released) with a held remote reservation.
- A publication **canceled after dispatch** (`canceled_dispatched`). Its upload
  may have written chunks, and possibly its manifest, so its remote charge is
  held as debt. Deleting it makes that debt collectable. Because the chunk keys
  it wrote are unknown, its collection is a **sweep**: the collector lists the
  project's chunk keys and deletes only keys that no manifest in the project
  references. That includes manifests the control plane does not know about, for
  example after restoring an older control-plane backup. Any manifest it cannot
  read or decode stops the sweep before deletion. The node's storage adapter must
  support listing (the S3 adapter does). A sweep holds the same project fence as
  any collection, so new uploads in the project wait until it completes.

A `canceling` publication cannot be deleted until its node has drained and
released the cancellation.

### Large collections

A collection does not have to fit one node request or one node run:

- **Paged plans.** The control plane hands the plan out in pages of at most
  32 KiB of protector entries, so no node request or response exceeds the
  node's 64 KiB bound, however many publications the project has. Every page
  names the digest of the whole plan, the hand-out attempt and its position.
  The node fetches the pages in order and recomputes the plan digest before it
  deletes anything. A missing, reordered or altered page, or a page from another
  attempt, stops the run with nothing deleted. Pages are served only to the
  assigned collector, only for the current attempt, and only within its lease.
- **Resumable progress.** While it deletes, the node records progress with the
  control plane (`snapshot_publication_collection_runs`), bound to the plan
  digest. The next hand-out of the same plan resumes from it, so a collection
  longer than one 15-minute run continues in the next lease without deleting a
  key twice or skipping one. A hand-out whose recomputed plan differs starts
  over. The control plane accepts only progress that moves forward, for the
  current attempt, within the lease. If it refuses a report, the node stops
  deleting. The target manifest is still deleted last, by the run that has
  deleted every other key. Completion must account for at least the recorded
  progress, and the remote reservation is released once, as before.
- **Sweep cursor.** A sweep lists the project's chunk keys in windows (at most
  65,536 keys) after a recorded cursor. Every run first lists every manifest
  in the project (at most 65,536), and binds that listing by digest. If the
  listing differs on resume, the sweep stops and keeps everything. A window is
  marked against every manifest before any key in it is deleted. Marking and
  deletion both resume across runs, so neither the number of chunk keys nor
  the number of manifests has to fit one run.

Older nodes that cannot fetch pages are handed only plans that fit one page.
A larger collection is not started for them, so project uploads are not fenced
by a collection that cannot run.

## Collection when the collector node is lost

Collection runs on one assigned **collector** node. Initially that is the node
that uploaded the publication, because it holds the destination credentials. If
that node is gone, a platform administrator who also has write membership of the
project can move collection to another node. Set `NODE_ID` to the new collector and `DISPOSITION` to `source_revoked` or `source_declared_lost`.

```sh
shapebox user publication-collection-reassign --origin "$ORIGIN" --project "$PROJECT_ID" --publication "$PUBLICATION_ID" \
  --to-node "$NODE_ID" --source-disposition "$DISPOSITION" --request "$REASSIGN_REQUEST"
```

The API is `POST /v1/projects/{project}/publications/{id}/collection-reassign`
with `{"key","to_node_id","disposition"}`.

The control plane refuses the move unless all of these hold:

- the tombstone is live and not yet collected;
- `source_revoked`: the current collector is revoked. `source_declared_lost`
  records your explicit declaration that it is lost; the control plane cannot
  verify that declaration;
- if collection already started, its **lease** has expired. Each hand-out of a
  started collection takes a one-hour lease. A node bounds one collection run to
  15 minutes from before it asks for the plan (checked on the wall clock before
  every deletion, so a suspended host that resumes late deletes nothing more),
  so the previous collector's run has ended before the lease expires. A refused move during a live lease returns
  `409 conflict`; retry after the lease (`collection_lease_until` in
  `publication-retention`);
- the target node is enrolled, not revoked, in the project's pool, and is not the
  current collector;
- this control plane is configured with the publication's destination identity.

Each refusal above answers `409 conflict`, as does reusing a request key with
changed values. A caller that is not a platform administrator with write
membership of the project, and a publication id that is unknown or belongs to
another project, is refused `403 unauthorized` before the key or any state is
read, so the answer is the same for another project's real id and a random one.

The node checks the returned tombstone on both initial and replayed
completion. The project, publication, deletion operation, assigned
collector, plan digest and collection report must match. A revoked
tombstone or missing collection time also fails the check. If the reply
is lost or inconsistent, inspect `publication-retention` before assuming
the charge is still held. The control plane can commit the collection
before the node receives a reply.

After the move, the previous collector can no longer fetch or complete the
collection. The new collector must report the same destination identity (backend
ID, configuration digest and scope) when it asks for work; otherwise it gets
no work for that publication and nothing is recorded on the tombstone. The
node's other collections are still handed out. A node that reports no
identity is handed only collections of its own source publications. Such a
tombstone shows `stranded_reason` in `publication-retention` and counts in
`shapebox_publication_tombstones_stranded`
([stranded tombstones](#stranded-tombstones)). Configure the target node's
publication backend file for the same destination before you reassign. The plan, its reference
fences, and the single remote-charge release are the same as for the original
collector. Each move is recorded in `snapshot_publication_collection_assignments`
with its operator and disposition.

One case differs by disposition. If the source node never released its export
reference (the publication is `verified`, not `released`), collection waits with
`deferred_reason=transfer_reference`. That wait is waived only when the source
node is **revoked**: a revoked node cannot authenticate to obtain export authority
or report again. A `source_declared_lost` move alone keeps waiting. Revoke the
node (`POST /v1/nodes/{id}/revoke`, see [nodes](nodes.md#revocation)) if it will
not return.

## Stranded tombstones

The collection hand-out skips, without writing anything, a tombstone its
collector cannot be handed, and a revoked or silent collector asks for
nothing. Such a tombstone has no `deferred_reason`. The control plane now
records the destination identity each collector last reported with a
collection poll in `snapshot_publication_collector_reports`. A changed
report writes immediately. An unchanged report refreshes after a minute.
The report carries no endpoint or secret. From it,
`publication-retention` derives `stranded_reason` for a live, uncollected
tombstone past grace:

| `stranded_reason` | Meaning | What to do |
|---|---|---|
| `collector_revoked` | The collector node is revoked; it can never ask again | Reassign (`source_revoked`) |
| `collector_not_reporting` | No collection request from the collector for an hour (never, down, worker off, or busy with exports for longer than a run) | Check the node; reassign if it is lost |
| `collector_identity_unreported` | The collector was reassigned and reports no destination identity | Configure its publication backend file for the publication's destination |
| `collector_identity_mismatch` | The collector reports another destination identity | Fix its backend file, or reassign to a node with the right one |
| `no_collector_holder` | Only with `"enforce"` ([enforcement](#enforcement)): no node in the project's pool holds a live collector holder row for the publication's destination | Grant a collector holder, then reassign to it |
| `collector_not_holder` | Only with `"enforce"`: another node holds one, the collector does not | Reassign to a collector holder, or grant the collector one if it holds the collector credential |
| `collector_role_mismatch` | Only with `"enforce"`: the collector holds one but its last request did not report `credential_role` `collector` (no role, as every `REV_S3` node, or `publisher`) | Upgrade the node and set `"role": "collector"` in its backend file, or reassign |

The report reasons come first, then the three holder reasons in the order
shown. No value means the tombstone is due and will be handed out (or is waiting
for the reason in `deferred_reason`). `stranded_reason` is evidence, not
authority: the hand-out still checks the identity the node reports at that
moment. The gauge `shapebox_publication_tombstones_stranded{reason}`
counts the same tombstones ([observability](../observability.md)).

`stranded_reason`, including the three holder reasons, is not operator-only:
every member of the project reads `publication-retention`. The holder reasons
say no more than `collector_holders` and `collector_holder_role` below
([SEC-89](../security/findings-register.md#sec-89)).

## Credential holders

The [beta policy](../decisions-brief.md#storage-and-retention) uses one
credential per installation and role, plus a separate read-only verifier
credential. A **holder** is a
platform administrator's record that one node holds the bucket credential of
one role (`publisher` or `collector`) for one destination identity. The record
is the authority. By default (`publication_collector_holders` `"off"`) it is
**recorded and shown only**: the collection hand-out, reassignment, the initial
collector and the stranded reasons are unchanged. The opt-in `"enforce"` mode
is described under [enforcement](#enforcement). The [Q6 decision](../design/publication-credential-holders.md#7-human-questions)
requires lab evidence for S3 before enforcement becomes the default.
Revocation leaves any existing collection assignment in place. Only a
platform administrator can [reassign it](#collection-when-the-collector-node-is-lost).

```sh
shapebox user publication-holder list --origin "$ORIGIN" [--node NODE] [--after CURSOR]
shapebox user publication-holder grant --origin "$ORIGIN" --node NODE --role publisher|collector \
    [--backend-id ID --backend-config-sha256 HEX --backend-scope local|independent_unqualified]
shapebox user publication-holder revoke --origin "$ORIGIN" --holder HOLDER_ID --confirm HOLDER_ID
```

- `grant` names this control plane's configured destination unless all three
  `--backend-*` flags are given. It refuses a node that is unknown or revoked
  (`409 node_unknown`, `409 node_revoked`). A node has at most one live row
  per destination identity: repeating a grant with the same role answers
  `"replayed": true`; another role is `409 holder_role_conflict` (revoke the
  row first). With neither flags nor a configured destination it answers
  `409 publication_backend_unconfigured`.
- `revoke` withdraws one row (`409 holder_not_found` for an unknown ID). A
  repeat answers `"replayed": true`. Withdrawing a row does not touch the
  bucket credential, which stays valid at the provider until it is rotated.
- Revoking a node (`shapebox user node-revoke`) withdraws its live rows in the
  same transaction. A fenced restore's bulk revocation does not, so restored
  nodes' rows stay live and `list` shows them as `node_revoked`.
- Each grant and withdrawal records `publication.holder.grant` or `.revoke`
  ([audit](audit.md)). Rows are never deleted, and a row's node, identity and
  role never change.
- Routes: `GET /v1/publication-credential-holders[?node=ID][&rotation_due=true][&after=CURSOR]`,
  `POST /v1/publication-credential-holders`,
  `POST /v1/publication-credential-holders/revoke`. Administrators only; the
  POSTs are step-up sensitive.

### Reading all holder records

Each page contains up to 500 records. Live grants come first, followed by
withdrawn grants. Within each group, newer grants come first and equal
timestamps sort by holder ID. When `truncated` is true, copy `next` into
`--after` on the next call. Keep the same node and rotation filters.

```sh
shapebox user publication-holder list --origin "$ORIGIN" --node node-a --rotation-due
shapebox user publication-holder list --origin "$ORIGIN" --node node-a --rotation-due --after "$cursor"
```

Set `cursor` to the previous response's `next` value. A final page has
`truncated: false` and omits `next`. If an older server returns a truncated
page without a cursor, the inventory is incomplete. Upgrade the server
before relying on the result.

Each request rechecks administrator access and reads a new database
snapshot. For a complete inventory, keep the holder set stable and finish
listing before recording rotations. Restart from the beginning after
changes. A withdrawn or filtered-out anchor can invalidate a cursor.
Other rows may move between requests without invalidating it. A recorded
rotation says nothing about whether the provider has disabled a credential.

### The node's own role (consistency check)

A node's publication backend file may name its credential role, outside
`destination`, so the destination identity is unchanged:

```json
{"destination": {...}, "credentials_file": "/etc/shapebox/publication/credentials.json", "role": "collector"}
```

A node whose file names a role sends it with each `collection-next` poll as
`credential_role`. A node whose file names none sends exactly the request of
`REV_S3`. The control plane records the role next to the reported identity and
`list` compares them. **A reported role never grants anything**: a node that
reports `collector` without a holder row is handed nothing more than before.

| `report_status` (live rows) | Meaning |
|---|---|
| `consistent` | A request in the last hour reported this identity and this role |
| `node_revoked` | The node is revoked |
| `not_reporting` | No collection request for an hour |
| `identity_unreported` / `identity_mismatch` | The node reports no or another destination identity |
| `role_unreported` | The node's file names no role (every `REV_S3` node) |
| `role_mismatch` | The node's file names the other role |

A node whose file says `"role": "publisher"` skips the stale multipart sweep,
because a narrowed publisher credential has no multipart abort permission.
Collectors and legacy nodes without a role still attempt the sweep. If
every node is a publisher, stale uploads accumulate.

**Upgrade order.** Backend files are decoded strictly, so an older binary
refuses a file that sets `role`, and an older control plane refuses a
collection request that carries `credential_role` (`400`). Upgrade the control
plane, `control-plane-recovery` (it reads the same backend files) and the node
agent first, and only then set `role` in any backend file.

### Optional access key ID reports

To compare the key IDs nodes report, set `"report_access_key_id_sha256": true`
beside `"role": "collector"` or `"role": "publisher"` in the protected
backend file, outside `destination`. Reporting defaults to off and works
independently of holder enforcement. Follow the [schema 103 compatibility
order](upgrade.md#publication-key-id-reports-0103) first. Omit the option
entirely while any older reader uses that file. Even `false` is an unknown
field to those readers. Managed installations pin the backend file at
installation. Replaying a plan cannot change it.

The agent reads the setting at startup. On each paged `collection-next`
poll it checks the backend settings again and reads the current protected
credentials. It sends only the SHA-256 of the decoded access key ID as
`access_key_id_sha256`. The ID, secret key and session token stay out of
the report. A change to the backend settings requires an agent restart.
If the settings no longer match or the credentials cannot be read and
validated, the agent skips that poll with an error. Check the timestamp
before relying on an earlier report.

Use [the administrator listing](#reading-all-holder-records) and compare
`reported_access_key_id_sha256` with `reported_backend`, `reported_role`
and `reported_at`. Each holder row for a node shows that node's latest
report, including on withdrawn rows and rows for a different destination.
It does not identify the credential at grant time. A successful poll
without a digest clears any earlier value, including when an older agent
polls. A missing digest gives no evidence about the key.

Treat the digest as sensitive identifying metadata. Keep holder output
and [metadata backups](backup-restore.md) private. Project members cannot
see the digest through `publication-retention`. Matching digests can help
locate nodes reporting the same ID. Changing a secret or session token
under that ID leaves the digest unchanged. The digest is self-reported and
cannot prove provider access or [rotation](#credential-rotation-report).
The digest itself does not change `rotation_due`, `report_status` or
collector eligibility.

### Enforcement

Slice S3. Set `"publication_collector_holders": "enforce"` in the control
plane configuration (default `"off"`; any other value refuses start) and
restart it. A node is then an **eligible collector** of a publication only
when all of these hold:

1. a live holder row records it as `collector` for the publication's
   destination identity;
2. its collection request reports that identity and `credential_role`
   `collector` (for a reassignment target: its last request, within the hour);
3. it is not revoked, has a certificate and is in the project's pool.

With `"enforce"`:

- **Hand-out.** A node is handed only the collections it is an eligible
  collector of. Other due tombstones are skipped without any write and show
  `no_collector_holder`, `collector_not_holder` or `collector_role_mismatch`
  ([stranded tombstones](#stranded-tombstones)). A node that reports no role
  (every `REV_S3` node) still publishes and restores, but is handed no
  collection, not even of its own publications.
- **Runs in flight.** Each page, progress report and completion of an
  uncollected collection also requires the collector's live collector holder
  row. Withdrawing the row (or revoking the node) stops a running collection
  at its next request with `409`: progress so far stays recorded, the
  tombstone and the remote charge are kept, and the next hand-out goes only
  to an eligible collector. A completion replay of a collected tombstone needs
  no row.
- **Reassignment.** `publication-collection-reassign` refuses a target that is
  not an eligible collector with `409` and a reason, and records nothing:
  `no_collector_holder` (no node in the pool holds one),
  `target_not_collector_holder`, or `target_role_mismatch` (the target holds
  one but has not reported this identity with `credential_role` `collector`
  in the last hour: start the upgraded node agent with `"role": "collector"`
  and wait for its next collection request). `source_declared_lost` stays
  allowed, toward an eligible target only.
- **Initial collector** (slice S4). A new tombstone's collector is its
  source node if the source is an eligible collector. Otherwise the control
  plane picks, once and in the delete request's transaction, the eligible
  collector of the project's pool with the fewest live, uncollected
  tombstones (ties by node ID). The pick is recorded in
  `snapshot_publication_collection_assignments` with disposition
  `source_not_collector`, the delete request's operation and its requester,
  and `publication-retention` shows the picked node as `collector_node_id`.
  Project members read that field (and the delete response), so the pick
  tells them which node of the pool holds the collector credential, and its
  load count spans every project's tombstones
  ([SEC-89](../security/findings-register.md#sec-89), accepted on
  5 December 2026).
  With no eligible collector the source stays the collector and the tombstone
  strands with a holder reason once due. A pick does not waive the
  `transfer_reference` wait: only a revoked source does.
- **Never a fallback.** Collection never goes to a node that is not a
  holder. With no collector holder, a delete request is still accepted, the
  tombstone waits with `no_collector_holder`, and the remote charge stays
  held. `ShapeboxPublicationTombstonesStranded` fires after an hour.

**Order.** Before `"enforce"`: upgrade the control plane, `control-plane-recovery`
and the nodes meant to collect; set `"role"` in their backend files; grant
their holder rows; and check `shapebox user publication-holder list` shows them
`consistent`. Then switch to `"enforce"` and watch the stranded gauge: a
tombstone stranded with a holder reason names what to fix. Tombstones that
exist when you switch are not re-picked: reassign them. A fenced restore
revokes every node, so under `"enforce"` every due tombstone strands until
holders are granted to the re-enrolled nodes. Switching back to `"off"`
restores the previous selection at once and changes no row.

`publication-retention` also shows, for the tombstone's collector and the
publication's destination identity: `collector_holder_role` (its live holder
row, if any), `collector_reported_role` (the role it last reported) and
`collector_holders` (live `collector` holders of the identity on non-revoked
nodes of the project's pool, shown also when it is `0`). These are evidence only.

The collector ID, stranded reason and holder evidence in one retention
response come from the same database snapshot. If a reassignment overlaps
the read, that response can still describe the previous collector. Refresh
after the move commits before acting on the new collector's status. See the
[overlapping reassignment test](../reports/s24-holder-reassignment-2026-12-14.md).

### Credential rotation report

Slice S5. Revoking a node does not revoke its bucket credential at the
provider: the credential stays valid until someone rotates it. Every holder
row of a revoked node whose credential is not recorded as rotated is
**rotation due**, whether the row is live (a fenced restore revokes nodes
without withdrawing their rows) or was withdrawn with the node.

```sh
shapebox user publication-holder list --origin "$ORIGIN" --rotation-due [--node NODE] [--after CURSOR]
shapebox user publication-holder rotated --origin "$ORIGIN" --holder HOLDER_ID --confirm HOLDER_ID
```

- Every row of `list` carries `rotation_due`; `--rotation-due`
  (`GET /v1/publication-credential-holders?rotation_due=true`) lists only
  those rows. The gauge `shapebox_publication_credential_rotation_due`
  counts them.
- Check for other authorized users of the shared credential before rotation.
  Include nodes with missing or stale reports in that review. After rotating
  (or deleting) the credential at the provider, record each affected row with
  `rotated` (`POST /v1/publication-credential-holders/rotated`). It refuses a
  row whose node is not revoked (`409 node_not_revoked`), and an unknown row
  (`409 holder_not_found`). A repeat answers `"replayed": true`. Each mark
  records `publication.holder.rotated` ([audit](audit.md)). A mark is written
  once and never cleared.
- The report is for administrators only. It is not shown in
  `publication-retention`, which project members read.
- The [operator decision](../decisions-brief.md#storage-and-retention) requires
  rotation within 24 hours of node revocation. A nonzero count for one minute
  triggers [a warning](../runbooks/alerts.md#shapeboxpublicationcredentialrotationdue).
  It does not block grants or rotate credentials automatically.

## Node publication journal retention

A node keeps one journal record per publication it was handed. Until this
release the records were never freed, so a node that had journaled 1,024
publications could not journal another cancellation ([SNP-33](../security/findings-register.md#snp-33)).

Now a node frees a record only after the control plane confirms the
publication is settled:

- The record must be terminal on the node: the control plane acknowledged
  the helper release of the verified upload (`released`) or of the dispatched
  cancellation (`canceled_dispatched`).
- The node sends `POST /v1/nodes/publications/journal-retire` with the helper
  release receipt it holds. The control plane accepts only that publication's
  node, only a settled outcome, and only the exact stored receipt (by
  digest). It records an immutable row in
  `snapshot_publication_journal_retirements`, and replays it on retry.
- From then on, every node export request for the publication is refused
  (`409 conflict`), and database triggers freeze its state and receipts.
  Deletion, the tombstone and collection are unaffected: they never use the
  node journal.
- Only after the confirmation does the node unlink the record and sync the
  directory. A crash or power loss before that sync can leave the record; it
  is still terminal, and the next retirement is an exact replay. A record is
  never removed without a control-plane retirement.

A node keeps the newest 512 records as local evidence and retires older
terminal ones, oldest first, at most 64 requests per poll. A record the
control plane refuses to retire (for example, after a control-plane backup
restore lost its settled state) is kept and asked about again after an hour.
It never blocks the records behind it. The node counts each refusal only as an
incomplete publication iteration (`shapebox_node_worker_errors_total{worker="publication"}`);
`shapebox_node_publication_journal_records{record="retire_refused"}` shows
how many records are currently refused, and `{record="journal"}` the journal
size ([observability](../observability.md)). The control plane keeps no record
of a refused retirement. An unavailable control plane stops
retirement for that poll only.

Retirement frees only the node journal slot. The control plane's lifetime
counts (1,024 publications per node and per project) and the helper's 1,024
export references still count retired publications. See
[known limits](#limits).

### A cancellation the node cannot journal

If the journal is full of records that cannot be retired, the node cannot
journal a cancellation for a publication it has no record of. It refuses it,
journals nothing and asks the helper nothing, as before. Now it also reports a
typed refusal (`POST /v1/nodes/publications/cancellation-refused`, reason
`node_journal_full`, with its record count):

- The publication stays `canceling` with its holds. `GET` of the publication
  (`shapebox user publication`) shows `cancellation_refusal` with the reason,
  the node's record count, the number of refusals and the first and last
  refusal times, until the node drains the cancellation.
  The dashboard and `shapebox user snapshot-recovery` show the same
  details. In the recovery JSON, look for
  `publications[].publication.cancellation_refusal`.
  Ask the operator to check the node's publication journal, then refresh
  recovery. The refusal disappears when the node drains the cancellation.
  Staging and the source reference can remain held until the export is
  released. Check the current reservations separately. A
  `canceled_dispatched` publication can still carry a remote charge until
  collection finishes.
- `shapebox_publication_cancellations_refused{reason="node_journal_full"}`
  counts such publications.
- The control plane hands out cancellations the node has not refused first,
  least recently refused next. Today admission allows one dispatched,
  unreleased publication per node, so a node has at most one `canceling`
  publication; this ordering only matters if that changes.
- The node still flushes its own unfinished records, then runs collection, in
  the same poll.

## Limits

- Source and local contract evidence only (PostgreSQL 16, SeaweedFS 4.53
  and MinIO). Delete/list consistency, versioning and object lock on the
  qualified provider are untested.
- A sweep honors at most 65,536 manifests per project; above that it keeps
  everything and the debt stays charged. There is no total chunk-key bound.
- A plan names at most 1,024 other publications in the project (as before);
  a larger project keeps its tombstones uncollected.
- The control plane records which nodes hold which destination credentials
  ([credential holders](#credential-holders)). It enforces the record only with
  the opt-in `"enforce"` ([enforcement](#enforcement)); by default the node's report is the only check.
- Lifetime counts (SNP-33): the control plane admits at most 1,024
  publications per node and per project, counting every row ever admitted,
  and the node helper keeps at most 1,024 export references, released ones
  included. Journal retention does not change either count, so a node that
  has exported 1,024 publications still exports no more. Reclaiming those
  counts needs a product decision; see
  [journal retention](../publication-journal-retention.md#decision-needed).
- `source_declared_lost` trusts the administrator. A node that is alive but
  declared lost cannot collect once the move commits, but it is not otherwise
  fenced.

## Resuming a sweep after an interruption

The manifest listing digest covers object names. A replacement under the
same name leaves that digest unchanged. Before deleting from a resumed
window, the collector rereads the plan protectors already applied to that
window and checks each available SHA-256 pin. It also checks that the saved
marks cover their references. A completed window must account for every
listed protector. An inconsistency stops deletion and keeps the debt held.

Each run also compares the target's direct read with the listing. For an
unlisted plan protector without a pin, the collector requires a direct
read to confirm absence. An unlisted pinned protector always stops the
sweep. If only the final manifest deletion remains after a restart, the
collector checks the listed plan protectors again before finishing. These
checks cover up to 1,024 planned protectors. See the
[interrupted sweep tests](../reports/s24-sweep-consistency-2026-12-14.md).

The collector still relies on the project write fence. A foreign
manifest outside the plan can contribute saved marks without being reread.
An unpinned protector cannot prove that its current bytes match an earlier
generation. A writer outside the fence can still change objects during a
run. Investigate unexpected changes before retrying.

## Stalled uploads

If a publication remains pending, check the node's **Worker errors** panel
for publication HTTP 507 responses. The [capacity procedure](../runbooks/alerts.md#object-store-capacity-during-publication)
covers provider quotas, delayed space reclamation, automatic retries and
cancellation. Keep the existing identity and reservations until the upload
verifies or cancellation and cleanup settle. A provider can also return
generic errors when full.

## Reading the recovery view

Set `ORIGIN` to the HTTPS origin used at login, without a path or trailing
slash. Repeat any custom `--ca-file` and `--state-dir` options used at login.
Set `PROJECT_ID` to your project ID and look up `PUBLICATION_ID` in the
recovery view. Use distinct request names for deletion, undo and
reassignment. Run only the action you intend.

Open the project's snapshot recovery list or run
`shapebox user snapshot-recovery --origin "$ORIGIN" --project "$PROJECT_ID"` with your configured
client. Use **Source machine** to identify the machine captured by a
snapshot. **Captured disk sizes** shows the logical root and data sizes
at capture. An unavailable size is unknown, not zero.

Match **Source snapshot** on a publication to the snapshot ID. A local
reservation can fall to zero while the publication retains its remote
reservation. Check both rows before deleting anything. After deleting a
publication, follow its collection status until release is verified.

A canceled export can still have a remote reservation. For
`canceled_dispatched`, check the publication's **Next step** and available
actions. If you intend to remove the remaining objects and deletion is
available, choose **Delete** on the publication or use
`shapebox user publication-delete`. If deletion is blocked, review the
reason before proceeding. For `tombstoned` or `collecting`, wait for
collection and refresh recovery to confirm the reservation reaches
0 MiB. A successful refresh after a lost reply does not confirm the
original request. In the dashboard, choose **Retry same recovery request** to resend the
same request and key.

Recovery checks the export's root and data disk sizes and digests against
the captured manifest before offering restore. A verification mismatch
keeps restore unavailable even when the publication and its receipt agree.
Preserve existing reservations and ask the operator to compare the
original capture and export records before retrying.

## Beta retention policy

[The owner chose explicit deletion](../decisions-brief.md#storage-and-retention).
Shapebox does not automatically expire a snapshot or a publication when
it reaches a particular age. Deleting a local snapshot leaves a separate
publication and its storage charge in place. Review both inventories.
After an explicit [publication deletion](#delete-a-publication), the grace
period and active restore references can still defer collection.
