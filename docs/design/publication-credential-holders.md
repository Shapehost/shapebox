# Publication credential holders (design, SNP-06 / SNP-13 / SEC-04)

**S1–S5 and optional Q4 reporting are implemented in source.** S1 and S2 by
[#747](https://github.com/Shapehost/shapebox/pull/747) (migration `0081`, the holder table,
`shapebox user publication-holder list|grant|revoke`, holder evidence in
`publication-retention`, the optional backend-file `role` sent as `credential_role`, and the
publisher sweep skip; see [publications](../operator/publications.md#credential-holders)).
S3 by [#943](https://github.com/Shapehost/shapebox/pull/943): the opt-in
`publication_collector_holders` setting (default `"off"`), eligibility in hand-out, in-flight
requests and reassignment, the three holder stranded reasons, the alert runbook and the
deployable order in [bucket protection](../operator/bucket-protection.md#least-privilege-proposal)
(see [enforcement](../operator/publications.md#enforcement)). S4 by
[#944](https://github.com/Shapehost/shapebox/pull/944): the initial collector pick under
`"enforce"`. S5 by [#948](https://github.com/Shapehost/shapebox/pull/948): the
administrator-only rotation report and `rotated` command (§3.3, coordinator decision on its
placement). With `"off"` selection, reassignment and the initial collector are unchanged.
The [owner decisions](../decisions-brief.md#storage-and-retention) cover
Q2–Q6. The [operator guide](../operator/publications.md#optional-access-key-id-reports)
describes the opt-in. Provider qualification and installed enforcement
evidence remain open.

Historical implementation notes at #747, before S4 and S5: the admin commands are under `shapebox user` (like
`node-revoke`), not `shapebox node`. Withdrawal is `revoke --holder ID`. The `rotated_by` and
`rotated_at` columns exist but S5's `rotated` command does not yet. `source_not_collector` is
allowed by the CHECK, but nothing writes it before S4. A fenced restore's bulk revocation
does not withdraw holder rows; `list` shows them as `node_revoked`.

Implementation notes (S3): no migration. A reassignment toward an ineligible target is a
typed `409` (`no_collector_holder`, `target_not_collector_holder`, `target_role_mismatch`),
and a page, progress or completion refused after a mid-run withdrawal is a plain `409`. The
holder check of an in-flight request applies to uncollected tombstones only, so a completion
replay needs no row. Under `"enforce"` a node that reports no identity is not handed even its
own source's collection (it reports no role, §6).

Implementation notes (S4): the source is eligible only with all three conditions, including a
fresh `collector` report; the pick never names the source, and takes the picked holder row
`FOR SHARE` after the project and publication locks. Before any holder row it takes the node
rows of the source and of the identity's live collector holders `FOR KEY SHARE`, in node ID
order, as node revocation locks the node before its holder rows (without it, a delete and a
concurrent revocation of the source deadlocked: review of #944). The assignment row reuses the delete
request's operation ID for both `operation_id` and `tombstone_operation_id`. The tombstone audit
event is unchanged; the pick is in the assignment row.

Audience (review of #943/#944/#948): `publication-retention` and the delete response are
readable by every project member, not by operators only. The three holder stranded reasons
of S3 are therefore member-readable; they say no more than S1's `collector_holders` count
and `collector_holder_role` already do. Under `"enforce"` the `collector_node_id` of a
tombstone whose source is not eligible names the node S4 picked, so a member learns which
pool node holds the collector credential for the destination, and the pick's tie-break
counts live tombstones of every project, a coarse cross-project signal. Recorded as
[SEC-89](../security/findings-register.md#sec-89) as accepted on 5 December 2026.

Base: `codex/network-retention-integration` at `b1fe4124`. Citations were written
against that commit, and were re-checked unchanged at `41da46d4` (the base when this note was
reviewed). Unpinned `path:line` citations name current lines (re-mapped since 2026-12-06 with `scripts/ci/doc_citations.py` and by hand); a citation written `path:N` at `<commit>` keeps that commit.

Original findings:

- [SNP-06](../security/findings-register.md#snp-06) (medium): collector credential holders
  are not recorded, and a reassigned collector is trusted by the identity it reports.
- [SNP-13](../security/findings-register.md#snp-13) (medium): the control plane has no record
  of who holds destination credentials, and a lost source is only an administrator's
  assertion.
- The last step of [SEC-04](../security/findings-register.md#sec-04): "the narrowed
  credentials need the control plane to record which nodes may collect"
  (`docs/operator/bucket-protection.md:107-125`).
- Residuals of [SEC-11](../security/findings-register.md#sec-11): the credential is per
  installation, and the multipart sweep is per installation
  (`docs/security/cross-project-objects.md:100-115`).

## Summary

- **Holder records.** A platform administrator records a node's role for
  a destination. With `publication_collector_holders` set to `"enforce"`,
  the control plane (CP) checks the grant, reported identity and role when
  selecting collectors. The default remains `"off"` pending S3 lab evidence.
- **Credential reports.** A node may also report the SHA-256 digest of its
  access key ID. The administrator can compare reports across nodes. The
  digest has no role in granting access, selecting a collector or clearing
  a rotation warning.
- **Lost source.** "Lost" stays **revoked**. No new node-lost state is added. Any collector
  holder in the pool may collect a lost source's publications once the lease rules allow it.
  The CP never deletes because of a timeout. With no collector holder, a delete request is
  still accepted, collection waits with a stranded reason, and an alert fires. Revoking a
  node leaves its bucket credential valid. The operator rotates it within
  24 hours of node revocation. A later reassignment requires an administrator.
- **Rollout.** Migration 0081 added the holder records and reported role.
  Migration 0103 adds optional access key ID evidence. See §6 for version skew.

## 1. Facts

| # | Fact | Where |
| --- | --- | --- |
| F1 | Destination identity is SHA-256 over the `Destination` only (version, ID, scope, endpoint, bucket, prefix, region, loopback flag, contract). Credentials and CA are outside it: "trust material rather than destination identity". So two nodes with different credentials for one bucket report **the same** identity. | `internal/publicationconfig/config.go:25-35`, `:48-58`, `:73-80` |
| F2 | The node reads destination settings at startup. When reporting is enabled, it also reads protected credentials before each collection poll. Store setup reads credentials separately. | `cmd/node-agent/main.go:298-325`, `internal/publicationconfig/config.go:190-216`, `:229-243` |
| F3 | The CP's own identity comes from its config. A publication row records it at admission. | `internal/httpapi/server.go:133`, `internal/machines/publication_admission.go:184` |
| F4 | A tombstone's first collector is the source node (`collector_node_id = node_id`). | `internal/machines/publication_retention.go:286` at `b1fe4124` |
| F5 | With enforcement off, a node reporting no identity can receive only its own source tombstones. A reported identity must match. Enforcement also requires the role and grant. | `internal/machines/publication_collection_scale.go:280-297`, `:326-332` |
| F6 | An authenticated poll records the latest identity, role and optional digest per node. A change writes immediately, otherwise the report refreshes after a minute. Only the identity, role and freshness affect the report checks. | `internal/machines/publication_journal_retention.go:262-293`, `:309-325`, `migrations/0070_publication_journal_retention.sql:105-112` |
| F7 | Reassignment (platform admin) accepts `source_revoked` (checked against node state) or `source_declared_lost` (not verified). The target must be enrolled, not revoked, in the project's pool and certified, and the CP must have the publication's identity. Nothing checks whether the target can delete. | `internal/machines/publication_collection_reassign.go:132`, `:141-143`, `:148-153`, `:159`, `internal/httpapi/publications.go:141` |
| F8 | The `transfer_reference` deferral is waived only when the collector is not the source and the source is revoked. A declared-lost source keeps the wait. | `internal/machines/publication_retention.go:509-515`, `docs/operator/publications.md:184-190` |
| F9 | Revocation is the only verified, irreversible node fence: a revoked node cannot authenticate. It is audited (`node.revoke`). The CP never contacts the bucket, so revocation does not touch the node's bucket credential. | `internal/enrollment/store.go:536-567`, `docs/operator/bucket-protection.md:24` |
| F10 | On idle polls with no collection, a node runs the stale-multipart sweep **at most every 6 h, for uploads older than 24 h**. The operator docs said "hourly" and "older than an hour" (the store's own floor, `internal/snapshotstore/maintenance.go:130`); they were corrected with this note. | `internal/nodeclient/publication_collection.go:21-24`, `:83-87`, `:250`, `:257`, `:283-286`; `docs/security/cross-project-objects.md:100-104` |
| F11 | The CP decodes node requests strictly. An unknown field answers 400. | `internal/httpapi/guest_file.go:15-23`, `internal/httpapi/publications.go:377-401` |
| F12 | Object keys are already `projects/<project>/...`, and the credential file already accepts a session token. | `internal/snapshotpublication/engine.go:62-63`, `internal/publicationconfig/config.go:59-63` |

## 2. Constraints

- S1–S5 send no credential identifier. Q4 adds only the optional access key
  ID digest on the authenticated polling route. Keep it out of tenant
  responses, audit details, grants, metrics and logs.
- A role the node reports about itself is not evidence: a compromised node can claim
  anything. Only the administrator who handed out the credential can say which credential a
  node holds. The CP cannot prove delete rights without a delete. A probe `DeleteObject` on a
  key that does not exist leaves a delete marker on a versioned bucket, so it is not proposed.
- A failure to collect must retain. A non-holder that is handed a collection gets 403 on its
  first delete. The run stops with progress recorded and the tombstone kept
  (`internal/snapshotpublication/collect.go:299-300`, `internal/nodeclient/publication_collection.go:141-150`). So enforcement adds a safeguard and is not needed for integrity.
- `control-plane-recovery` (the verifier) runs while the CP may be down
  (`docs/operator/bucket-protection.md:23`). So it is not a CP-recorded holder. Its read-only
  credential is an installation artifact.
- Existing installations keep working unchanged until an operator opts in.

## 3. Proposal

### 3.1 What a holder is

[The rotation test](../../internal/publicationconfig/credential_rotation_test.go)
uses a loopback store and synthetic credentials. After atomic replacement,
the next report sees the new key ID fingerprint. The fixture refuses the old
store's requests and a reopened store reads the same object. Operators still
need to verify provider revocation and service restart on the installation.

A **holder** is one row: (node, destination identity triple, role). The roles are:

| Role | Credential (bucket-protection layout) | May be |
| --- | --- | --- |
| `publisher` | Put/Get under the prefix, ListBucket, and nothing more if only collectors sweep (3.4) | source of publications, restorer |
| `collector` | the above plus `s3:DeleteObject` (never `DeleteObjectVersion`), plus ListBucketMultipartUploads and AbortMultipartUpload | collector, multipart sweeper |

Table `snapshot_publication_credential_holders(node_id → nodes, backend_id, backend_config_sha256,
backend_scope, role, granted_by, granted_at, revoked_by, revoked_at, rotated_by, rotated_at)`. It has one live row per
(node, identity) and the same CHECKs as `0070`. An admin-only API records and withdraws rows
(`shapebox user publication-holder grant|revoke|list`), and each change writes an `audit_events`
row (SEC-07). Revoking a node withdraws its rows in the same transaction.

**How the CP learns the role without a new secret.** The backend file gets an optional
`"role": "publisher"|"collector"` field. It sits next to `credentials_file`, **outside**
`Destination`, so F1's identity digest is unchanged and the CP and publication rows still
match. The installer writes it next to the credential it installs. The node sends it with the
identity it already reports on `collection-next` (`"credential_role"`), and the CP records it
in a new nullable column of `snapshot_publication_collector_reports`. The field is top-level in
the request, next to `backend` and `paged`. `recordCollectorReport` adds `credential_role` to its
`IS DISTINCT FROM` test, so a changed role is written at once and not after the one-minute
refresh. The CP never trusts it on its own.

**Optional key ID reporting (Q4).** The protected backend option
`report_access_key_id_sha256` defaults to false. It requires a named role
when enabled. The [reader](../../internal/publicationconfig/config.go)
checks the current backend against the startup settings before each poll
and hashes only the decoded access key ID bytes. An unavailable credential
or changed configuration stops that poll before transmission. The earlier
report can remain visible until a later accepted poll replaces it.

The [node](../../internal/nodeclient/publication_collection.go) sends
`access_key_id_sha256` alongside `backend`, `paged: true` and
`credential_role` on `POST /v1/nodes/publications/collection-next`.
The [handler](../../internal/httpapi/publications.go) and
[store](../../internal/machines/publication_collection_scale.go) require
a valid destination, a named role and 64 lowercase hexadecimal characters
for a supplied digest. Omission clears prior evidence immediately, including
on a legacy poll. The report commits separately from work selection.

[Administrator holder responses](../../internal/machines/publication_credential_holders.go)
include `reported_access_key_id_sha256` when available. They join by node ID,
so even a withdrawn holder row can show the latest report for a different
destination. Compare `reported_backend`, `reported_role` and `reported_at`.
This identifying metadata also enters protected [database backups](../operator/backup-restore.md).
An unchanged ID can accompany a different secret or token. Neither matching
nor changed digests prove which credential the provider accepted.

**Eligible collector** for a publication P is a node N such that all of these hold:

1. a live holder row (N, P's identity, `collector`) exists;
2. N's last report (F6) is fresh (inside `PublicationCollectorReportStale`, one hour,
   `internal/machines/publication_journal_retention.go:266`) and names P's
   identity and `credential_role = collector`;
3. N is not revoked (`revoked_at IS NOT NULL OR state='Revoked'`), is certified, and is in
   P's project pool (today's F7 checks).

If (1) holds but (2) does not, that is a configuration mismatch and is reported. It never
grants work.

### 3.2 Restricting collector selection

With `publication_collector_holders: "enforce"` in CP config (default `"off"`):

- **Hand-out** (F5): the query also requires eligibility. Ineligible tombstones are skipped
  without a write, as today, and get a new `stranded_reason`: `collector_not_holder` (no
  holder row) or `collector_role_mismatch` (the report does not say `collector`).
- **Stranded-reason precedence**: the existing reasons (F6) come first. Then
  `no_collector_holder` if no node in the pool has a live collector holder row for P's
  identity, else `collector_not_holder` if the current collector has none, else
  `collector_role_mismatch`.
- **Reassignment** (F7): a target that is not eligible gets `409`. `source_declared_lost`
  stays allowed, but now only toward an eligible target.
- **Runs in flight**: `collection-page`, `-progress` and `-complete` check only that the caller
  is the current collector (`lockCollection`, `internal/machines/publication_retention.go:590-602`).
  Under `"enforce"`, `lockCollection` also requires a live collector holder row (conditions 1
  and 3; the report in 2 was checked at hand-out). A holder withdrawn mid-run then stops at the
  node's next request, with progress recorded and the tombstone kept, as a 403 would. Without
  this, a withdrawal would take effect only at the next hand-out.
- **Initial collector** (F4): if the source is eligible, it stays the collector. Otherwise the
  CP picks an eligible node in the pool with the fewest live, uncollected tombstones (ties by
  node ID), and records the pick in `snapshot_publication_collection_assignments` as
  disposition `source_not_collector`, with the delete request's `operation_id` and
  `requested_by` (both are required columns). The pick is made once, in the tombstone's
  transaction. With no eligible node, the source stays the collector and the tombstone is
  stranded (3.3). Tombstones that already exist when `"enforce"` is switched on are not
  re-picked: they show a stranded reason and an administrator reassigns them.
- **Multipart sweep**: a node whose own backend file says `role: publisher` skips the sweep.
  Then only collectors need the multipart permissions. This is node-local and needs no CP
  change. The sweep keeps #707's rules (owned keys only, at most every 6 h, uploads older than
  24 h, F10) and runs only when the node has no collection. Legacy nodes
  without a role also attempt the sweep. If all nodes are publishers,
  stale uploads accumulate.

With `"off"`, selection stays unchanged. Project members can still see
collector roles and counts in `publication-retention`. Holder records,
key ID digests and per-row rotation status stay administrator-only.

### 3.3 After a source node is lost

- **Lost means revoked.** No new state. `source_declared_lost` stays an audited administrator
  assertion. It moves collection but does not waive `transfer_reference` (F8), and it does not
  fence the node. Revoke the node if it will not return.
- **Who may collect**: any eligible collector (3.1) for the publication's identity in the
  project's pool. Under `"enforce"` this is never the source unless the source is itself
  eligible.
- **How long**: the CP never deletes because time passed. Collection starts once the existing
  rules allow it: grace over, lease expired (one hour after the last hand-out), and the
  `transfer_reference` wait released by the publication or waived by revocation. Until then
  the remote charge stays held.
- **No collector holder: accept the request and alert, never fall back.** The delete request
  (tombstone) is still accepted, because it records intent and can be revoked. The tombstone
  shows `stranded_reason = no_collector_holder`, counts in the existing
  `shapebox_publication_tombstones_stranded`, and its alert runbook says "grant a collector
  holder, then reassign". A reassignment with no eligible target gets `409`.
- **Credential follow-up.** Each holder row of a revoked node with
  `rotated_at IS NULL` counts as due, whether withdrawn or still live
  after a fenced restore. The operator rotates the credential at the
  provider within 24 hours of revocation. The administrator checks
  `rotation_due` in
  `shapebox user publication-holder list` (route `GET /v1/publication-credential-holders`, with a
  strict `rotation_due=true` filter and [bounded continuation](../operator/publications.md#reading-all-holder-records)), and the gauge
  `shapebox_publication_credential_rotation_due`. The command is
  `shapebox user publication-holder rotated --holder ID --confirm ID`
  (`POST /v1/publication-credential-holders/rotated`, administrators only, step-up sensitive,
  audited as `publication.holder.rotated`). It refuses a row whose node is not revoked
  (`409 node_not_revoked`), because a mark made while the node is live would hide the row
  from the report after a later revocation. It is report only and blocks nothing (Q3).

Revocation never reassigns an existing tombstone automatically. An
administrator decides the move (Q5). The initial pick in §3.2 happens
only when the tombstone is created.

### 3.4 Per-project scoping (Q2)

| Option | What it takes | Cost | Code support later |
| --- | --- | --- | --- |
| A. One credential per installation and role (this note) | 2 credentials (+ verifier) | none beyond 3.1 | the slices in §5 |
| B. Prefix-conditioned policy per **pool** (`Resource: <prefix>/projects/<p>/*` for each project in the pool) | one policy edit per project create or pool move | `ListBucket` and `ListBucketMultipartUploads` stay unconditioned: names only, and the second has no `s3:prefix` key (`docs/operator/bucket-protection.md:130-147`). A node already hosts every project in its pool, so B adds little over A. | no key change (F12). The holder row would gain `pool`. |
| C. One credential per project | provider automation for every project, and a node holds one key per project in its pool | credential count = projects × roles. Rotation and revocation per project. The sweep still lists across projects (abort can be scoped). | backend file `credentials_files: {project: path}` outside `Destination`, so the identity is unchanged; `Load` opens a store per project; holder rows gain `project_id` |
| D. Short-lived scoped tokens (STS session policy per operation) | a broker holding provider admin rights | the biggest change, and provider-specific (D-05) | the session token is already read (F12). Something must refresh the file. |

The owner selected A. Options B, C and D remain alternatives.

## 4. Migration

[Migration 0081](../../migrations/0081_publication_credential_holders.sql) contains:

- `snapshot_publication_credential_holders` as in 3.1, with a partial unique index on
  `(node_id, backend_id, backend_config_sha256, backend_scope) WHERE revoked_at IS NULL`;
- `rotated_by`/`rotated_at` on the holder table for the rotation report (3.3);
- `ALTER TABLE snapshot_publication_collector_reports ADD COLUMN credential_role text NULL
  CHECK (credential_role IN ('publisher','collector'))`;
- `stranded_reason` values are derived in SQL (F6), so they need no schema change;
- the assignment disposition `source_not_collector`, added by replacing the
  original disposition constraint in
  `migrations/0081_publication_credential_holders.sql:68-69`.

There is no backfill. Seeding holders automatically ("every node that ever reported this
identity is a collector") would turn today's over-broad grant into a record, so the
administrator grants holders explicitly before switching to `"enforce"`.

[Migration 0103](../../migrations/0103_publication_access_key_id.sql) adds
nullable `access_key_id_sha256` to `snapshot_publication_collector_reports`.
Existing reports retain their original data and start with a null digest.
The constraint permits a digest only with a backend and role. No raw key
ID, secret or session token is added to the schema.

## 5. Slices (no decision needed)

1. **S1, record.** Migration, store, admin API and CLI, audit events, and the holder columns in
   `publication-retention` and the node view. No change to selection.
2. **S2, report.** The optional backend-file `role`, sent as `credential_role` only when it is
   set (see §6), recorded in reports. A publisher-role node skips the multipart sweep.
3. **S3, enforce.** The CP setting. Eligibility in hand-out and reassignment. The stranded
   reasons `collector_not_holder`, `collector_role_mismatch` and `no_collector_holder`, the
   alert and the runbook.
4. **S4, initial pick.** Initial collector selection when the source is not eligible.
5. **S5, rotation report.** `credential_rotation_due` on node revocation, and the `rotated`
   command. A warning alerts the operator without blocking grants.

The [deployment order](../operator/publications.md#enforcement) keeps
credential narrowing separate from recording and checking holder grants.

## 6. Compatibility

- **Q4 rollout.** Follow the [schema 103 compatibility order](../operator/upgrade.md#publication-key-id-reports-0103).
  Upgrade the control plane before enabling reports. Older control planes
  reject the extra request field. Omit the backend option entirely until
  all readers understand it, including installers and recovery tools.
  Older readers reject even an explicit `false`. A disabled agent sends
  the same poll body as before.
- **REV_S3 node agent**: it sends no `credential_role`, so its report records NULL.
  Under `"off"` nothing changes. Under `"enforce"`, NULL is **not** collector: an old node can
  still publish and restore, but it is not handed collections and is not a reassignment target.
  Its tombstones show `collector_role_mismatch`. The operator upgrades the nodes meant to
  collect before enforcing.
- **New node and old CP**: the CP's strict decoder (F11) would answer 400 to an unknown
  `credential_role`. The node sends the field only when its backend file sets `role`, and the
  operator sets `role` after the CP is upgraded. With no `role`, the request bytes are
  identical to today's.
- **New CP and old node.** Legacy reports remain valid without a digest.
  Missing roles still affect eligibility under `"enforce"`.
- **Old backend files**: `role` is optional, and `ParseFile` keeps strict decoding
  (`internal/publicationconfig/config.go:153-161`), so a file
  with `role` is refused by an old node. That is the point: an old binary cannot misread a
  narrowed credential as full. `control-plane-recovery` reads the same backend files today
  (`docs/operator/bucket-protection.md:23`), so it is upgraded before any file gets `role`.
- **Fenced restore**: a restore revokes every node (`docs/runbooks/disaster-recovery.md:402-406`),
  so no node is eligible and `"enforce"` strands every due tombstone until holders are granted
  to the re-enrolled nodes. That retains, and the stranded alert says what to do.
- **Identity digest**: unchanged (F1). No publication row and no CP config value changes.

## 7. Human questions

The [5 December 2026 decisions](../decisions-brief.md#storage-and-retention)
settled Q2–Q6.


1. **Q1 (D-05), provider.** This decides the policy grammar, whether an `s3:ListBucket`
   limited by prefix still gives 404s, whether versioning and object lock are required, and so
   whether a compromised collector can destroy data (`docs/operator/bucket-protection.md:118-125`).
2. **Q2, per-project credentials.** Option A in §3.4, one credential per installation and role.
3. **Q3, rotation.** [Decided 5 December 2026](../decisions-brief.md#storage-and-retention).
   The operator rotates the revoked node's credential within 24 hours of revocation.
   The [warning](../runbooks/alerts.md#shapeboxpublicationcredentialrotationdue) does
   not block grants.
4. **Q4, credential fingerprint.** Report the SHA-256 digest of the access
   key ID. The implementation is opt-in (§3.1).
5. **Q5, automatic reassignment.** Only a platform administrator can
   reassign an existing collection.
6. **Q6, default.** Change the default to `"enforce"` only after S3 has lab
   evidence. It remains `"off"` today.
