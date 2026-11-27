# Node publication journal retention (SNP-33 progress)

Status: implemented in source for the release after `REV_S3`, on
`codex/network-retention-integration`. Local and lab-host PostgreSQL tests
only. Operator view: [publications](operator/publications.md#node-publication-journal-retention).

## Problem

Publication identities are capped at 1,024 in four places, and none of them
ever frees an entry ([SNP-33](security/findings-register.md#snp-33)):

| Where | Bound | Counts | Source |
|---|---|---|---|
| Node journal (`<state>/publications`) | 1,024 records | every publication the node was handed | `internal/nodeclient/publication_journal.go` |
| Helper export references | 1,024 references | released and canceled-before-begin included | `internal/hostruntime/persistent_snapshot_export.go` |
| Control-plane admission, per node | 1,024 rows | every `snapshot_publications` row of the node | `internal/machines/publication_admission.go` |
| Control-plane admission, per project | 1,024 rows | every row of the project | same |

The #637 review found what a full node journal does. A cancellation for a
publication the node has no record of was refused on every poll, forever.
The publication stayed `canceling`, and the control plane had no typed
refusal. The refusal also skipped flushing the node's own unfinished
records. The node's poll read and synced 1,024 records every 2 seconds.

When can a full journal meet an unjournaled cancellation? Admission locks
the node row and counts every row of the node. So while the control plane's
rows are complete, a node's journal holds only control-plane rows, and a
full journal already holds every row of the node. The case arises when the
control plane has a row the node never journaled: the journal was lost
before the command was recorded, or a control-plane backup restore removed
rows and admission then counted fewer. This change makes that case visible
and keeps it from blocking other work. Freeing journal records keeps the
node journal from being the binding bound once the other counts are
reclaimed.

## Design

### Retirement protocol

A journal record is **terminal** when the control plane has acknowledged
the helper release:

- `released`: of a verified upload;
- `canceled`: of a dispatched cancellation (`canceled_dispatched`).

No node work remains for a terminal record. The node frees it in three steps:

1. **Confirm.** `POST /v1/nodes/publications/journal-retire` with
   `{publication_id, command_sha256, outcome, receipt}`. `receipt` is the
   helper release receipt the record holds. `RetirePublicationJournal`
   takes the shared publication lock order and authenticates the node. It
   checks:
   - the command digest;
   - the publication's state for that outcome;
   - the stored released completion;
   - `sha256(json(receipt))` against the stored `release_sha256`.

   It then inserts the retirement row and returns it. A retry with the same
   request replays the row. Any other request conflicts and records nothing.
2. **Unlink** the record, after the node has re-read it and checked that it
   is still the exact terminal record it confirmed.
3. **Sync** the journal directory. Only after the sync does the slot count
   as free.

### Fence

The retirement row is the durable, control-plane-side settlement.

- `snapshot_publication_journal_retirements` (migration 0070) has a guard
  trigger. It accepts an insert only for the publication's node, the
  dispatched command, a settled state and the matching stored receipt. It
  refuses every UPDATE, DELETE and TRUNCATE.
- Once the row exists, triggers freeze:
  - the publication's state, cancellation and dispatch columns;
  - its dispatch receipts;
  - its cancellation receipts.
- `publicationLock` refuses a retired publication (`409 conflict`). It is
  the lock every node export endpoint takes: authorize, complete, released,
  cancellation-get/next, drained, cancellation-released and
  cancellation-refused. So no grant is issued for it again, and no later
  node request can need the freed record.
- The tombstone, collection and the collection plan do not take that lock
  and never read the node journal. They are unaffected.

### Policy

| Setting | Value |
|---|---|
| Records kept as local evidence (`publicationJournalKeep`) | 512 newest |
| Order of retirement | oldest terminal first: terminal time, then ID |
| Requests per poll (`publicationRetireBatch`) | at most 64 |
| A typed refusal (400, 403, 404, 409) | the record is kept and skipped; asked about again after an hour (in memory); reported as an incomplete publication iteration when it happens, and counted in `agents_cloud_node_publication_journal_records{record="retire_refused"}` while it is skipped |
| Any other failure (transport, 5xx, invalid confirmation, local I/O) | stops retirement for this poll; the rest of the poll still runs |

Retirement runs first in the poll. A full journal of settled records frees
space before `cancellation-next`, so a cancellation it could not record is
journaled in the same poll.

### Crash safety

The only durable node-side step is the unlink. The control-plane side is
one PostgreSQL transaction. These invariants are tested:

- A record is never absent without a control-plane retirement.
- The journal always reads back valid.
- A replay converges on exactly the keep window, retiring only the oldest
  terminal records.

`internal/nodeclient/publication_journal_retention_crash_test.go` follows the
hostruntime M5-05 matrices. It injects faults at five boundaries of one
retirement:

| Boundary | Where |
|---|---|
| `retire-request` | before the control-plane request |
| `retire-confirmed` | after a valid confirmation |
| `unlink` | just before the unlink |
| `unlinked` | after the unlink, before the directory sync |
| `synced` | after the directory sync |

Each boundary is hit at its 1st and 3rd occurrence by three faults:

- **Process death:** every later node and control-plane action is refused.
- **Power loss:** an unsynced unlink is also lost.
- **I/O error:** reported before the step, or after it took effect.

A separate case loses the control-plane reply after the commit. A real
SIGKILL child-process matrix repeats process death at every boundary
(1st and 4th occurrence). Its control plane's retirements are durable in a
file, as a committed transaction would be.

### Typed full-journal refusal

If the journal is still full, the node refuses a cancellation it has no
record of. It journals nothing and asks the helper nothing. It now also:

- reports `POST /v1/nodes/publications/cancellation-refused` with
  `{cancellation, reason: "node_journal_full", journal_records}`;
- flushes its own next unfinished record, or runs collection if it has none.

The control plane:

- records the refusal in `snapshot_publication_cancellation_refusals`
  (count, first and last time). This grants nothing, and the publication
  stays `canceling`;
- shows it as `cancellation_refusal` on the publication, and in
  `agents_cloud_publication_cancellations_refused`, until the cancellation
  is drained;
- orders `cancellation-next` by `last_refused_at NULLS FIRST`. Unrefused
  cancellations come first, then the least recently refused. Today
  admission allows one dispatched, unreleased publication per node, so a
  node has at most one `canceling` publication and the ordering is
  defensive.

### Stranded tombstones

The collection hand-out skips, without a write, a tombstone whose
destination identity the collector does not report (SNP-09, #637). A
revoked or silent collector asks for nothing at all.

The control plane now upserts the identity each authenticated collector
reports into `snapshot_publication_collector_reports`. It writes only when
the identity changes, or at most once a minute. `publication-retention`
derives `stranded_reason` from it, and the gauge
`agents_cloud_publication_tombstones_stranded{reason}` uses the same SQL
expression. The four values are in the
[operator page](operator/publications.md#stranded-tombstones). The reason is
evidence only; the hand-out's own checks are unchanged.

## Decision needed

Journal retention removes the node journal as a binding bound. It does not
give a node more export capacity, because three counts still include retired
publications:

1. **Control-plane per-node count.** Admission counts every
   `snapshot_publications` row of the node. One option: count only rows
   without a journal retirement, plus rows whose helper reference is not
   retired (see 3). That reclaims capacity exactly as fast as both node-side
   stores free it.
2. **Control-plane per-project count.** This is a tenant quota, not a node
   resource. Options:
   - keep it as a lifetime quota;
   - count only uncollected publications;
   - make it an administrator setting.
3. **Helper export references.** The helper refuses `Begin` at 1,024
   references. Reclaiming them is a hostruntime durable-state change. It
   needs:
   - a release-scoped retire grant;
   - removal of the reference's state files in a crash-safe order;
   - the hostruntime ProcessDeath/PowerLoss/EIO matrices;
   - a decision on whether a retired reference may ever be recovered after
     node journal loss. Today the helper reference is the second durable
     record of a terminal outcome, and the recovery path in
     `flushPublicationSuccess` uses it.

Changing (1) without (3) would admit exports that the helper then refuses
to begin. The admission would hold staging until cancelled, which is worse
than today. So (1) and (3) go together. Snapshot identities (512 per node)
are a separate part of SNP-33 and are unchanged.

## Not changed

- The node still reads every journal record on every poll. With retention,
  that is at most about 512 records in steady state, down from 1,024.
- A record that reappears after a power loss is still terminal and stays
  harmless. Below the keep window it is not retired again. It still counts
  toward the window.
- Retirements are not migrated for existing nodes. A node retires its old
  records over its next polls (64 per poll).
