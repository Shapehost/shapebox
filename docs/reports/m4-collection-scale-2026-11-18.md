# M4 publication collection at scale — 18 November 2026

Status: **local source and contract evidence only.** Everything ran on one
macOS workstation against disposable containers: Go 1.27.3, PostgreSQL 16.15
and SeaweedFS 4.53, both on tmpfs. No lab host was used. This closes three
open review findings from PRs #345 and #365 at source level:

| Finding | Was | Now |
| --- | --- | --- |
| SNP-01 | A plan naming more than about 130 publications exceeded the node's 64 KiB response bound. The collection was started anyway, which fenced the project's uploads for good. | Plans are handed out in bounded pages. A node that cannot page is never handed (or started on) a multi-page plan. |
| SNP-03 | A collection that did not fit one 15-minute run started over every run, so it never completed. | Durable progress, bound to the plan digest, resumes in the next lease. |
| SNP-22 | A sweep above 1,048,576 chunk keys or 2,048 manifests kept everything for good. | There is a sweep cursor and no total chunk-key bound. Manifests are bounded at 65,536, and marking resumes across runs. |

Migration **0064** (`publication_collection_scale`) adds one table.

## Design

### Paged plans

The hand-out (`collection-next` with `"paged": true`) computes the plan under
the project locks, as before. It stores the exact plan bytes in
`snapshot_publication_collection_runs` with the attempt number (the tombstone's
`collection_attempts` after this hand-out) and returns page 0.

Each page carries:

- the full identity: tombstone, collector, destination identity, attempt, the
  digest of the **whole** plan, the target and the sweep flag;
- the page index, page count, offset and total protector count;
- a contiguous slice of protectors, at most 32 KiB encoded.

Page 0 also carries the recorded progress. `collection-page` serves page *i*
from the stored bytes, only to the assigned collector, only for the current
attempt and digest, and only while the lease is live. The node fetches every
page in order and checks that each has the same identity, the next index, an
offset equal to the protectors received so far, and (after page 0) a non-empty
slice with no progress. It then recomputes the plan digest. Any discontinuity
stops the run before any deletion.

A maximal plan (1,024 protectors, every field at its maximum length) and a
maximal progress (a full 65,536-key window bitmap, 1,024-byte cursor keys made
of characters JSON escapes) encode to pages under 60 KiB. A progress report is
under 32 KiB.

Nodes that do not ask for pages get the old whole-plan response, and only when
the plan fits one page. Otherwise nothing is started.

### Resumable progress

`snapshotpublication.Engine.CollectRun` takes the recorded progress and a
checkpoint callback. The node posts each checkpoint to `collection-progress`.
The control plane records it only when all of these hold:

- the attempt is the current hand-out, the plan digest matches the stored plan,
  and the lease is live;
- the source is not reboot-fenced, and the progress is structurally valid for
  the plan kind and project;
- the progress follows the recorded progress: it never moves backwards, never
  unmarks a key, never changes the bound manifest listing, and replaces an
  open window only with its own unprocessed remainder (or with a fresh,
  unmarked window).

An exact repeat is a replay. **A refused checkpoint stops the node's deletions**,
so a run that is no longer authoritative stops even if its clocks disagree.

The next hand-out recomputes the plan. If it is byte-identical, the progress is
returned with page 0. If it differs, the progress is cleared.

- **Ordinary collection.** Progress is the last deleted key of the sorted
  deletable set and the count up to it. Every run still reads the target and
  every protector, with pins, before its first deletion. It recomputes the
  deletable set and refuses (retains) unless the cursor is one of those keys and
  exactly the recorded count sorts at or before it. The run deletes only later
  keys and checkpoints all chunk deletions **before** it deletes the target
  manifest. The manifest is deleted last, with read-back, by the run that
  confirmed every other deletion.
- **Sweep.** Every run lists every manifest (up to 65,536) and binds the listing
  by digest; a resumed run whose listing differs retains. Chunk keys are listed
  in windows of up to 65,536 keys after the cursor. Each window is marked against
  every manifest before any key in it is deleted. Marking checkpoints the
  bitmap and the number of manifests applied. Deletion checkpoints fold the
  processed keys into the cumulative counts, advance the cursor and rebase the
  window on the untouched remainder. A recorded window whose listing no longer
  matches (for example progress from an older control-plane backup after more
  keys were deleted) is judged again from scratch. It is never trusted.

Completion must account for at least the recorded progress. It then releases
the remote charge exactly once, as before, and drops the stored plan bytes.

### What did not change

- Reference fences, pins and the hand-out fence checks (`collectionFence`,
  reboot fence, destination identity).
- Protector manifests are verified against their pins in every run.
- A listed manifest that then reads as absent or undecodable retains.
- The manifest is deleted last and its absence is read back.
- The completion check (`ValidFor` against the current plan), with an exact
  replay of the recorded result.
- The single remote-charge release.
- The one-hour lease, the 15-minute run bound measured before the plan request,
  and the wall-clock check before every deletion. Deletions now stop one minute
  before the run bound, and that minute is kept for the final progress report.
- Reassignment: progress belongs to the tombstone, so a new collector resumes
  where the old one stopped. The old collector can no longer fetch pages or
  record progress.

`snapshot_publication_collection_runs` has its own reboot fence trigger. It
resolves the tombstone lineage with `reboot_fence_lineage_machine` and refuses
any write for a fenced or unresolved machine. Page and progress requests also
refuse a fenced source.

## Executed checks

| Check | Result |
| --- | --- |
| `go build ./...`; `go vet` (with and without `integration`) of snapshotpublication, snapshotstore, machines, nodeclient, httpapi, migrations; `gofmt -l` | pass |
| `go test -race` snapshotpublication, snapshotstore, migrations, userclient, cmd/vmctl, machines (unit), httpapi (unit); nodeclient `Publication\|Collection\|Multipart\|Sweep` | pass |
| PostgreSQL, non-race: full `./migrations`; the **full** machines suite (548 s, includes the 3 new tests); the **full** httpapi suite; full nodeclient unit suite | pass |
| PostgreSQL, race: full `./migrations`; machines `PublicationCollection\|CanceledDispatched\|PublicationRetention\|PublicationTombstone\|PublicationDeleteRestore\|RebootFence\|RebootAdmissionRefusesStartedPublication`; httpapi `TestAuthorizationMatrixEveryBrowserAndNodeRoute\|TestOversizedBodiesNeverReadPastBound\|Publication\|SnapshotRecovery` | pass |
| SeaweedFS 4.53 contract: the full snapshotstore integration suite, including 2 new large-inventory tests | pass |

New tests:

- Engine: ordinary collection over about 11 cut-short runs with no key deleted
  twice or skipped. Inconsistent progress is refused (cursor at a protected
  key, count mismatch, foreign project, wrong kind). A refused checkpoint stops
  deletion. A sweep over many runs, cut short both while marking and while
  deleting. A sweep over 2,100 manifests, more than the former bound, where no
  run reads every manifest. Resume refuses a changed manifest listing. A stale
  window is judged again. Progress validity and ordering are checked.
- Node client: a 1,024-protector plan, far over 64 KiB as one response, is
  fetched in pages, each response under 48 KiB, and completes. Discontinuous
  pages are refused with nothing deleted (gap, reorder, other attempt, altered
  target, replaced or dropped protector, progress on a later page). A sweep
  resumes across six cut-short runs, with every key deleted exactly once. A
  refused progress report stops the run before the target manifest is deleted.
- Control plane (unit): maximal pages fit the bound. Assembly refuses every
  discontinuity. Completion must account for recorded progress.
- PostgreSQL:
  - A 90-protector project gets a multi-page hand-out, and a single-page node
    is not started on it.
  - Pages are refused for another attempt, another plan, an index past the
    end, or another tombstone.
  - Progress is recorded, replayed, refused when it moves backwards, and
    refused for the wrong kind or a future attempt.
  - The next attempt resumes. A superseded attempt loses page and progress
    authority, and so does an expired lease.
  - Progress resets when the plan changes.
  - Completion below the recorded progress is refused. A valid completion
    releases the charge once, replays, and closes the run row.
  - Progress survives reassignment, and the old collector is refused.
  - A reboot fence refuses progress, and the trigger refuses the write.
- SeaweedFS: an ordinary collection of a 1,501-chunk target with a shared
  protector, over at least 10 cut-short runs. A sweep of 2,100 manifests and
  3,500 chunk keys with interleaved orphans and protected keys, cut short while
  marking and while deleting. In both, every deletable key is deleted exactly
  once and every protected key and unknown key shape survives.

Environment note: the Docker VM is shared with other agents. A first
PostgreSQL container with a 700 MiB limit had a backend OOM-killed, because
tmpfs counts against the limit. All PostgreSQL results above are from a
1,400 MiB container with `wal_level=minimal` and `max_wal_size=64MB`.

## Review

An adversarial review after the rebase onto the integration branch (same
local container setup) found one defect and fixed it:

- The control plane accepted a mid-window deletion checkpoint whose rebased
  window kept the same last key and `marks_complete` but carried any marks.
  A later run, possibly another collector after reassignment, deletes every
  unmarked remainder key without reading a manifest, so a recorded remainder
  that lost a mark would delete a referenced chunk. `Follows` now requires the
  remainder to keep exactly the old marks shifted past the processed keys, the
  processed keys to be counted with every marked key retained, and any other
  cursor move to carry no window (`02511cc0`).
- The 0062 catalog coverage test now checks that a table exempt for its own
  reboot fence trigger has a BEFORE INSERT OR UPDATE OR DELETE row trigger.

Re-run on the merged source: the SeaweedFS snapshotstore contract (both
large-inventory tests included, race and non-race); PostgreSQL race runs of
`./migrations`, the machines publication/collection/reboot-fence subset and
the httpapi authorization, body-bound and publication subset; and
`go test -race -p 1` of every touched package. All pass.

Not defects, noted: a node that cannot page re-runs a sweep from scratch and
ignores recorded progress, so its completion can fall below that progress
and is refused (the tombstone waits for a paging node; nothing is deleted
wrongly). If an unpinned protector of an ordinary collection disappears
between runs and frees a key before the cursor, the recorded count no longer
matches and the run retains until the plan changes.

## Remaining

- A plan still names at most 1,024 other publications. A larger project keeps
  its tombstones uncollected. Paging would allow a larger bound; it is not
  raised here.
- Progress is control-plane authority, like the plan. The node checks its
  structure and its consistency with storage where that is cheap: listing
  digests, the deletable count and the window listing. It cannot re-prove the
  marks of a partly marked window without re-reading every manifest.
- SNP-05 (no collection while the node publication journal is full) and SNP-09
  (an identity-mismatched due tombstone starves later ones) are unchanged.
- Provider qualification (P0-11) and installed-node acceptance are still open.
