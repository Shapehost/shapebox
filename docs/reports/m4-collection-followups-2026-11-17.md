# M4 publication collection follow-ups — 17 November 2026

Status: **local source and contract evidence only.** Everything below ran on one
macOS workstation against disposable containers (Go 1.27.3, PostgreSQL 16.15 and
SeaweedFS 4.53, all on tmpfs). No lab VM, LAN parent, Hetzner host or cloud
account was used. This builds on [PR #345](m4-remote-retention-gc-2026-11-17.md)
and closes three of its listed follow-ups at source level. It does not close
M4-02 (second-host restore with the source unavailable) or provider-dependent
M4-04 qualification.

## Collection when the source node is lost

Migration 59 separates the publication's **source** node (`node_id`, unchanged)
from the tombstone's **collector** (`collector_node_id`). Only the collector can
fetch (`collection-next`) or complete (`collection-complete`) the collection.
Upgrade assigns every existing tombstone to its source node.

`POST /v1/projects/{p}/publications/{id}/collection-reassign`
(`ReassignPublicationCollection`) moves the collector. It is idempotent and
records a synchronously succeeded `snapshot.publication.collection.reassign`
operation plus a row in `snapshot_publication_collection_assignments`. It
requires a platform administrator with write membership, and is refused unless:

- the tombstone is live and uncollected;
- `source_revoked`: the current collector is revoked; or
  `source_declared_lost`: an explicit, recorded administrator declaration;
- a started collection's lease has expired;
- the target is enrolled, not revoked, in the project's pool, holds a
  certificate, and is not the current collector;
- the control plane's configured destination identity matches the publication's.

**Never two concurrent collectors.** Every hand-out of a started collection
takes `collection_lease_until = now + 1 h`. The node bounds one collection run
to 15 minutes, measured from *before* it requests the plan, so its run ends
before the lease. The bound is enforced twice: by the run's context (monotonic
clock) and, before every deletion, by the wall clock, which unlike Go's
context deadlines keeps advancing while a host is suspended or a VM is paused.
Reassignment of a started collection waits for the lease, and
once it commits the previous collector gets no work and its completion is
refused. Hand-out and reassignment both take the project quota locks, so they
serialize; a race test confirms exactly one wins.

**Destination identity.** The control plane does not know which nodes hold which
credentials. Nodes now report their configured destination identity (ID,
configuration digest, scope; no endpoint or secret) in `collection-next`. A
reported identity that differs gets no work. A reassigned collector that reports
none gets no work. Older nodes that send `{}` keep working as source collectors.

**Fences and charge release are unchanged.** The plan is built from the same
reference fences and pins, so a reassigned collector receives the identical plan
digest. The remote reservation is released once, by the accepted completion.
One fence changes: an unreleased source **export reference** (publication
`verified`, never `released`) is waived only when collection was reassigned away
from a **revoked** source node. A revoked node cannot authenticate to get export
authority or report again. A declaration of loss alone keeps the wait.

## Dispatched-canceled remote debt

A publication in `canceled_dispatched` can now be tombstoned (after its node
drained and released the cancellation; `canceling` is refused). Its collection
plan is a **sweep** (`CollectionPlan.Sweep`, omitted from JSON when false so
existing plan digests are unchanged). The target is never pinned, because the
upload may or may not have written a manifest. `snapshotpublication.Engine`
then:

1. reads the target manifest if present;
2. lists every manifest under `projects/<p>/publications/`. Any unexpected key
   shape, more than 2,048 manifests, or a listed-then-missing *pinned* protector
   retains everything;
3. lists `projects/<p>/chunks/` in windows of 65,536 keys. For each window it
   reads **every** protector completely before deleting anything: the control
   plane's protectors with their pins, plus every manifest found in the bucket
   that the plan did not name, decoded self-consistently (canonical v1/v2, same
   project). An undecodable manifest retains, and so does a listed manifest
   that then reads as absent (planned or foreign, pinned or not): nothing in a
   fenced project deletes manifests during a sweep. Keys without the chunk shape
   are never deleted;
4. deletes only unreferenced chunk keys, then deletes the target manifest last
   (if present) and verifies its absence.

Honoring unnamed manifests protects publications the control plane does not know
about, for example after restoring an older control-plane backup. Sweeps run
under the same project collection fence as any other collection. The S3 adapter
gains `List` (ListObjectsV2), restricted to those two project-scoped prefixes,
checking every returned key against the prefix and cursor, with the listing
response bounded like multipart listings.

## Operator surfaces

`vmctl user publication-delete | publication-delete-revoke | publication-retention
| publication-collection-reassign`. The dashboard's recovery list gains **Delete**
(with its own confirmation) and **Undo delete** per publication. The recovery
projection exposes `delete`/`delete-revoke` eligibility. See
[operator publications](../operator/publications.md).

## Executed checks

| Check | Result |
| --- | --- |
| `go build` of `internal/...`, `cmd/...`, `migrations/...`; `go vet` and `go vet -tags integration` of the touched packages; `gofmt` | pass |
| `go test -race` snapshotpublication, snapshotstore, userclient, cmd/vmctl, migrations, httpapi (unit), machines (unit); `nodeclient -run 'Publication\|Collection\|Multipart'` | pass |
| PostgreSQL, non-race: machines `PublicationCollection\|CanceledDispatched\|PublicationRetention\|PublicationDeleteRestore\|PublicationTombstone` (incl. 5 new tests); full `./migrations` (incl. the new upgrade test); httpapi `Authz\|Publication\|Recovery\|Snapshot` | pass |
| PostgreSQL, race: machines `Publication\|CanceledDispatched\|SnapshotRecovery\|Observability` (89.4 s); full `./migrations`; httpapi `TestAuthorizationMatrixEveryBrowserAndNodeRoute` (new route probed: 409 for the authorized admin) and `TestOversizedBodiesNeverReadPastBound`, httpapi `Publication\|SnapshotRecovery` | pass |
| SeaweedFS 4.53 contract: existing shared-chunk and multipart tests, plus the new sweep test (another project's key, a sibling installation prefix and an unknown key shape survive) | pass |
| Dashboard `node --test internal/httpapi/assets_test.mjs` (44 tests, 1 new) | pass |
| After merging the integration branch at `803fc2a1` (M7-03 principal limits, node revocation changes): build, vet (both tag sets), unit tests of all touched packages, nodeclient `Publication\|Collection\|Multipart`, dashboard tests; PostgreSQL machines `Publication\|CanceledDispatched\|SnapshotRecovery`, httpapi `TestAuthorizationMatrixEveryBrowserAndNodeRoute\|Publication`, migrations `PublicationCollection\|Version\|Apply` | pass, except as noted below |

Not run or not counted:

- The full nodeclient suite and the full machines/httpapi PostgreSQL suites were
  not run. The Docker VM had about 0.7 GB disk and 0.5–1.3 GB memory free while
  other agents' containers ran.
- A race-enabled httpapi integration run with a broad `-run` filter was killed by
  the VM's OOM killer at 50 s; no test had failed.
- One combined race run of the two httpapi integration tests reported `FAIL`
  with no failure line in the filtered output. An immediate rerun of the same
  command passed, and each test passed alone. The cause was not identified.
- After the merge, two PostgreSQL tests failed only in fixture setup, with
  `apply migration N: timeout: context deadline exceeded` while the shared host
  was under load: `TestSnapshotRecovery*` (migration 53) and
  `TestPublicationStagingFencesMachineAdmission` (migration 18). Both passed when
  rerun: the snapshot-recovery set in a narrower run, the staging test alone.
- The migration test that seeds v58 tombstones needs a superuser test role (it
  disables FK triggers for the seed) and skips otherwise.

Defects found during the work: (1) a hand-out racing a reassignment returned
`403` to the losing node instead of "no work"; fixed and covered by the race
test. (2) The first form of migration 59 used two `UPDATE`s on the tombstone
table. The second re-fired FK checks on rows the first had touched in the same
transaction. This only surfaced with the hand-seeded upgrade fixture. It is now
one `UPDATE`.

## Independent review

An adversarial review of PR #365 (same local container setup, SeaweedFS 4.53)
found and fixed two data-loss defects before merge:

1. A sweep treated a listed unpinned or foreign manifest that then read as
   absent as gone, and deleted the chunk keys only it referenced. It now
   retains (regression cases in `TestSweepRetainsOnUncertainty`).
2. The 15-minute node run bound used only a context deadline. Go's context
   deadlines use the monotonic clock, which does not advance while a host is
   suspended or a VM is paused, so a collector resuming after its lease could
   keep deleting. Every deletion now also checks the bound on the wall clock
   (`TestPublicationCollectionRemoverStopsAtWallClockDeadline`).

After merging the integration branch at `6ac6ff92`: build; `go vet` (both tag
sets); `go test -race` of snapshotpublication, snapshotstore, userclient,
cmd/vmctl, migrations, httpapi, machines (unit) and nodeclient
`Publication|Collection|Multipart|Sweep`; PostgreSQL machines
`Publication|CanceledDispatched|SnapshotRecovery|Collection|Tombstone|Observability`
(non-race) and `PublicationCollection|CanceledDispatched|PublicationRetention|PublicationTombstone|PublicationDeleteRestore`
(race); full `./migrations` (race, superuser role, so the v58 upgrade test
ran); httpapi `TestAuthorizationMatrixEveryBrowserAndNodeRoute|Publication`
(race); the full snapshotstore contract suite on SeaweedFS; dashboard tests
(44). All passed. Race compiles of machines were OOM-killed twice on the shared
Docker VM and passed after the build cache was cleared; the full nodeclient,
machines and httpapi PostgreSQL suites were not run.

## Remaining gates

- **M4-02**: second-host restore with the source unavailable, on installed hosts.
- **M4-04 (provider)**: sweep, list and delete behaviour on the qualified P0-11
  provider (listing consistency, versioning, object lock, real CA).
- Live lab acceptance of reassignment and sweep collection on installed nodes.
- No CP record of which nodes hold destination credentials. No product
  "node lost" state; `source_declared_lost` is an administrator assertion.
