# Cross-project object reuse (SEC-11)

Status: source and local-test evidence ([SEC-11](findings-register.md#sec-11)).
These tests show that one project cannot reach another project's published
snapshot objects through any product path. They do not qualify a provider, and
they do not narrow bucket credentials ([SEC-04](findings-register.md#sec-04)).

## How keys are derived

Every object key is under the store's installation prefix
(`internal/snapshotstore/s3.go:149`) and then under one project:

| Object | Key | Source |
|---|---|---|
| v1 chunk | `projects/<project>/chunks/raw/<sha256>` | `internal/snapshotpublication/engine.go:62` |
| v2 chunk | `projects/<project>/chunks/<raw\|gzip>/<stored sha256>` | `internal/snapshotpublication/versioned.go:33` |
| manifest (v1 and v2) | `projects/<project>/publications/<id>/manifest-v1.json` | `internal/snapshotpublication/engine.go:63` |
| sweep listings | `projects/<project>/chunks/`, `projects/<project>/publications/` | `internal/snapshotpublication/sweep.go:20-21` |

- **Where `<project>` comes from.** It is always the caller's
  `SourceSpec.ProjectID`, never a field of a manifest. A manifest lists chunk
  digests (and, in v2, an encoding from a closed set:
  `internal/snapshotexport/compressed.go:75`). It cannot name a project, a
  prefix or a key.
- **Format of the project ID.** It matches `^[A-Za-z0-9_-]{1,128}$`
  (`internal/snapshotexport/manifest.go:27`), so it cannot contain `/` or
  `..`.
- **Dedupe.** It is content-addressed within one project only. The same bytes
  published by two projects are stored twice.

## Where one project could name another's object

| Path | Check that keeps it inside one project |
|---|---|
| API restore, get, cancel or delete of another project's publication ID | `publicationInProject` before the idempotency record, then `WHERE id=$1 AND project_id=$2` (`internal/machines/publication_restore.go:76`, `:97`; [SEC-58](findings-register.md#sec-58)) |
| CP row of one project whose recorded source names another | `scanPublication` refuses `Source.ProjectID != ProjectID` (`internal/machines/publication.go:82`). A foreign key ties the row's snapshot to the same project (`migrations/0021_snapshot_publications.sql:24`) |
| Node restore command | Delivery requires `RestoreProjectID` to be the machine's project (`internal/machines/delivery.go:144`). The command requires it to be the snapshot's project (`internal/machines/command.go:131`), and so does the restore spec (`internal/hostruntime/publication_restore.go:30`). Restore authority re-reads the publication by project (`internal/machines/publication_restore_authority.go:35`, `:63`) |
| Node import | Reads the manifest and chunks only under the command's source project, with a pinned digest (`internal/nodeclient/publication_restore.go:247`) |
| Manifest at a project's key | `matches`/`matchesV2` require the manifest's `project_id` to be the caller's project (`internal/snapshotpublication/engine.go:67`, `versioned.go:36`). A sweep's unnamed manifests must name the swept project (`sweep.go:394`, `:404`) |
| Collection plan | Protectors come only from the target's project (`internal/machines/publication_retention.go:492`). Every reference must have the target's project (`internal/snapshotpublication/collect.go:90`). The collection's project must be the target's project (`internal/machines/publication_retention.go:99`). Deleted keys come from that project (`collect.go:117`) |

## Tests

| Test | What it shows |
|---|---|
| `TestCrossProjectPublicationIDNeverReadsForeignPrefix` | Project B names A's v1 and v2 publication IDs and pins in every engine read (lookup, verify, restore, pinned restore, versioned). Each answers `ErrNotFound` after exactly one backend call, and no call is under A's prefix |
| `TestCrossProjectCraftedManifestNeverReferencesForeignChunks` | A's manifest is copied under B's prefix: `ErrConflict`, and a sweep also refuses it. A canonical manifest for B that names chunks stored only under A: `ErrNotFound`, no A key is opened and no foreign bytes reach the output |
| `TestCrossProjectDedupeIsPerProjectAndNoOracle` | B's publish makes the same calls, with the same keys, sizes and results, whether or not A already holds identical chunks. The results matter because a conditional PUT that finds an object answers differently from one that creates it. Each project stores its own copy |
| `TestCrossProjectCollectionNeverRemovesForeignObjects` | A pinned collection and a sweep of B's identical v1 and v2 publications delete only B keys. A's objects are unchanged and restore pinned |
| `TestCrossProjectHostileProjectIDRefusedBeforeIO` | A project ID with `/`, `.` or `..` segments, `%2F`, `\`, NUL, a newline, spaces, a Cyrillic look-alike, a zero-width space, a full-width slash, a combining accent, or 129 characters is invalid at publish (v1, v2), lookup, verify, pinned restore and sweep, before any backend call |
| `TestCrossProjectCollectionPlanRefusedBeforeIO` | A plan that mixes projects is invalid, and makes no backend call |
| `TestContractCrossProjectObjectsIsolatedOnRealS3` | The same checks on local MinIO: reads of foreign IDs and pins, copied manifests, an identical publish in which every conditional PUT creates a new object (no 412 or 409) and object sizes match per project, and a collection and sweep |
| `TestCrossProjectCollectionPlanNeverNamesForeignPublication` (PostgreSQL) | B's collection of content identical to A's (same backend and manifest digest) plans only B publications. A's publication is not tombstoned and its reservation is still held |
| `TestCrossProjectTamperedPublicationSourceRefused` (PostgreSQL) | A B row whose source names A is refused by get, list, restore, tombstone and collection planning (as a protector and as the due target), and leaves no operation or tombstone |
| `TestPublicationCollectionBindsTargetToItsProject` | A collection, or its result, whose target belongs to another project is invalid |
| `TestPublicationRestoreForeignProjectCommandNeverReadsForeignObjects` | A node command that mixes projects is invalid before the backend opens. A consistent B command that names A's publication reads B's manifest key only and answers `ErrNotFound` before any grant, helper call or write (v1 and v2) |

Existing tests that cover the same paths:

- `TestKeyedProjectMethodsCheckOwnershipBeforeIdempotency` (SEC-58).
- The HTTP authorization matrix (`/v1/projects/{project}/publications/{id}/restore` and the other publication routes).
- `TestManifestConflictBindingsAndCanonicalBytes`.
- `TestSweepCollectsPartialUploadWithoutTouchingReferencedOrForeignKeys`.
- `TestContractSweepCollectsCanceledUploadDebtOnRealS3`.

## Mutation pass (lab host, PostgreSQL 16)

14 mutants in total; 13 killed and 1 equivalent:

- **Killed (13):**
  - Shared project in the v1 chunk, manifest and v2 chunk keys.
  - Project check dropped from `matches`, from `matchesV2` and from the sweep's foreign-manifest decode.
  - Project check dropped from `ManifestRef.valid`.
  - Sweep chunk prefix widened to `projects/`.
  - Ownership removed from restore admission (`publicationInProject` and both `project_id` filters).
  - Collection protectors taken from every project.
  - `scanPublication`'s source-project check dropped.
  - `PublicationCollection.Valid`'s target-project check dropped. No test killed this one at first; `TestPublicationCollectionBindsTargetToItsProject` was added to kill it.
  - Both node-side restore project bindings dropped.
- **Equivalent (1):** dropping only the command's binding (`internal/machines/command.go:131`).
  The restore spec re-checks it (`hostruntime/publication_restore.go:30`).

### Review mutation pass (#723 review, lab host, PostgreSQL 16)

10 more mutants; 9 killed and 1 equivalent:

- **Killed (9):** project pattern widened to anything without `/` (killed by
  `TestCrossProjectHostileProjectIDRefusedBeforeIO`, added in review); project
  dropped from `matches`; shared project in the v2 chunk key; project check
  dropped from `ManifestRef.valid`; `scanPublication`'s source-project check
  dropped; `PublicationCollection.Valid`'s target-project check dropped; both
  node-side restore bindings dropped together; sweep chunk prefix widened to
  `projects/`; delivery's `RestoreProjectID` check removed.
- **Equivalent (1):** the command-only binding again. Both checks stay: the
  command check refuses at delivery and decode, the restore spec at the
  helper boundary.

## Residuals

- **Multipart cleanup is per installation, not per project.** The sweep, at most every 6 h
  on idle polls with no collection (`internal/snapshotstore/maintenance.go:156`, run from
  `internal/nodeclient/publication_collection.go:283-286`, cadence and age `:21-24`, `:257`), aborts incomplete
  multipart uploads older than 24 h under any project's publication keys
  in the installation. The engine never creates multipart uploads (each object
  is one conditional `PutObject`), so this cannot remove a committed object or
  a live publish of another project. It is covered by
  `TestContractMultipartCleanupOwnedOnlyOnRealS3`.

- **Bucket credentials.** Isolation in the bucket is enforced by code, not by
  the provider. Every node's publication credential can read, and as
  collector delete, every project's keys under the installation prefix. A
  compromised node is not contained by project. The least-privilege split
  stays the [SEC-04](findings-register.md#sec-04) proposal; a split per
  project is not proposed.
- **Timing.** Wall-clock timing on a shared provider was not measured; it is not measurable in these tests. No
  object is shared between projects, so an existing object of another project
  cannot make one project's PUT or read faster. The provider's own caching and
  load are not modelled.
- **Trust in the control plane.** A compromised control plane can sign any
  command. These checks keep honest components consistent; they do not
  defend against the authority itself.
