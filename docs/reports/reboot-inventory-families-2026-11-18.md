# Reboot inventory families — 2026-11-18

Scope: composition gap 2 from
[reboot-fence-completeness-2026-11-18.md](reboot-fence-completeness-2026-11-18.md).
The reboot inventory refused 16 owner-directory families and 16 `persistent-checkpoints`
phases that integration added after 15 November. This branch accepts one complete group,
never-launched checkpoint resume retirement and disposal, and leaves the rest refused.
This was local source work only. No lab host was used.

Branch: `codex/reboot-inventory-families`, from `codex/network-retention-integration` at
`6bc60f68`. No migration and no control-plane code changed.

## Accepted vs refused

| Group | Families | Phases | Status |
|---|---|---|---|
| Resume retirement and disposal | `checkpoint-resume-{retirements,quarantine,disposals}` | `.resume-retirement-intent.json`, `.resume-retired.json`, `.resume-disposed.json` | **Accepted** |
| Ordinary resume recovery, disposal and cleanup | `ordinary-resume-{recovery,disposals,quarantine,cleanups}` | `.ordinary-terminal-intent.json`, `.ordinary-terminal.json`, `.ordinary-disposed.json` | Refused (pending) |
| Transition | `checkpoint-transition-*` (9 families) | the 10 `.transition-*` phases | Refused (pending) |

The source-scan guard `TestRebootInventoryHistoryFamiliesClassified` still covers every
`checkpoint-resume-*`, `checkpoint-transition-*` and `ordinary-resume-*` literal. The three
accepted families moved from the pending list to `inventorySupportedFamily`. The Linux-root
test `TestRebootInventoryRefusesPendingHistoryFamilies` still pins a typed refusal for each of
the 13 remaining families and 13 remaining phases.

Two related states also stay refused, because they are only reached after all resume
disposals:

- version 2 checkpoint collection (`checkpoint-collections` with `resume_disposals`)
- a version 2 ownership in phase `retired`

## What a retired attempt must be

The code is in `reboot_inventory_resume_retirement_linux.go`. A retired attempt R of owner O
is accepted only as the exact closure that the executors write. Each item below is checked:

1. **Records agree by digest.**
   - `persistent-checkpoints/R.resume-intent.json` is the claimed command.
   - `R.resume-retirement-intent.json` is the retirement command.
   - `checkpoint-resume-retirements/R.json` is the plan: its command digest matches, and
     `snapshotHash(plan)` equals the receipt's `quarantine_sha256`.
   - `R.resume-retired.json` is the receipt, valid for its own command, with the same
     retained MiB as the plan.
   - The resume's manifest is the owner's suspended checkpoint on this node and old
     generation, and names O's project and machine.
2. **Route.** `fleet/R.json` exists and equals `warmResumeRoute(source route, command)`. It
   has no restore manifest. It is the reservation the control plane holds as R's
   incarnation.
3. **Never launched.** The checks mirror the executor's `retirementAbsent`:
   - no `persistent`, `persistent-ownership`, `persistent-shutdown`, `persistent-lineage`,
     `guest-exec` or other `persistent-checkpoints` record for R;
   - no `persistent-disks/R` file or directory.
4. **Plan structure.**
   - At most 128 objects, rooted at `.`, each parent a planned directory listed before its
     children.
   - Only regular files and directories, on the workspace device, owned by root or the
     runtime user, with no setuid or setgid bit.
   - Inodes are unique, and every file has a content digest.
   - `retained_disk_mib` is exactly the rounded-up sum of the file bytes.
5. **Quarantined tree.** `checkpoint-resume-quarantine/R` matches the plan object by object:
   device, inode, full mode, uid, gid, size, rdev, mtime, ctime and content SHA-256. Only the
   renamed root's ctime may differ, as in the executor's own post-rename revalidation. No
   unplanned file or directory is allowed. Planned empty directories are accounted for. An
   empty plan, or a disposed attempt, requires the tree to be absent. Quarantined files
   become `quarantine` graph nodes, each with a `command_parent` edge to the plan.
6. **Ownership.**
   - The checkpoint's `ownership.json` lists every receipt in `retired_attempts`, in order.
     Each entry equals the receipt's `StoreRetirement()`. Each receipt was claimed against
     the preceding history (`expected_ownership`) and the same source exit.
   - The first attempt is a version 1 command. Later attempts are version 2 retries whose
     `retry_ownership` names exactly the preceding attempts.
   - Each receipt is bound by exactly one ownership.
   - A current claimant of a version 2 ownership must be a version 2 retry naming the full
     history.
   - A launched resume of a version 2 checkpoint must be that claimant.
7. **Disposal.**
   - `checkpoint-resume-disposals/R.json` (the intent) is valid for the disposal command, and
     its quarantine digest is the plan's.
   - `R.resume-disposed.json` is valid for its command and binds to the exact retirement
     receipt digest.
   - The disposal operation is not a route.
8. **Directories.** The retirement and quarantine family directories exist exactly when a
   retirement receipt exists. The disposal directory exists exactly when a disposal receipt
   exists. All three must be root:root 0700.
9. **Partial history is refused.** That covers:
   - an intent, plan or disposal intent without its receipt;
   - a staging leftover such as `.publish-*.tmp`;
   - a stray quarantine tree.

Typed edges link the intent to the claimed command, the plan to the intent and the receipt to
the plan. Ownership links to each receipt. The disposal intent links to the receipt, and the
disposal receipt links to the intent.

## Interaction with the fences and collection

- **Admission fence.** Retirement and disposal executors run under the owner lock and
  `recoveryAdmissionFence` (`checkpointPrelaunchManager`/`checkpointAbortLock`), which the
  module-wide lock guard already checks. Nothing changed there.
- **0062/0063.** No database change. `checkpoint_resume_retirements` and
  `checkpoint_resume_disposals` stay fenced by 0062. Reboot retirement and collection already
  refuse while either has `result IS NULL` (`rebootRetirementBusy`,
  `rebootCollectionBusy`). A root can therefore be registered with completed history, but no
  reboot authority is issued while a control-plane retirement or disposal is still open.
- **Storage collection (#397).** Quarantined files are owner-private graph nodes, and the
  alias route is a selected operation. Typed collection therefore removes them with the
  owner's storage, and it refuses an unregistered object. The control plane releases the
  matching resume-copy holds: attempts with `additional_disk_mib > 0` and no disposal result.
  It records each release in `machine_reboot_collection_copy_releases` (0063). Holds that a
  disposal already released are excluded, so none is released twice.
  `TestRebootCollectionRemovesRetiredResumeQuarantine` registers a root with a retained
  quarantined copy, retires the machine and collects it with the real executors. The copy,
  the alias route and the owner directory are removed, and the unrelated peer is unchanged.

## Tests

Every fixture is produced by the production executors: the never-launched retirement
executor (`prepareCheckpointResumeRetirement` and `RetireCheckpointResume`) and the disposal
executor (`PrepareCheckpointResumeDisposal` and `DisposeCheckpointResume`). They run on a
real checkpoint published into a protected root by `checkpoint.Store`.

- **Accepted states:**
  - a quarantined staged copy (two files and an empty directory);
  - an empty plan;
  - a disposed attempt;
  - a launched version 2 retry after retirement, with the copy either quarantined or
    disposed.
- **Tampered retirement (24 cases, each refused):**
  - receipt: missing; retained size changed.
  - intent: missing; substituted.
  - plan: missing; object changed; staging leftover.
  - quarantine content, inode, owner, or a missing file or empty directory.
  - an extra file or directory; a foreign tree; the tree moved back to `persistent-disks`.
  - family directory mode.
  - a launch record, or a well-formed start of the alias.
  - a `resumed` record.
  - route: missing; restore manifest set.
  - ownership: rolled back; attempt substituted.
  - an orphan disposal intent.
- **Tampered disposal (5 cases):**
  - receipt: missing; operation changed.
  - intent: missing; quarantine digest changed.
  - the quarantine reappears.
- **Retry history (4 cases):** the retired receipt, retired intent or quarantine is missing,
  or the retry intent was removed.
- **Unbound directories:** each of the three family directories, created empty in a valid
  root, is refused.

**Mutation checks.** Each of these was disabled on purpose, and each made a test fail:

- the ownership binding (every acceptance and most tamper cases fail);
- the object-by-object quarantine comparison (content, inode and owner cases);
- the never-launched rule (the well-formed alias start).

## Validation

Go 1.27.3 linux/arm64 in a bounded container: `/root` tmpfs of 1.5 GiB with `TMPDIR` under
it, `CAP_DAC_READ_SEARCH`, `GOFLAGS=-p=1`, `GOMAXPROCS=2`, and the build cache on a disk
volume. PostgreSQL 16.15 ran on tmpfs.

| Check | Result |
|---|---|
| gofmt; `go build` and `go vet` for linux and darwin, with and without `-tags integration` | Clean |
| Linux root: hostruntime `TestReboot*`, `TestRetainedRecoveryFleet*`, `TestOwnerLock*`, resume retirement, disposal and retry tests (102 tests) | Pass, also with `-race` |
| `go test ./...` as root, on the branch and on base `6bc60f68` | Only `internal/hostruntime` fails on the branch (67 environmental arm64 failures). The base fails the same 67 plus one `localhelper` flake. No new failure |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|CheckpointResume'` (30 tests) | Pass. `Reboot\|Retirement\|Collection` also passes with `-race` |

## Remaining gaps

1. Ordinary resume recovery, disposal and cleanup, and the transition group, are still
   refused. Each needs the same treatment: real-executor fixtures, plan binding of the
   ordinary and transition quarantines, and their ownership references.
2. Version 2 collection after resume disposals, and the version 2 `retired` phase, are
   refused. Their `resume_disposals` references would have to be bound to the typed disposal
   receipts accepted here.
3. Typed collection does not cross-check the command's `resume_copies` against the
   quarantined attempts in the graph. The control plane derives both, and collection removes
   every registered owner object either way. The review below found no wrong release from
   this, so the gap is an audit gap only.

## Independent review

The PR was reviewed adversarially, locally only.

**Defect fixed.** The inventory compared only `retired_attempts` of a version 2 resume's
`retry_ownership`. The resume executor requires the whole live ownership snapshot to match
(`persistent_checkpoint_manager.go`). A retry that named the same history with a substituted
source exit was therefore accepted, although no executor could have produced it.
`sameRetryOwnership` now requires the exact `resume_retryable` ownership after the attempt's
history: the same checkpoint, revision, source exit and retired attempts. It applies to the
current claimant and to every retired version 2 attempt.

New tests:

- `TestRebootInventoryRefusesRetryWithSubstitutedRetryOwnership` fails without the fix.
- `TestRebootInventoryRefusesLaunchedResumeOutsideRetryOwnership` pins the two claimant
  rules that only `complete` enforces: a stale version 1 attempt, and an unclaimed retry
  that launched while the ownership has no current resume.

**Checked and found sound:**

- **Never launched.** Every record that could prove a launch of R is refused, or needs a
  preparation that the never-launched rule refuses. That covers ownership, status, shutdown,
  lineage, checkpoint phases, guest exec (bound to `prepared`), network claims (bound to
  `prepared`), suspend sources and collections (bound to `resumed`), and nonregular objects
  (only under `persistent-disks`).
- **Generation.** `ResumeCommand.Valid` ties the identity's node generation to the source's,
  and the inventory pins the source to the old generation.
- **Quarantine tree.** A link, rename or write after planning changes ctime, so it is caught.
  Symlinks and other special objects are refused, and so are unconsumed files and uncovered
  empty directories.
- **Resume-copy holds.** Collection releases each hold once. Hold rows are scoped to the
  machine and node. `machine_reboot_collection_copy_releases` insertion is checked with
  `once`. The 0062 fence refuses any later resume disposal or retirement of a fenced machine.
  Every place a copy can live (`persistent-disks/R`, the resume quarantine) is under the
  selected owner directory that collection removes. Copy storage in a still-refused family
  (ordinary or transition quarantine) blocks registration. A strict host-side equality check
  between holds and quarantined attempts would only refuse legitimate states, such as an
  admitted attempt that never wrote local records, and leave those holds held forever.
