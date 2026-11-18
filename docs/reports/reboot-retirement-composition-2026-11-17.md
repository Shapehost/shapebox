# Reboot retirement composition — 2026-11-17

Scope: compose draft PR #166 (`codex/recovery-vertical-resume`, head `17e01ef5`), which
contains #129 (design, `docs/checkpoint-reboot-retirement.md`) and #130 (bounded
contracts), onto `codex/network-retention-integration` at `6ac6ff92` (Merge PR #366).
The coordinator put authenticated same-node reboot retirement in M5 scope (M5 exit gate:
fencing). This was local source work only. No lab host, LAN parent or cloud was used.

Branch: `codex/reboot-retirement-composition`. It has two commits:

1. `678e219a`: a real merge of #166 that contains only the conflict resolutions.
2. `79676ff7`: follow-up work that extends #166's fence to paths integration added after
   15 November, plus regression guards.

## Shape of the merge

- #166 and integration have two merge bases: `05854e19` (Merge PR #141) and `1084e916`.
  This is a criss-cross. The network checkpoint commits that #166 appeared to carry
  (`a83f9843`…`1084e916`) are already on integration with the same SHAs. The unique work
  is the 126 commits `integration..#166` (102 non-merge, all reboot/recovery), and those
  commits touch 149 files.
- The merge changes 165 files against integration (89 added, 76 modified): +11,652/−96.
  Git's ort strategy auto-merged everything except the 15 files below.
- `migrations/0047_reboot_retirement.sql` was already on integration with an identical
  blob (PR #211). It was **not edited**.

## Conflict resolutions

| File | Resolution | Reason |
|---|---|---|
| `docs/implementation-tracker.md` | Integration's version | The tracker is not edited by this composition. |
| `cmd/node-agent/main.go` | Union: all of integration's subcommands, plus #166's `reboot-*` subcommands | Independent dispatch arms. |
| `cmd/vmctl/user.go` | Union: integration's transition, ordinary and provisioning commands, plus `recovery-root-register` and `reboot-retire` | Independent dispatch arms. |
| `internal/checkpoint/collection.go` | Integration's version-2 (resume-disposal) validation inside #166's `validWithOwner(uid,gid)` split | #166 needs historical-GID validation of retained collection intents, and integration's v1/v2 rules must keep applying. #166's `Version != 1` check was superseded. |
| `internal/checkpoint/ownership.go` (semantic, not a textual conflict) | Dropped #166's `Ownership.ValidFor` | The identical method already exists in integration's `ownership_retry.go`, and keeping both was a duplicate-declaration build error. |
| `internal/executiongrant/{checkpoint,grant}.go` | Union of scopes. Integration's `checkpointLifetime` is kept, and `RebootPreparationScope` keeps its own 120 s maximum as a separate branch | Both sides added scopes to the same lists. |
| `internal/executiongrant/checkpoint_test.go` | Integration's scope list plus `RebootRetirementScope` and `RebootPreparedRetirementScope`, signed with `checkpointLifetime` | Union. |
| `internal/hostruntime/fleet_checkpoint.go` | Integration's instrumented `Resume` (named results and failure stage), using #166's `warmResumeRoute` helper | #166 only extracted the helper, and integration only added instrumentation. |
| `internal/hostruntime/persistent_delete.go` | Integration's `workspaceLocked` parameter. The owner lock goes through #166's fenced `persistentProfileLock` | Integration's retained-peer delete passes in a lock it already holds, and the fence still applies otherwise. |
| `internal/hostruntime/types.go` | Union: `AndroidBoot` and the unexported `recoveryState*`/`recoveryFleetRoot` fields | Independent fields. JSON identity (`profileHash`) is unchanged. |
| `internal/httpapi/server.go` | Integration's route lists with `isNodeRebootRoute` and `rebootRequest` added at the front | Independent routes. |
| `internal/localhelper/config.go` | Union of `RebootRecovery` and integration's ordinary, historical and retirement policies. Both validation blocks are kept | Independent configuration. Reboot recovery adds no exclusivity rule against them. |
| `internal/localhelper/runtime.go` | Union of handler fields and routes. The reboot prepare, commit and retirement paths are dispatched before transition evidence | Independent paths. |
| `migrations/migrate.go` | Integration's version (plan through 58). #166's `Version = 47` plan was superseded | 0047 is already registered with the same checksum. |
| `migrations/exec_retirement_integration_test.go` | Integration's `now()` insert, keeping #166's version-46 reservation-preservation and no-fabricated-recovery assertions | Both sides fixed the same timestamp flake. #166's extra assertions still hold over the full 1→58 chain. |

## Composition changes beyond the textual conflicts (`79676ff7`)

Integration added owner-lock and grant paths after 15 November, and #166's fence did not
know about them. The design requires that "no ordinary writer may open a locally fenced
root" and that the CP reject "new execution grants for every covered lineage member".

- **Helper fence.** These paths now take the owner-workspace lock through
  `persistentProfileLock`, which applies `recoveryAdmissionFence`: checkpoint transitions
  (launch, resume lookup, probe, observation, cleanup and collect, disposal, predecessor
  disposal, ambiguous lookup and disposal, terminal session), resume retirement and
  resume disposal, and retained-peer stop/delete (`retained_peer_linux.go`).
  `OpenRetainedRecoveryFleet` now applies the fence the same way `NewPersistentFleet`
  does. (The 18 November review found that this check was inert in `helper-recovery`
  mode. See the review section below.) Only fleet-directory locks still call `persistentLock` directly.
- **CP fence.** All of integration's new grant paths for ordinary recovery, disposal,
  cleanup, repair and transition already reach `rebootUnfenced` through
  `checkpointNode`/`transition*Node`. The one gap was
  `requestTransitionOwnershipObservation`, and it now checks the fence.
- **Admission busy set.** `AdmitRebootRetirement` also refuses while any of these rows
  for the machine has `result IS NULL`: `checkpoint_resume_retirements`,
  `checkpoint_resume_disposals`, `checkpoint_ordinary_resume_recoveries`,
  `checkpoint_ordinary_resume_disposals` or `checkpoint_ordinary_resume_cleanups`. The
  same refusal already applied to checkpoint states outside running, suspended and
  retired, which covers integration's `resume_*`, `transition*` and `resume_recovering`
  states. Without this check, unfinished authority would be stranded behind the fence.
- **HTTP.** Integration's structural tests require every request body limit to be an
  in-package constant of at most 8 MiB, and every dispatcher route to appear in the
  authorization matrix. `decodeReboot` now uses an 8 MiB constant, which is the
  gateway's existing ceiling. Before, it used `2*MaxRebootContractBytes` (16 MiB), which
  the gateway never let through. `/v1/recovery/roots` (admin, pre-auth input) and
  `…/machines/{machine}/reboot-retire` (project, write) are now in the matrix. When a
  registration is missing, admission answers 403 instead of leaking a raw `ErrNoRows`
  as 503.
- **Regression guards.** These are source scans:
  - `TestOwnerLocksApplyRebootRecoveryFence` (hostruntime) checks that no owner lock
    bypasses the fence.
  - `TestEveryMachineGrantChecksRebootFence` (machines) checks that every grant-signing
    function, or every caller of a signing helper, checks the fence before it signs.

  Both were verified to fail when one of the fixes above is reverted.

## Dropped as superseded

- #166's `migrations/migrate.go` plan, its `Version = 47` and its timestamp fix in
  `exec_retirement_integration_test.go`. Integration's are later and equivalent.
- #166's duplicate `Ownership.ValidFor`.
- #166's version-1-only collection intent check, replaced by integration's v1/v2
  validation.
- #166's tracker edits, which are excluded by instruction.
- No migration was added. A follow-up schema change would have to be 0060, because
  0059 is claimed by in-flight #365 (`0059_publication_collection_followups.sql`).
  `migrations.apply` requires contiguous versions, so 0060 cannot land before 0059. See
  gap 4.

Everything else from #166 is composed unchanged. That includes the reboot inventory
reader and diagnostics (`cmd/reboot-inventory-inspect`), the bounded contracts,
registration and node confirmation, fences, the prepared and locked inventory, the
retirement executor and journals, supersession, receipt retrieval, protected registry
installation (`serviceinstall/reboot_recovery.go`), CLI and node transport, and the
#167–#201 docs and evidence.

## Remaining M5 gaps

1. **Typed storage collection is not implemented.** `RebootCollectionCommand` and
   `linux_reboot_collection` from the design have no code. A matching retirement
   receipt releases only compute; disk, checkpoint and logical-machine holds stay
   (fail-closed). Old-boot recovery is still incomplete without it.
2. **The reboot inventory only knows record families from 15 November.** Integration
   added owner-directory families after that: `checkpoint-resume-retirements`,
   `checkpoint-resume-disposals`, `checkpoint-transition-*` (quarantine, retirements,
   ambiguous disposals), `ordinary-resume-recovery`, `ordinary-resume-disposals` and
   `ordinary-resume-quarantine`. The inventory refuses all of them as
   `unsupported_family`, so a root that holds any of these histories cannot be
   registered. Refusal is the safe direction, but the inventory has to parse these
   families and bind them to the graph before such roots can be retired.
3. **No installed acceptance on this revision.** #166's Linux-root, PostgreSQL and
   original-node 442922 evidence was recorded against earlier #166 heads. Design step 4
   (a fresh isolated VM reboot: register, retire, collect) is still required, and so is
   step 5 (an assessment of each existing quarantine).
4. **The DB-level fence covers only the pre-0048 tables.** The 0047 triggers do not
   cover the tables from 0048–0058. They are guarded instead by the Go-level checks
   above and by the existing `machines`/`machine_checkpoints` triggers. Extending the
   trigger set needs a new migration numbered after #365's 0059.
5. **8 MiB HTTP body ceiling.** A registration whose canonical graph approaches the 8 MiB
   contract bound cannot be submitted over HTTP, so it fails closed. This should be
   measured or split before large fleets rely on it.
6. **No dedicated PostgreSQL test for the new admission busy-set clauses.** The query
   runs in every existing admission test, but no fixture has a pending ordinary
   disposal or cleanup.
7. **No fresh independent review of the composed revision.** The triage requires one
   before the candidate SHA is pinned.

## Validation (local, Go 1.27.3)

The toolchain was a native darwin/arm64 build, plus `GOOS=linux` cross-compilation.
Docker was used only for PostgreSQL 16.15 (tmpfs) and for the bounded Linux-root runs
(no network, tmpfs, `DAC_READ_SEARCH`). The Docker VM was arm64 with a full disk.

| Check | Result |
|---|---|
| `gofmt`; `go build ./...` and `go vet ./...` for darwin and linux, with and without `-tags integration` | Clean |
| `go test ./...` (darwin) | Pass. Before `79676ff7`, httpapi failed the authz-matrix and body-bound structural tests for the reboot routes. |
| PostgreSQL `./migrations` | Pass. Includes 46→47 reservation preservation across the full 1→58 chain. |
| PostgreSQL `./internal/machines`, reboot and exec retirement subset (+ `-race`) | Pass (6 reboot tests and the exec retirement tests) |
| PostgreSQL `./internal/machines`, full | 12 failures: 11 ordinary resume, transition and key rotation tests, plus `TestTransitionTerminalIssuedReceiptRetainsAllHolds`. Integration `6ac6ff92` fails the same 11 with the same messages, which is consistent with the deadline fix in in-flight #346. The twelfth passed 5/5 when rerun alone, on both this branch and baseline, so it is flaky. No reboot test failed. |
| Linux root (arm64 container): checkpoint, executiongrant, localhelper, serviceinstall, nodeclient, guestprotocol, userclient, machines, `cmd/{reboot-inventory-inspect,node-agent,vmctl}` | Pass |
| Linux root: hostruntime `TestReboot*` (+ `-race`) | 50 pass and 1 skip (the crash subprocess helper). No data races. The fixtures need roughly 700 MB under `/root`, and smaller tmpfs runs failed with `ENOSPC`. |
| Linux root: hostruntime, everything else | 95 failures, the identical set on baseline: no FICLONE/reflink on tmpfs and an amd64-only generation fixture. This branch adds 7 passing tests. |
| darwin `-race`: checkpoint, executiongrant, hostruntime, httpapi, localhelper, machines, serviceinstall, userclient, `cmd/*`, migrations | Pass |
| darwin `-race`: nodeclient | One failure: `TestOrdinaryCleanupExplicitRepairPreservesPriorIntents/skip_repair2`, after 124 s ("invalid ordinary cleanup execution receipt"). This is integration-owned ordinary cleanup code, and it passes without `-race`. It is consistent with deadline expiry under race slowdown (#346). Baseline was not rerun under `-race`. |

## Independent review — 2026-11-18

This was a local-only review of PR #381. No lab host, LAN parent or cloud was used. Before
the review, the branch was merged with integration up to `a15fa8ef`. That merge brings in
migrations 0059–0061 from #365, #367 and #368, the fixes from #371, and the #383 tracker
sync. Both merges were clean. `migrations/migrate.go` and `docs/implementation-tracker.md`
are byte-identical to integration, and migration 0047 is unchanged.

**Defect fixed (`15feb017`).** `ServeHistoricalRecovery` loaded the smoke profile but
never bound the reboot recovery registry (`WithRecoveryState`). As a result,
`recoveryAdmissionFence` returned nil for every profile derived from it, and the fence that
`79676ff7` added to `OpenRetainedRecoveryFleet` never took effect. The same was true of
every owner lock that `helper-recovery` takes through `persistentProfileLock`: resume
retirement and disposal, ordinary recovery, disposal and cleanup, and retained-peer stop
and delete. A reboot-fenced retained root could therefore still be opened and mutated by
the historical recovery helper. Both helper modes now bind the registry through
`localhelper.withRebootRecoveryFence`. Two tests cover this:

- A Linux-root test, `TestRetainedRecoveryFleetRefusesRebootFencedRoot`, shows that a bound
  profile refuses a fenced root and an unbound profile does not.
- A source-scan guard, `TestRuntimeOpensBindRebootRecoveryFence`, fails when the fix is
  reverted.

**Checked and not defects.**

- Both existing source-scan guards fail when a fix is reverted. This was checked for the
  transition ownership-observation fence, the transition launch lock and the retained-peer
  lock. Both guards pass with integration's 0059–0061 code merged in.
- The admission busy set locks the machine `FOR UPDATE` (through `validateRebootOwnership`)
  before the check runs. That serializes it against grant paths, which take `FOR SHARE` in
  `rebootUnfenced`.
- Ordinary disposal and cleanup, the three repair admissions and the transition disposal
  admissions do not check the fence. They are still unreachable after a fence, because each
  one needs a checkpoint in `resume_recovering` or `transition_terminal`. Admission refuses
  those states, and the 0047 trigger blocks any later state change.
- The 120 s `RebootPreparationScope` is a read-only inventory grant with its own branch.
  The mutating reboot scopes keep integration's 30 s `CheckpointMaxLifetime`.
- Node reconciliation treats `reboot_fenced` as a no-op.
- All 15 conflict resolutions were re-verified against integration.

**Validation** (Go 1.27.3 linux/arm64 container, PostgreSQL 16.15 on tmpfs):

| Check | Result |
|---|---|
| gofmt; build; vet (linux, darwin, `-tags integration`) | Clean |
| `go test ./...` as non-root | 29 environment failures, all in hostruntime and localhelper. Integration `15f485d3` has the identical set. |
| PostgreSQL `./migrations` | Pass |
| PostgreSQL `./internal/machines`, full | Pass (654 s). The 12 earlier failures are resolved by #346/#371. |
| PostgreSQL machines reboot and exec retirement, plus migrations, `-race -p 1` | Pass |
| Linux root, hostruntime `TestReboot*`, `TestRetainedRecoveryFleet*` and the lock guard (+ `-race`) | Pass, with 1 expected skip. `/root` must be tmpfs: overlayfs refuses `O_TMPFILE` journals with EOPNOTSUPP. |
| Linux root: checkpoint, executiongrant, localhelper, serviceinstall, nodeclient, guestprotocol, userclient, httpapi, `cmd/{reboot-inventory-inspect,node-agent,vmctl}` | Pass |
| `-race -p 1`: checkpoint, executiongrant, httpapi, localhelper, machines, serviceinstall, userclient, nodeclient, `cmd/...`, migrations | Pass, except the 9 non-root localhelper transport tests, which fail identically on baseline. Checkpoint needs `GOMAXPROCS=2` in a 4 GB VM, as baseline does. |

Remaining M5 gaps 1–6 above are unchanged. Gap 7 (an independent review) is closed by this
section. Two more gaps:

8. The CP fence does not cover publication tombstone collection or reassignment
   (0058/0059). That collection deletes publication payloads, not the owner workspace.
   Retained-graph export and transfer holds are still enforced only by the 0047 trigger on
   `snapshot_publications`.
9. The hostruntime guard only sees `persistentLock` calls. Any future lock primitive needs
   its own guard.
