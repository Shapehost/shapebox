# Reboot inventory: ordinary resume group — 2026-11-18

Scope: the ordinary-resume group left pending by
[reboot-inventory-families-2026-11-18.md](reboot-inventory-families-2026-11-18.md).
Local source work only. No lab host was used.

Branch: `codex/reboot-inventory-ordinary-resume`, from
`codex/network-retention-integration` at `01160a3d` (#413 merged). No migration and no
control-plane code changed.

## Accepted vs refused

| Group | Families | Phases | Status |
|---|---|---|---|
| Resume retirement and disposal (#413) | `checkpoint-resume-{retirements,quarantine,disposals}` | `.resume-retirement-intent`, `.resume-retired`, `.resume-disposed` | Accepted |
| Ordinary launched-resume recovery and failed-copy disposal | `ordinary-resume-{recovery,disposals,quarantine}` | `.ordinary-terminal-intent`, `.ordinary-terminal`, `.ordinary-disposed`, plus the execution records `.ordinary-execution-intent` and `<repair>.ordinary-repair-intent` | **Accepted** |
| Ordinary source cleanup | `ordinary-resume-cleanups` (and the store's `.ordinary-collection-intent`/`.ordinary-collected` records) | none in `persistent-checkpoints` | **Refused (pending)** |
| Transition | `checkpoint-transition-*` (9 families) | the 10 `.transition-*` phases | Refused (pending) |

The source-scan guard `TestRebootInventoryHistoryFamiliesClassified` moved three ordinary
families to `inventorySupportedFamily`. `TestRebootInventoryRefusesPendingHistoryFamilies`
still pins a typed refusal for the 10 remaining families and 10 remaining phases.

### Why source cleanup stays refused

1. **The control plane cannot register it anyway.** Accepting a cleanup releases the
   machine reservation and deletes the machine. `validateRebootOwnership` requires a live
   reservation for every owner in the graph. A root that still holds the cleaned owner's
   directory is therefore refused at registration, whatever the host inventory accepts.
   `TestRebootRegistrationRefusesCleanedOrdinaryOwner` pins this.
2. **Before that acceptance the machine is busy.** While the cleanup has no durable CP
   result, `rebootRetirementBusy` refuses it.
3. **Exact binding needs new validators.** Cleanup collects checkpoints through the store
   (`Retire`/`Collect`, `CollectOrdinaryTerminal`) without a hostruntime
   `checkpoint-collections` journal. It also removes the original owner's and every accepted
   predecessor's runtime. Binding that history object by object needs:
   - a snapshot validator for the ordinary terminal collection (none exists in
     `internal/checkpoint`);
   - validation of the reconstructed source chain;
   - a cleaned-owner path in `validateOwner`.

   That is real work. It has value only together with a CP change for cleaned owners.

## What an accepted ordinary attempt must be

The code is in `reboot_inventory_ordinary_resume_linux.go`. A launched ordinary V1 resume R
of owner O is accepted only as the exact closure that the protected executors write.

1. **Receipt and fence.**
   - `R.ordinary-terminal.json` is self-valid.
   - `R.ordinary-terminal-intent.json` has the same command digest.
2. **The claimed command.**
   - `R.resume-intent.json` equals the recovery command's resume.
   - It is version 1 and names O's disk owner, project and machine, this node and the old
     generation.
   - Its manifest is the owner's suspended checkpoint.
   - The command's expected source exit is that checkpoint's exit.
3. **Route.** `fleet/R.json` is exactly the warm alias, with no restore manifest.
4. **Launched, never acknowledged.**
   - `persistent-ownership/R.{prepared,launched}.json` equal the command's comparison
     records, on the old boot.
   - None of these exist for R: `resumed`, `resume-exited` or `persistent/R.*` status, a
     successor suspend from R, or a never-launched retirement.
   - A launched attempt without a terminal receipt stays refused.
5. **Execution history, in executor order.**
   - An optional original `R.ordinary-execution-intent.json`, then repair generations.
   - Sequence numbers strictly increase; issue times never decrease (the executor
     refuses only a recorded generation issued later, so equal issue times are valid).
   - Every record has its own preparation session.
   - Each repair names its recorded predecessor exactly. An undelivered predecessor may be
     absent, but never substituted.
   - The latest record must be the one that produced the receipt. No later generation may
     exist.
6. **Pinned inventory.** `ordinary-resume-recovery/R.inventory.json` matches the receipt's
   inventory, source evidence and command digests. Its six objects are:
   - `work`, `jail`, `root.ext4` and `data.ext4`, matching the preparation's identities and
     sizes;
   - checkpoint memory and state, at mode 0444, owned by root, with the manifest's content
     digests;
   - all on the workspace device.
7. **Retained failed copy (not disposed).**
   - The live `persistent-disks/R` objects match the six pinned objects exactly: inode, mode,
     owner, size, mtime, ctime and content. The executor's own lookup demands the same.
   - The generic runtime checks also bind R's jail, disks, artifacts, executable and PID
     record.
   - Memory and state become `backing` nodes with edges to the inventory.
8. **Failed-copy disposal.**
   - The receipt embeds this exact terminal receipt.
   - The plan `ordinary-resume-disposals/R.json` hashes to the receipt's quarantine digest.
   - The plan pins the terminal's six objects (`ordinaryDisposalPlanPins`). Every planned
     object is on the workspace device, owned by root or the runtime user, has no
     setuid/setgid bit and a unique inode. The planned executable is the launch's own, and a
     planned PID file holds the launch PID.
   - The preserved list equals the source and disk-owner runtimes and the checkpoint payload
     as they are now retained.
   - Execution records follow `ordinaryDisposalProgressAt`: generations increase,
     prior-execution digests chain, and the latest record produced the receipt.
   - `persistent-disks/R` is absent and `ordinary-resume-quarantine` is empty.
9. **Ownership.**
   - The checkpoint's `ownership.json` is still exactly the command's expected
     `resume_claimed` ownership: no runtime, exit, retirement or later claimant.
   - Every terminal receipt must be bound this way.
10. **Directories.**
    - `ordinary-resume-recovery` exists exactly when a terminal receipt exists.
    - The disposals and quarantine directories exist exactly when a disposal receipt exists.
    - Each directory is root-owned, mode 0700, with group root or the owner directory's
      group (the helper's service group).
    - Only the records above may occupy the record families. Staging leftovers, foreign or
      orphan records and nested directories are refused.
11. **No aliases.** None of these is a fleet route: the recovery operation, a repair, the
    disposal operation or a disposal repair.

## Interaction with the fences and collection

- **No database change.** 0062 still fences `checkpoint_ordinary_resume_*`.
- **The ordinary machine is never reboot-retired or collected.** Ordinary recovery admission
  moves its checkpoint to `resume_recovering`. Both `rebootRetirementBusy` and
  `rebootCollectionBusy` refuse every checkpoint outside `running`, `suspended` and
  `retired`, even once every ordinary result is durable.
  - The checkpoint leaves that state only when a cleanup completes. The machine is then
    deleted and its reservation released, which point 1 of "Why source cleanup stays
    refused" covers.
  - `TestRebootAdmissionRefusesOrdinaryRecoveringMachine` drives real admission against a
    real suspended checkpoint carrying completed recovery and disposal rows. Admission is
    refused and nothing changes.
  - The CP-side release question (failed-copy budget released once by disposal versus the
    checkpoint reservation) therefore never reaches typed collection.
- **The peer is unaffected.** What this group adds is that a root holding such an owner can
  now be registered. Every other machine on the root can then be retired and collected.
  `TestRebootAdmissionBusySetClauses` pins per clause that ordinary authority never makes
  another machine busy.
- **Graph registration.** Every ordinary record is an owner-private node under
  `fleet/O/`, and R's alias route is a selected operation. Typed collection would therefore
  remove the whole history with the owner. `TestRebootCollectionRemovesOrdinaryResumeHistory`
  shows this at host level with the real retirement and collection executors:
  - registration of a root with a repaired and disposed ordinary history plus a peer;
  - retirement and typed collection of that owner;
  - all 9 ordinary records, the alias route and the owner directory are removed;
  - the peer still inventories byte for byte.

  The control plane refuses to admit this for the ordinary machine itself, as described
  above.

## Tests

Linux root, `reboot_inventory_ordinary_resume_linux_test.go`. The fixture is a real
checkpoint published by `checkpoint.Store` and claimed through the store, plus a complete
launched jail for R.

**Recovery records.** The terminal records are written in executor order by the executor's
own exact writer (`retirementWriteExactFrom`, `retirementEnsureDirectory`). The protected
source capture needs a signed qualification lane, which this root does not carry.

**Disposal.** The production disposal executor (`PrepareOrdinaryResumeDisposal` and
`ExecuteOrdinaryResumeDisposal`, plus `LookupOrdinaryResumeDisposal`) runs on the same boot.
It independently re-validates the terminal history:
- its metadata, fence and inventory;
- the plan pins;
- the preserved objects;
- executor and runtime absence.

The fixture's old boot is the current boot for this reason. The recovery executor's own
crash, repair and lookup matrix is covered by the existing `TestOrdinaryRecovery*` and
`TestOrdinaryRepair*` tests.

**Accepted states:**
- a terminal recovery with the failed copy retained;
- repair generations 1 and 3, with generation 2 issued and never delivered;
- disposal, initial;
- disposal through an interrupted execution (stopped after the quarantine rename) and a
  repair generation. The interrupted state itself is refused.

**Refused states:**
- a launched attempt without a terminal receipt;
- ordinary cleanup history;
- an ordinary terminal collection record.

**Tampered recovery (22 cases, each refused):**
- terminal receipt missing; fence missing or substituted;
- execution record missing or substituted;
- inventory missing or changed;
- the retained disk's or jail's mtime changed; memory content changed; the copy removed;
- ownership recorded as running; the resume acknowledged;
- route missing, or a restore manifest set;
- the recovery operation used as a route alias;
- a staging leftover; a foreign record; a wrong directory mode; an orphan disposal directory;
- cleanup history; a terminal collection record.

**Tampered repair history (6 cases):**
- the latest repair missing;
- a later repair after the terminal receipt;
- a later repair that reuses a session;
- a fabricated record for the undelivered generation;
- a first repair whose prior execution is wrong;
- a staging leftover.

**Tampered disposal (14 cases):**
- receipt missing; plan missing or changed;
- a fully self-consistent forged plan, receipt and execution chain that substitutes the disk
  or the executable;
- a preserved owner disk touched;
- an execution record missing; a generation gap; a staging leftover;
- the copy reappears; the quarantine is non-empty; the quarantine directory is missing;
- a wrong directory mode;
- the disposal operation used as a route alias.

**Mutation checks.** Each validation below was disabled in turn, and each made the named
test fail:

| Disabled validation | Failing test case |
|---|---|
| retained-copy object binding | `retained-disk-touched`, `retained-jail-changed` |
| latest execution produced the receipt | `latest-repair-missing`, `repair-after-terminal` |
| preserved objects | `preserved-object-touched` |
| ownership equality | `ownership-running` |
| disposal plan pins and objects | `forged-plan-substitutes-disk`, `forged-plan-substitutes-executable` |
| unique execution sessions | `repair-session-reused` |
| recovery operation alias | `recovery-operation-alias` |
| empty quarantine | `quarantine-not-empty` |

**PostgreSQL** (`reboot_ordinary_resume_integration_test.go`):
- `TestRebootAdmissionRefusesOrdinaryRecoveringMachine`
- `TestRebootRegistrationRefusesCleanedOrdinaryOwner`

## Validation

Go 1.27.3 linux/arm64 ran in a bounded container: 2.2 GiB memory, `/root` on a 1.6 GiB tmpfs
with `TMPDIR` under it, `CAP_DAC_READ_SEARCH`, and the build cache on a disk volume.
PostgreSQL 16.15 ran on tmpfs with `wal_level=minimal` and `max_wal_size=64MB`.

| Check | Result |
|---|---|
| gofmt; `go build` and `go vet` for linux and darwin, with and without `-tags integration` | Clean |
| Linux root hostruntime: `TestReboot*`, `TestRetainedRecoveryFleet*`, `TestOwnerLock*`, resume retirement, disposal and retry, all `Ordinary*` (the new inventory tests and the existing recovery, repair, disposal and cleanup executor tests), `RecoveryInventory*` | 128 top-level tests pass, also with `-race`. The only skips are 5 crash-child helpers that run solely as subprocesses |
| `go test ./...` as root, `TMPDIR=/tmp` | 92 packages pass. `internal/hostruntime` fails 96 environmental tests (arm64 VM: transition, cold and generation fixtures, and fixtures that need `TMPDIR` on the `/root` tmpfs). Base `01160a3d` fails the identical 96 |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|CheckpointResume\|Ordinary'` | 52 top-level tests pass, including the real 35-second drains (416 s) |
| PostgreSQL `-race`, `Reboot\|Retirement\|Collection` | 38 top-level tests pass |
| Mutation checks (8) | Each fails its named test |

## Remaining gaps

1. **Ordinary source cleanup** is refused at host level (see "Why source cleanup stays
   refused"). After CP acceptance, a root that still holds a cleaned owner's directory cannot
   be registered at all. That blocks reboot recovery for every peer on the root. Closing it
   needs two things together: a CP rule for deleted, fully released owners, and the
   host-side binding described above.
2. **The transition group**, version 2 collection and the version 2 `retired` phase stay
   refused, as in #413.
3. **The terminal fixture is not executor-produced.** It is executor-format but not
   executor-produced, for the reason given under Tests. The disposal executor's
   re-validation is the cross-check.
