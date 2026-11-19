# M5 G4: the claimed, never-launched predecessor — design note

Status: **blocked; a human decision is needed.** This is the design note for gap
**G4** of the [M5 installed transition runbook](m5-lab02-installed-transition.md#gap-list-prerequisite-prs-in-order).
The planned fault fills the lab-owned workspace filesystem so that the helper's
free-space check refuses the resume after the claim. **That cannot work on the
installed helper.** A filler of any size is refused *before* the claim. The
refusal would leave a pre-claim refusal, the same kind `prelaunch_refusal_fixture.py`
already produces, and retirement cannot use it. For that reason this PR commits
no `fault-fill.sh`/`fault-clear.sh`. It commits the proof and the one
deterministic alternative found, and asks which way to go.

No lab access was used. Nothing was sent to lab02.

## Why a filler is refused before the claim

The installed helper runs with `RuntimeCapacity`, so it serves a `PersistentFleet`,
not a bare `PersistentManager` (`internal/localhelper/server.go:92`). The
transition path also needs the fleet (`checkpoint_transition_launch_linux.go:105`).
`PersistentFleet.Resume` (`internal/hostruntime/fleet_checkpoint.go`) runs these
stages in order:

| Stage | Where | Free-space requirement on the workspace filesystem |
| --- | --- | --- |
| `fleet_capacity` (pre-claim) | `fleet_checkpoint.go:206-219` → `qualificationResourceCapacity` (`qualification_lane.go:131-155`) → `fleetHostResourceCapacity` (`fleet_linux.go:33-38`) | `Bavail × Bsize ≥ (D + R + 768)` MiB. `statfs` is called on the **workspace**. `D` is every fleet reservation, and includes this attempt's own `memory_mib + disk_mib + 64` (`fleet_checkpoint.go:213`) and the source checkpoint's equal share (`fleet.go:353`). `R` is the qualification reserve. Refusal: `ErrBusy`. |
| `manager_claim`, `manager_intent` | `persistent_checkpoint_manager.go:346-355` | none (small records) |
| `checkpointSpace(p, false)` (post-claim) | `checkpoint_backend_linux.go:107-121`, called at `:380` | `Bavail ≥ (memory_mib + disk_mib + 64) MiB / Bsize + 1`. `statfs` is called on the **fleet owner directory** `<workspace>/fleet/<owner>` (`fleet.go:207`). |

The two checks read the same filesystem. Between them the helper writes only a
few KiB (the fleet alias, the ownership claim and the intent). The first check
asks for at least 768 MiB more than the second. So at any fill level where
`fleet_capacity` passes, `checkpointSpace` also passes. At any fill level where
`checkpointSpace` would refuse, `fleet_capacity` has already refused, before the
claim. On lab02 the gap is larger still: D contains the source checkpoint and
the attempt (≥ 2 × 8256 MiB for the 2048/6144 desktop shape), plus R.

The runbook's F.2 ("leave `Bavail` below the resume's requirement and above a
fixed floor") therefore gives `fleet_capacity` → `ErrBusy`. That means no claim,
no intent and a CP-side failed resume. The checkpoint stays `source_exited`.
That outcome is harmless, but it is not the predecessor.

### Proof

`internal/hostruntime/predecessor_space_fault_linux_test.go`, Linux, root, on a
real XFS. Without the environment variables the tests are skipped.

- `TestG4WorkspaceFillerIsRefusedBeforeTheClaim` lays out workspace, fleet owner
  directory and a lab-owned sibling directory on one XFS. It fills the sibling
  with a fully allocated (`fallocate`) filler to 129 free-space levels, from
  0 up to `need + 832 MiB`, with block-exact points at both thresholds. At each
  level it runs the real `fleetHostResourceCapacity` and `checkpointSpace`. To
  favour the filler, it uses the weakest possible fleet request: only the
  attempt's own reservation, no source checkpoint, no reserve. Result:
  `checkpointSpace` refused at 21–22 levels (the count shifts by one between runs because of the filler's `ENOSPC` back-off), and `fleet_capacity` had already
  refused at every one of them. `fleet_capacity` passed at 11 levels, and
  `checkpointSpace` passed at all 11.
  - Mutation check: lowering the fleet threshold in `fleet_linux.go` from
    `diskMiB+768` to `diskMiB-100` makes the test fail. It reports
    "Bavail 50331648 bytes: fleet_capacity passes and checkpointSpace refuses".
- `TestG4OwnerProjectQuotaSeparatesTheTwoChecks` covers the alternative below.

Run, in a disposable `golang:1.27.3` container from `git ls-files` (privileged,
for loop devices; `xfsprogs` installed in the container):

```bash
truncate -s 1200M plain.img pq.img; mkfs.xfs -q plain.img; mkfs.xfs -q pq.img
mount -o loop plain.img /mnt/plain; mount -o loop,prjquota pq.img /mnt/pq
go vet ./internal/hostruntime
AGENTS_CLOUD_G4_XFS_ROOT=/mnt/plain AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT=/mnt/pq \
  go test ./internal/hostruntime -run '^TestG4' -count=1 -v
```

## Options

| | Fault | Deterministic | Touches a product path | Verdict |
| --- | --- | --- | --- | --- |
| A | Filler on the lab-owned filesystem, placed before F.3 (the plan) | — | no | **impossible** (above) |
| B | Filler placed *after* the claim, by a watcher that sees the intent appear and `fallocate`s before `checkpointSpace` | no. The window is one `CurrentCheckpointCompatibility` call, which runs `firecracker --version` and `jailer --version` (`checkpoint_backend_linux.go:27-70`): tens of ms. Landing late lets the full memory copy hit `ENOSPC` after the copy directory exists (`:457-518`). Landing later still lets the resume launch | no, but it watches product journals | reject |
| C | Kill the helper after the claim, during artifact hashing | timing, seconds | yes (kills the product process); the recovery path is different | reject |
| **D** | **XFS project quota on the fleet owner directory** `<workspace>/fleet/<owner>` | **yes** | **yes**: it changes the owner directory's fsxattr (project ID, `PROJINHERIT`) | the only candidate; needs a decision |

### Option D in detail

XFS answers `statfs` on an inode with `PROJINHERIT` from that project's quota,
when project quota is enforced. `checkpointSpace` calls `statfs` on the owner
directory. `fleet_capacity` calls it on the workspace. A project quota on the
owner directory therefore lowers only the post-claim check.
`TestG4OwnerProjectQuotaSeparatesTheTwoChecks` shows, on a `prjquota` XFS:

- With a limit of half the resume's need, `fleet_capacity` passes and
  `checkpointSpace` refuses.
- After the source suspend, `persistent-checkpoints/` and `checkpoint-artifacts/`
  already exist under the owner directory (`persistent_checkpoint_manager.go:15`).
  The claim and the intent are written inside them. XFS inherits a project ID
  only from the immediate parent, so those records stay project 0 and the limit
  does not apply to them. The test writes a record larger than the limit there.
  Only a *new direct child* of the owner directory would be tagged.
- After clearing (limit 0, `chattr -P`, `chproj 0`), `checkpointSpace` passes
  again. The owner directory's `xfs_io stat` output (flags, project ID) is
  byte-identical to before.
- The qualification lane works in `<workspace>/qualification`
  (`qualification_lane.go:58`), outside the owner directory. So a renewal during
  the fault sees no limit, unlike with the filler (see below).

What D costs:

1. It changes product inode metadata on one directory for the length of F.3.
   This breaks the "never on a product path" rule G4 was given, so it needs an
   amended **M5-H4** that names the directory and the two attributes.
2. The lab filesystem must be mounted with `prjquota` **at install** (G3). XFS
   cannot enable quota accounting on a remount.
3. The payload pair would refuse unless all of the following hold:
   - the owner directory is the one bound to `CHECKPOINT`'s ownership record,
     and its fsxattr is project 0 with no `PROJINHERIT`;
   - its direct children are exactly `{checkpoint-artifacts, persistent-checkpoints, …}`
     as recorded before;
   - the filesystem is the G4 mount.

   The clear payload would compare the recorded `xfs_io stat` and the direct
   children, and refuse to report success if either differs. The project ID and
   its quota record live on the lab-owned filesystem; G10 (r4) removes them along
   with the filesystem.
4. It must still be qualified on a real fleet: a Linux root test that drives
   `PersistentFleet.Resume` under the quota and shows `resume_claimed`, the
   intent, and no copy, prepared or launched record. Then the CP and retirement
   integration that the G4 row lists.

If D is rejected, a fresh claimed-never-launched predecessor has no lab-only
route. The options left are a reviewed product change, for example a typed test
hook, which is out of G4's scope, or dropping the fresh predecessor from the M5
proof.

## Qualification renewal collision

The review of #480 found that the node renews its qualification about every
14 minutes (`internal/nodeclient/qualification.go:265`). With a filler (A), a
renewal shares the workspace filesystem through the lane's capacity check and
its smoke run. It can fail, cost the node its Ready state, and then the CP
refuses F.3 before the helper is even asked. Under D, the lane does not see the
quota. F.2–F.3 should still start right after a renewal is accepted
(`observe-qualification.sh`: newest acceptance at most 2 minutes old, no
challenge pending). F.3 needs a Ready node, and the retirement's provenance
selection (E.4/F.4) must not be made ambiguous by a renewal racing the window.

## Decision needed

1. Accept **D** (amend M5-H4, G3 mounts with `prjquota`, the G4 payload pair is
   built against the owner directory as above). Or
2. Choose a product-side route, or drop the fresh predecessor from M5.

Until then G3 should still mount its lab filesystem with `prjquota`, which costs
nothing if D is not chosen, and the runbook's F.2–F.3 must not be run.
