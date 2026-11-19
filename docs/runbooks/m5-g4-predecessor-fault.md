# M5 G4: the claimed, never-launched predecessor — design note

Status: **option D chosen (19 November); fault pair committed; G4b open.** This is
the design note for gap **G4** of the [M5 installed transition runbook](m5-lab02-installed-transition.md#gap-list-prerequisite-prs-in-order).
The original plan filled the lab-owned workspace filesystem so that the helper's
free-space check would refuse the resume after the claim. **That cannot work on
the installed helper**: a filler of any size is refused *before* the claim (the
kind of refusal `prelaunch_refusal_fixture.py` already produces, which retirement
cannot use). The user chose option D below, a temporary XFS project quota on
exactly the machine's fleet directory, and M5-H4 was amended to approve it.
This PR commits the proof, the payload pair
`scripts/lab/m5_lab02/fault-quota-set.sh` / `fault-quota-clear.sh`, their tests,
and the [filesystem contract](#filesystem-contract-for-g3) G3 must create.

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
| **D** | **XFS project quota on the fleet owner directory** `<workspace>/fleet/<owner>` | **yes** | **yes**: it changes the owner directory's fsxattr (project ID, `PROJINHERIT`) | **chosen** (amended M5-H4) |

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

What D costs, and how the payloads bound it:

1. It changes product inode metadata (project ID, `PROJINHERIT`) on exactly one
   directory for the length of F.3. The amended **M5-H4** names that directory
   and the two attributes.
2. The lab filesystem must be mounted with `prjquota` **at install** (G3): XFS
   cannot enable quota accounting on a remount.
3. A new *direct* child of the machine directory created while the quota holds
   would inherit the project ID. The helper creates none before
   `checkpointSpace` (it creates `persistent-disks/<operation>` only in the copy
   that follows, `checkpoint_backend_linux.go:457`); the clear payload detects one
   (changed child set, project still in the quota report) and does not report
   success.

## The payload pair

Both run once per send through the UUID-pinned QGA runner, like every lab02
payload: prepended `CHECKPOINT`, `OWNER` (the manifest's
`source.disk_owner_operation_id`, which is the fleet directory name,
`fleet_checkpoint.go:55`) and `MODE=apply|verify`, each validated by a fixed
pattern before anything else; root, hostname and SMBIOS UUID checked next.

| | `fault-quota-set.sh` | `fault-quota-clear.sh` |
| --- | --- | --- |
| Refuses unless | no record for `CHECKPOINT` and no other uncleared record; the smoke profile's workspace is `WS`; `WS` is the mount point of an `rw,prjquota` XFS on a loop device backed by `IMAGE`; `WS/fleet/OWNER` is root 0700 on that mount, alone holds the checkpoint's ownership record, its manifest names `OWNER` and gives the shape, and the record is version 1 `source_exited` revision 1 without resume; `WS`, the directory, `checkpoint-artifacts` and `persistent-checkpoints` are project 0 without `PROJINHERIT`; project 46104 has no row in the quota report; `WS` has at least `2 × need + 768` MiB available | the set record for `CHECKPOINT` exists and names `OWNER`, the directory and project 46104; the same mount checks; the directory is the recorded inode (`dev:ino`); with `MODE=apply`, the record is not already marked cleared |
| Apply | records the directory's `fsxattr.xflags`/`fsxattr.projid` lines, full `xfs_io stat`, inode and sorted direct children; then `xfs_io chproj 46104` + `chattr +P` on the directory and `xfs_quota limit -p bhard=<need/2>m 46104`; then checks `checkpointSpace`'s predicate fails on the directory and the fleet floor still holds on `WS`, and writes `set.done` | removes the limit (`bsoft=0 bhard=0`), restores the recorded flag and project ID (each idempotent), then requires: fsxattr lines byte-identical to the record, the same direct children, no row for 46104 in `report -p -b -i` (no block or inode left with the project anywhere), and `statfs` on the directory reporting the whole filesystem again; only then writes `cleared`. Otherwise prints each difference and exits 1; it can be resent until it succeeds |
| Verify | every check above, prints the plan, writes nothing | prints the same comparison and `fault_quota_state=clear` or `set_or_partial`, writes nothing |

`need` is `memory_mib + disk_mib + 64` from the checkpoint's own manifest, the
exact quantity `checkpointSpace` uses; the limit is `need / 2` MiB, so the
directory's `Bavail` (limit minus project usage, which is zero because nothing
under it is tagged) is far below `need / Bsize + 1`. For the desktop shape that
is a 4128 MiB limit against an 8256 MiB need.

Fixed values: `WS=/var/lib/agents-cloud/m5-desktop-runtime/workspace`,
`IMAGE=/opt/agents-cloud-lab/m5-workspace-fs/workspace.xfs`,
`STATE=/opt/agents-cloud-lab/m5-g4-fault` (root 0700, one subdirectory per
checkpoint), project `46104`.

## Filesystem contract for G3

The M5 install tool (G3) must create, before the node's first qualification and
journaled for r4 (G10):

- a fully allocated image (`fallocate`, never sparse, so the lab filesystem
  cannot overcommit lab02's shared filesystem) at exactly
  `/opt/agents-cloud-lab/m5-workspace-fs/workspace.xfs`, sized by G3's
  arithmetic;
- `mkfs.xfs` with its defaults (reflink on: the helper's storage probe needs it);
- a loop device on it, mounted **`rw,prjquota`** (enforced project quota; not
  `pqnoenforce`, which `statfs` ignores) at exactly the workspace
  `/var/lib/agents-cloud/m5-desktop-runtime/workspace`, root 0700, named as
  `workspace` in the smoke profile;
- no project ID, `PROJINHERIT` flag or quota limit of its own.

r4 removes the project's quota record with the filesystem (unmount, detach,
remove).

## Tests

- `scripts/lab/test_m5_lab02_fault.py` (`/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_fault.py`):
  value validation, host checks, constants, the cited helper threshold source
  lines, and pin rows; then both payloads on a relocated lab02 root with fakes
  that simulate one XFS with project quota (`statfs` on a `PROJINHERIT`
  directory with a limit reports the limit): every set and clear refusal leaves no
  mutation; apply and verify; rerun refusal; an interrupted set cleared; residue
  (a new tagged direct child, a removed child) reported until it is gone.
- The class `RealXFS` in the same file runs both payloads, unchanged except for
  the relocated paths, against a real loop XFS mounted `prjquota` (Linux, root,
  xfsprogs, `AGENTS_CLOUD_G4_REAL_XFS=1`): set, the predicates through
  `os.statvfs`, an ownership rename and intent larger than the limit written
  untagged, clear with byte-identical fsxattr, rerun refusals; and a new direct
  child reported as residue until removed.
- The Go tests above.
- Mutation check on the payloads: 11 of 11 weakened checks fail the fake suite.
  The 11 were: the `prjquota`, backing-file, fleet-floor, project-in-use and
  source_exited checks in set; a doubled limit; and in clear, the residue row,
  the project-ID restore, the child set, the cleared-rerun refusal and the inode
  binding.

## Still open (G4b)

A Linux root test that drives `PersistentFleet.Resume` under the quota to
`resume_claimed` with the intent and no copy, prepared or launched record (it
needs a synthetic suspended fleet checkpoint and `CurrentCheckpointCompatibility`
without KVM); the CP state that follows; v2 retirement admission and delivery
accepting it; and CP integration from that attempt through retirement, disposal
and transition preparation, as the runbook's G4 row lists.

## Qualification renewal collision

The review of #480 found that the node renews its qualification about every
14 minutes (`internal/nodeclient/qualification.go:265`). With a filler (A), a
renewal would have shared the workspace filesystem through the lane's capacity
check and smoke run, could fail, cost the node its Ready state, and then the CP
would refuse F.3 before the helper is asked. Under D the lane, in
`<workspace>/qualification` (`qualification_lane.go:58`), does not see the
quota. F.2 still starts right after a renewal is accepted
(`observe-qualification.sh`: newest acceptance at most 2 minutes old, no
challenge pending), because F.3 needs a Ready node and a renewal racing the
window would make E.4/F.4's provenance selection ambiguous.
