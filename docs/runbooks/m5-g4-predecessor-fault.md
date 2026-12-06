# M5 G4: the claimed, never-launched predecessor — design note

Status: **option D chosen (19 November); fault pair committed; G4b host side done (review of #483); G4b CP side done (G4b CP PR); clear condition fixed after W3b (F.3 clear gate, 21 November).** This is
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
| `fleet_capacity` (pre-claim) | `fleet_checkpoint.go:211-225` → `qualificationResourceCapacity` (`qualification_lane.go:131-155`) → `fleetHostResourceCapacity` (`fleet_linux.go:33-38`) | `Bavail × Bsize ≥ (D + R + 768)` MiB. `statfs` is called on the **workspace**. `D` is every fleet reservation, and includes this attempt's own `memory_mib + disk_mib + 64` (`fleet_checkpoint.go:218`) and the source checkpoint's equal share (`fleet.go:361`). `R` is the qualification reserve. Refusal: `ErrBusy`. |
| `manager_claim`, `manager_intent` | `persistent_checkpoint_manager.go:352-363` | none (small records) |
| `checkpointSpace(p, false)` (post-claim) | `checkpoint_backend_linux.go:107-121`, called at `:380` | `Bavail ≥ (memory_mib + disk_mib + 64) MiB / Bsize + 1`. `statfs` is called on the **fleet owner directory** `<workspace>/fleet/<owner>` (`fleet.go:215`). |

The two checks read the same filesystem. Between them the helper writes only a
few KiB (the fleet alias, the ownership claim and the intent). The first check
asks for at least 768 MiB more than the second. So at any fill level where
`fleet_capacity` passes, `checkpointSpace` also passes. At any fill level where
`checkpointSpace` would refuse, `fleet_capacity` has already refused, before the
claim. On lab02 the gap is larger still: D contains the source checkpoint and
the attempt (≥ 2 × 3648 MiB for the minimal 512/3072 shape chosen in M5-H3;
2 × 8256 MiB for the 2048/6144 desktop shape), plus R.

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
- `TestG4FleetResumeUnderOwnerQuotaIsClaimedNeverLaunched` (G4b, host side)
  drives the real `PersistentFleet.Resume` under that quota; see
  [G4b](#g4b-host-side-and-cp-side-done).

Run, in a disposable `golang:1.27.3` container from `git ls-files` (privileged,
for loop devices; `xfsprogs` installed in the container):

```bash
truncate -s 1200M plain.img; truncate -s 4G pq.img; mkfs.xfs -q plain.img; mkfs.xfs -q pq.img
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
| Refuses unless | no record for `CHECKPOINT` and no other uncleared record; the smoke profile's workspace is `WS`; `MNT`, the parent of `WS`, is the mount point of an `rw,prjquota` XFS on a loop device backed by `IMAGE`, and `WS` is a root 0700 directory on it, not its own mount; `WS/fleet/OWNER` is root 0700 on that mount, alone holds the checkpoint's ownership record, its manifest names `OWNER` and gives the shape, and the record is version 1 `source_exited` revision 1 without resume; `MNT`, `WS`, the directory, `checkpoint-artifacts` and `persistent-checkpoints` are project 0 without `PROJINHERIT`; project 46104 has no row in the quota report; `WS` has at least `2 × need + 768` MiB available | the set record for `CHECKPOINT` exists and names `OWNER`, the directory and project 46104; the same mount checks; the directory is the recorded inode (inode number and birth time, not the device number, which can change when the image is attached to another loop device after a reboot); with `MODE=apply`, the record is not already marked cleared |
| Apply | records the directory's `fsxattr.xflags`/`fsxattr.projid` lines, full `xfs_io stat`, inode and sorted direct children; then `xfs_io chproj 46104` + `chattr +P` on the directory and `xfs_quota limit -p bhard=<need/2>m 46104`; then checks `checkpointSpace`'s predicate fails on the directory and the fleet floor still holds on `WS`, and writes `set.done` | removes the limit (`bsoft=0 bhard=0`), restores the recorded flag and project ID (each idempotent), then requires: fsxattr lines byte-identical to the record, the same direct children, no row for 46104 in `report -p -b -i` (no block or inode left with the project anywhere), and `statfs` on the directory reporting the whole filesystem again; only then writes `cleared`. Otherwise prints each difference and exits 1; it can be resent until it succeeds |
| Verify | every check above, prints the plan, writes nothing | prints the same comparison and `fault_quota_state=clear` or `set_or_partial`, writes nothing |

`need` is `memory_mib + disk_mib + 64` from the checkpoint's own manifest, the
exact quantity `checkpointSpace` uses; the limit is `need / 2` MiB, so the
directory's `Bavail` (limit minus project usage, which is zero because nothing
under it is tagged) is far below `need / Bsize + 1`. For the minimal shape
(M5-H3) that is a 1824 MiB limit against a 3648 MiB need (desktop: 4128 MiB
against 8256 MiB).

Fixed values: `MNT=/var/lib/agents-cloud/m5-desktop-runtime` (the mount point),
`WS=$MNT/workspace`,
`IMAGE=/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` (on lab02's data XFS since
the 20 November M5-H11 decision; it was `/opt/agents-cloud-lab/m5-workspace-fs/workspace.xfs`),
`STATE=/opt/agents-cloud-lab/m5-g4-fault` (root 0700, one subdirectory per
checkpoint), project `46104`.

## Interruption and crash states

Every state between the two payloads is on disk and is either undone by
`fault-quota-clear.sh MODE=apply` or leaves the filesystem unchanged:

| Interrupted at | Filesystem | Recovery |
| --- | --- | --- |
| set, before `set.started` (record files being written) | unchanged: the project ID, flag and limit are written only after `set.started` | if `record`, `owner.fsxattr` and `owner.children` exist, clear restores nothing and records `cleared`; otherwise clear refuses ("lacks …"), and the partial record directory is removed by a reviewed step (set refuses every later checkpoint while it is uncleared) |
| set, after `set.started` (`chproj`, `chattr +P` or the limit partly done) | owner directory possibly tagged, limit possibly set | clear: each restore step is idempotent, and a missing limit has no report row |
| helper restart or crash while the fault holds | unchanged by the payloads; a new direct child created by the helper would be tagged | clear reports it (`owner_child_added=…`, `project_46104=present`) and exits 1 until it is gone; stop and report |
| lab02 reboot while the fault holds (the runbook forbids it; listed for completeness) | project ID, flag and limit persist in the image | clear binds the directory by inode number and birth time, so a re-attach on another loop minor still clears. If the image comes back mounted without `prjquota`, clear refuses; the limit is then inert (`statfs` ignores it) and r4 removes it with the filesystem |
| clear, before `cleared` | partly restored | resend clear; it refuses only once `cleared` exists |
| between the resume's admission and the helper's claim (W3b: about 7 s) | set; checkpoint still `source_exited` revision 1 | **never clear here**: a claim after the clear passes `checkpointSpace` and launches (W3b). Keep polling the [F.3 clear gate](#when-to-clear-the-f3-clear-gate) |
| claimed, the claiming call still in flight | set; ownership revision 2 `resume_claimed`, no failure event yet | keep the fault: the call has not reached, or not finished, `checkpointSpace` |
| claimed and refused (`checkpoint_resume_failure` at `backend_start`/`recovery_required`) | set; no copy, prepared or launched record | the gate is open: clear. No later call can launch (below), so the clear may come at any later time |
| F.3 gate timeout | set | keep it and escalate ([stop table](m5-lab02-installed-transition.md#settlement-and-stop-table), "F.3 gate timeout"). Holding it is harmless: W3b held it 43 minutes across three accepted renewals |
| the attempt launched (the fault missed) | set or cleared; the product may add a direct child such as `checkpoint-network/` after the clear | clear at once if still set. A later `MODE=verify` printing `owner_child_added=checkpoint-network` and `set_or_partial` after a launch is the resume's own record, not a fault residue; r4 reads only the record files and the quota report |

Nothing outside `<workspace>/fleet/<OWNER>` and the quota record of project
46104 is changed at any point. The helper's other paths on the same filesystem
(the fleet directory, the qualification lane in `<workspace>/qualification`, the
installer `data_dir` files at the mount root, other machines' directories) are
project 0 without `PROJINHERIT`, so `statfs` and allocation there are unaffected.

## When to clear: the F.3 clear gate

The payload pair says nothing about *when* the clear may run. W3b (21 November,
[report](../reports/m5-lab02-w3b-2026-11-21.md)) cleared at once after
`vmctl user resume`, which returns at the CP's admission. The helper claimed
about 7 s later, after the clear, and its post-claim `checkpointSpace` saw the
whole filesystem, so the resume launched. The G4b host test drives
`PersistentFleet.Resume` synchronously, so there the refusal always came before
the clear; on the installed path the node fetches the resume and calls the
helper asynchronously.

The clear condition, derived from the code (full table and bounds in the
runbook, [F.3 clear gate](m5-lab02-installed-transition.md#f3-clear-gate)):

1. **The helper's refusal of the claiming call: authoritative.** The helper's
   resume handler logs one `checkpoint_resume_failure` event after
   `manager.Resume` returned (`internal/localhelper/runtime_checkpoint.go:235-233`),
   after the fleet released the owner's activity (`fleet_checkpoint.go:249-250`).
   Stage `backend_start` with class `recovery_required` is the refusal inside
   `startCheckpointPersistentSession`, whose `checkpointSpace` runs before the
   store verification and the copy (`checkpoint_backend_linux.go:380`).
   The stage, not the check: an integrity or compatibility refusal inside the
   same function also ends at `backend_start`/`recovery_required` before any
   copy, and is equally safe to clear after (runbook, *The refusal*).
   `observe-runtime.sh` with `OPERATION` prints these events (`===RESUME-EVENTS`).
2. **The claim, never launched**: `observe-ownership.sh` shows revision 2
   `resume_claimed` with this resume, no runtime and no exit, the resume
   intent, and no `persistent-disks/<op>` or `persistent-ownership/<op>.*`;
   `observe-runtime.sh`, read after the event, shows no VMM, jailer, KVM holder
   or runtime-UID process and `prepared=0 launched=0`.
3. **CP consistency only**: checkpoint `resuming`, no resume receipt, no
   refusal observation. The CP cannot distinguish an in-flight call from a
   refused one, and a `refusal_probe` on the row is not refusal evidence: in
   W3b one was issued at 16:24:45.716Z during the call that went on to launch
   (the helper answered it `ErrBusy`). The node's `helper_call … outcome=failure`
   line corroborates only.

**No late launch.** After the event, no call for this checkpoint can reach
`checkpointSpace` again: resumes on one owner are serialized
(`fleet_checkpoint.go:185`, and the manager's mutex), and every later call finds
the claim not fresh (`internal/checkpoint/ownership.go:280-288`) and stops at
`manager_claim` with `ErrRecoveryRequired`
(`persistent_checkpoint_manager.go:357-363`); another operation gets
`ErrConflict`. Nothing launches a `resume_claimed` record without an explicit
operator command. **Redelivery** while the fault is set (the CP re-signs, the
node retries about every 2 s) adds only `manager_claim` events and refusal
probes the helper cannot answer for a claimed record
(`checkpoint_abort_manager.go:48`).

**Timeout.** Rounds 10 s apart for 180 s after the resume returns (the node's
pass is bounded by 100 s and the helper call by the 30 s resume grant), then a
15-minute watch at 60 s. On timeout the fault is **kept**: clearing before the
claim's refusal is the W3b failure, and holding it is harmless.

## Filesystem contract for G3

The M5 install tool (G3) must create, before the node's first qualification and
journaled for r4 (G10):

- a fully allocated image (`fallocate`, never sparse, so the lab filesystem
  cannot overcommit lab02's shared filesystem; that holds inside lab02, while
  the parent's sparse `data.raw` allocates as lab02 writes, see the
  [M5 runbook](m5-lab02-installed-transition.md#g3-lab02-fit)) at exactly
  `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`, on lab02's existing
  data XFS (M5-H11, 20 November: no new host disk), sized by G3's arithmetic;
- `mkfs.xfs` with its defaults (reflink on: the helper's storage probe needs it);
- a loop device on it, mounted **`rw,prjquota`** (enforced project quota; not
  `pqnoenforce`, which `statfs` ignores) at exactly the installer `data_dir`
  `MNT=/var/lib/agents-cloud/m5-desktop-runtime`;
- the workspace `/var/lib/agents-cloud/m5-desktop-runtime/workspace` a root 0700
  directory on that filesystem, **not** a mount point of its own, named as
  `workspace` in the smoke profile. The helper's `ValidateRuntimeWorkspace`
  refuses a workspace that is the `data_dir` or on another mount than it, and
  the `FICLONE` copies need one filesystem (G3, PR #489);
- no project ID, `PROJINHERIT` flag or quota limit of its own, on the mount root
  or the workspace.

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
  binding. The review of #483 added 6 more, all killed: the device-free inode
  binding in set and in clear (a loop re-attach on another minor must still
  clear), and the "workspace is a directory on the parent mount", "owner on that
  mount" and "mount root untagged" checks in set and the mount checks in clear.
  The RealXFS class mounts the image at the workspace's parent, as G3 does.

## G4b: host side and CP side done

**Done (review of #483).** `TestG4FleetResumeUnderOwnerQuotaIsClaimedNeverLaunched`
(Linux, root, `AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT` on a `prjquota` XFS of at least
4 GiB). It lays out the installed fleet as G3 does: the workspace is a directory
on the mount, and `fleet/<owner>` holds a suspended source checkpoint with
sparse payloads and their real digests. It then runs the product
`PersistentFleet.Resume` (`fleet_capacity`, alias, manager claim and intent,
backend admission). Only the host compatibility observer is passed in, through
the new unexported `PersistentFleet.resume`/`PersistentManager.resume` seam,
because the test host has no KVM-capable x86 CPU identity. The public `Resume`
entry points pass `CurrentCheckpointCompatibility` as before. The test shows:

- **Control**, the same fixture without the quota: the resume passes
  `checkpointSpace` and creates `persistent-disks/<operation>` (the copy has
  begun). It then fails later, at `runtime_cgroup`, before any spawn.
- **Under the quota**: the failure is at stage `backend_start` with
  `ErrRecoveryRequired`, after the compatibility observer has been called twice.
  The second call is the backend's, immediately before `checkpointSpace`.
- **The state left**: ownership `resume_claimed` revision 2 with this resume and
  no runtime; the resume intent equal to the command; `retirementAbsent` holds
  (no prepared, launched, resumed, exit or abort record); no
  `persistent-disks/<operation>`; the owner directory's children unchanged; the
  fleet alias for the attempt in `<workspace>/fleet` (outside the owner
  directory). The project has 1 inode (the owner directory) and 0 blocks.
- **After clearing**: the owner directory's `xfs_io stat` is byte-identical and
  the project has no row in the quota report.
- **Retirement**: never-launched retirement (v1 policy, test audit) prepares and
  completes on that attempt and fences it. This is the F.4 host path on the
  exact state F.3 leaves.
- Mutation: setting only the project ID, without `PROJINHERIT`, makes the
  faulted resume reach the copy, and the test fails.

**CP side done (G4b CP PR).** `internal/machines/g4_predecessor_cp_integration_test.go`
(PostgreSQL integration, `-tags integration`):

- `TestG4ClaimedNeverLaunchedResumeCPStateThroughTransitionAdmission`. After
  the helper's `backend_start` failure the node's failure path
  (`nodeclient/checkpoint_refusal_probe.go`) gets a refusal probe from the CP;
  the helper cannot answer it for the claimed record
  (`checkpoint_abort_manager.go:48`), and a refusal at revision 2 is refused by
  the CP (`ErrInvalid`). So the F.3 state is exactly: desired `running`,
  observed `resuming` (not `resume_refused`, which only a pre-claim refusal
  reaches), checkpoint `resuming` with the command, a probe and no observation,
  the resume unsettled, compute and the three-copy disk hold held, and the
  resume redelivered and re-signed until F.4. Abort is refused (it needs an observation).
  Retirement admission is refused for each perturbed field. F.4: the CP issues
  the same version 1 command under a v1 or v2 helper policy, binding the helper
  and provenance digests verbatim; it is delivered as `resume_retiring` with the
  same hash, fences the attempt, and its receipt settles the machine to
  `suspended`/`suspended` with ownership version 2 revision 3 and one retired
  attempt. F.5: the disposal (`checkpoint_initial`) releases one copy budget.
  Then transition preparation, acceptance and admission succeed on the same
  checkpoint, and the admitted command succeeds that retirement.
- `TestG4PredecessorLiveDisposalBlocksTransitionPreparation` and
  `TestG4AdmittedUnexecutedDisposalDoesNotBlockPreparation`: preparation is
  refused while a disposal execution's window is live, not while a disposal is
  merely admitted; after the target generation the helper-A disposal cannot be
  prepared any more, so F.5 completes before H.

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
