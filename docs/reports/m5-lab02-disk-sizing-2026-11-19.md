# M5 lab02 disk sizing and read-only disk survey (19 November 2026)

Status: **source analysis and a committed, unsent payload.** Nothing was run
on lab02, the parent host or the Mac for this report, and nothing was deleted
or changed anywhere. Part A is complete. Part B is a read-only QGA payload
(`scripts/lab/m5_lab02/disk-survey.sh`) and the way to read its output. It
was reviewed and merged in #491 (merge commit `dc2d2808`) and is pinned:

- payload SHA-256 `2841e365f946753bd7963d3be109bb0333ad3b383e46a93aa3fc26edd44db179`;
- tests SHA-256 `654ae5079329da69625ba42fef63b2be9ca2a6917003cd0abe7c5cf3c0aee4d5`.

The coordinator may send it. Check the SHA-256 of the bytes sent against the
pin first.

Question: "check what uses the disk that much, why we do not have [space]".
Context: the M5 transition runbook's G3 install tool
([runbook, G3](../runbooks/m5-lab02-installed-transition.md#g3-the-m5-install-tool),
merged in #489) needs a 160,768 MiB (157 GiB) fully allocated XFS image plus
16 GiB free beside it. lab02 cannot provide that
([runbook, lab02 fit](../runbooks/m5-lab02-installed-transition.md#g3-lab02-fit)).

## Summary

> **Outcome (20 November).** M5-H3 = minimal (#494: 1 / 512 + 512 / 3072 / 512,
> image 65,536 MiB). M5-H11 = **no new host disk**: the image lives on lab02's
> existing data XFS at `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`,
> with G3's 16 GiB floor kept (81,920 MiB needed, 89,058 MiB free per the #495
> survey). The dedicated parent-disk layout discussed below is **not used**
> ([runbook](../runbooks/m5-lab02-installed-transition.md#g3-lab02-fit), PR #496).

- **lab02 is not full. The requirement is large.** lab02 has two disks:
  - the root ext4 `vda1`: 24,694,996,480 bytes (23,551 MiB), which holds `/opt`
    ([initial guest](evidence/fresh-m0-lab-02/initial-guest.txt));
  - the data XFS `vdb`: 96 GiB, mounted at `/var/lib/agents-cloud` with
    `prjquota` and `reflink=1`
    ([data filesystem](evidence/fresh-m0-lab-02/data-filesystem.txt)). On
    19 November it had 93,848,728 KiB (91,649 MiB) free, so about 6.6 GiB was in
    use.

  G3 asks for 177,152 MiB (173 GiB): the image plus the floor. No amount of
  cleanup on lab02 frees that much, because both disks together are 119 GiB.
- **Where the requirement comes from.** For one machine of shape
  (memory `m`, disk `d`, snapshot `s`), with root and data images totalling
  `I`, G3 needs `4·M + 12·c + 1792 + I` MiB usable, where:
  - `M = d + s` is the machine disk budget;
  - `c = m + d + 64` is the capture/copy unit.

  The desktop shape gives `c` = 8,256 and `M` = 12,288, so the need is
  155,136 MiB. The image is that figure plus 3 % XFS overhead, rounded up to a
  whole GiB: 160,768 MiB. Two factors drive the size:
  1. **The desktop shape.** Each of the 12 copy units carries 2 GiB of memory
     and 6 GiB of disk.
  2. **A deliberate double count.** The helper's free-space check counts every
     reservation on top of whatever those reservations already occupy on disk.
     G3 then assumes every reservation is physically full.
- **The parent probably cannot host M5-H11 as proposed.** The 16 November
  admission ([report](fresh-m0-lab-02-2026-11-16.md#acquisition-and-admission))
  saw these figures:
  - 286,690,455,552 bytes (267.0 GiB) free on the parent;
  - 35,825,557,504 bytes (33.4 GiB) of remaining sparse growth in lab01's disks;
  - 122 GiB budgeted for lab02's full disks and staging;
  - at least 100 GiB of parent reserve required.

  That leaves about 11.6 GiB above the reserve. A new 180 GiB fully allocated
  disk would break that rule unless parent free space has grown since. No
  pinned observer reports parent capacity today ([parent host](#parent-host)).
- **What fits without a product change.** A minimal Linux machine profile fits
  lab02's existing data XFS (detail in [the fit table](#what-fits-where)):
  - Workspace directly on the data XFS, with no image: needs 76,288 MiB free
    even at G3's fully conservative bound.
  - A fully allocated image on the data XFS: needs 88–90 GiB, so it only fits
    together with the K.2 reorder (whose resume step is **unconfirmed**, see
    [lever 3](#part-a-ways-to-reduce-it-without-weakening-the-proof)) or a
    smaller snapshot budget.

  The desktop shape fits no layout on lab02 at the conservative bound. It
  needs a parent-side disk.
- **The decision is the human's** (M5-H3 profile, M5-H11 layout). Part B's
  survey supplies the current free figures and the project-quota state those
  decisions need.

## Part A. Why 61,824 MiB and 160,768 MiB

### A.1 Units

| Symbol | Meaning | Desktop value (MiB) | Code |
| --- | --- | --- | --- |
| shape | `vcpus 2, memory_mib 2048, overhead_mib 512, disk_mib 6144, snapshot_mib 6144` | — | `scripts/lab/m5_lab02_install.py:159` (also `desktop_fixture.py:18`, `m3_lab02_install.py:110`) |
| `M` | machine disk budget = `disk_mib + snapshot_mib` | 12,288 | `internal/runtimeprofile/shape.go:41` (`DiskBudgetMiB`); CP machine admission `internal/machines/admission.go:134` |
| `c` | one capture or copy = `memory_mib + disk_mib + 64` | 8,256 | memory image is exactly `memory_mib` and root+data ≤ `disk_mib` (`internal/checkpoint/manifest.go:139`), state ≤ 64 MiB (`manifest.go:27`) |
| `R` | qualification reserve disk, which must equal the profile's `M` | 12,288 | `internal/hostruntime/qualification_lane.go:333` (`reserve.DiskMiB == p.RuntimeShape().DiskBudgetMiB()`) |
| `I` | root + data images copied onto the lab filesystem | 5,120 | 4 GiB + 1 GiB (`scripts/lab/build-desktop-rootfs.sh:379-380`; `m5_lab02_install.py:185`) |

### A.2 Control plane: 61,824 MiB node capacity and project quota

The CP books disk for the machine and for each checkpoint. It checks both the
node capacity and the project quota on every step below.

| Step | CP change | Held after (MiB) | Code |
| --- | --- | --- | --- |
| E.1 create | + `M` | 12,288 | `internal/machines/admission.go:134` |
| E.4 suspend | + 3`c`: capture, immutable store and private resume copy may coexist; reflink sharing is not counted as released | 37,056 | `internal/machines/checkpoint.go:166-168` |
| F.3 first resume (claimed, refused by the fault) | + 0 (`additionalDisk` only on a retry) | 37,056 | `internal/machines/checkpoint_resume.go:184-191` |
| F.5 resume disposal | 3`c` → 2`c` | 28,800 | `internal/machines/checkpoint_resume_disposal.go:57-64, 241` |
| I.4 transition admission | + `c` | 37,056 | `internal/machines/checkpoint_transition_admission.go:120-126` |
| **K.1 successor suspend** | + 3`c` | **61,824** = `M` + 6`c` | `checkpoint.go:159` |
| K.1 ordinary resume | + 0 | 61,824 | `checkpoint_resume.go:184` |

The peak is therefore `M + 6c` = 12,288 + 6 × 8,256 = **61,824**. The fleet
limit has to be the same figure, because the CP refuses a node capacity above
the helper's reported fleet limits
(`internal/machines/resource_capacity.go:51` →
`internal/hostruntime/resource_envelope.go:79-81`, `AllowsCapacity`). Without
F.5 before I.3, K.1 would need `M + 7c` = 70,080.

### A.3 Helper: the same peak, counted against real free space

The helper sums reservations in `PersistentFleet.resourceUsage`
(`internal/hostruntime/fleet.go:402-415`): retained machine budgets
(`fleet_resources.go:10-21`), the checkpoint graph, snapshots and exports. The
checkpoint graph (`internal/hostruntime/checkpoint_projection.go`) counts:

- 2`c` per suspend (`:378`);
- `c` per transition target copy until it is collected (`:412`);
- `c` per retired attempt that is not yet disposed (`:434`);
- `c` per resume owner (`:440`);
- `c` per unclaimed transition authorization (`:831`);
- minus whatever collection released (`:813`).

| Step | Helper change | Held/checked (MiB) | Code |
| --- | --- | --- | --- |
| create | + `M` | 12,288 | `fleet.go:464` |
| E.4 suspend | + 2`c` | 28,800 | `fleet_checkpoint.go:113-120` |
| F.3 resume claim | + `c` (checked before the claim) | 37,056 | `fleet_checkpoint.go:205-219` |
| F.4 retirement → F.5 disposal | `c` released | 28,800 | `checkpoint_projection.go:427-436` |
| I.5 transition launch | + `c` | 37,056 | `checkpoint_transition_launch_linux.go:240-251` |
| K.1 successor suspend | + 2`c` | 53,568 | `fleet_checkpoint.go:115` |
| K.1 ordinary resume | + `c` | **61,824** | `fleet_checkpoint.go:213` (refused today by G15, see below) |

Every one of these admissions calls `qualificationResourceCapacity`
(`qualification_lane.go:131-153`). That function adds the qualification
reserve `R` (`:146`). It then calls `fleetHostResourceCapacity`
(`internal/hostruntime/fleet_linux.go:15-41`), which refuses unless:

```
statfs(workspace).f_bavail × f_bsize  ≥  (Σ reservations + R + 768) MiB     (fleet_linux.go:37)
```

`f_bavail` is what is free **now**, after everything already written. The
right-hand side counts every reservation **in full**, including the bytes
those reservations already occupy. That double count is intentional: the check
cannot tell how much of a reservation is already materialized, and it fails
closed. The capture's own check, `checkpointSpace` (2`c`,
`checkpoint_backend_linux.go:107-122`), and the start check
(`M` + retained·`s`, `persistent_linux.go:45`) are smaller and never decide.

### A.4 The image: 160,768 MiB

G3 sizes the lab filesystem (`m5_lab02_install.py:483-504`) so that the check
above still passes at the peak, even if everything reserved is physically
written:

| Term | MiB | Why |
| --- | --- | --- |
| free-check at the peak: `61,824 + R + 768` | 74,880 | `fleet_linux.go:37` with `qualification_lane.go:146` |
| reservations assumed occupied: `61,824 + R` | 74,112 | the double count; a running qualification may occupy `R` |
| image copies `I` | 5,120 | the helper clones root/data with `FICLONE` and has no full-copy fallback (`internal/hostruntime/storage_linux.go:37`), so the images must sit on the workspace filesystem |
| state margin | 1,024 | journals, state, provenance |
| **usable need** | **155,136** | `data_fs_need_mib()` |
| + 3 % XFS overhead, rounded up to whole GiB | **160,768** | `lab_image_mib()`; a real mkfs gives 157,580 MiB available, so 2.0 % is actually used |
| + host floor | 16,384 | `HOST_FREE_FLOOR_MIB` (`:189`) |
| **host free space needed** | **177,152** (173 GiB) | `data_fs`, `m5_lab02_install.py:904` |

In closed form: `need = 2·(M + 6c) + 2·R + 768 + 1024 + I = 4M + 12c + 1792 + I`
(with `R = M`). The copy unit appears **12 times**: six live reservations at
the peak, counted twice.

**Why fully allocated, and why discard is off.** The image is
`posix_fallocate`d and verified (`allocate_image`, `fully_allocated`), `mkfs`
runs with `-K` (no initial discard), and the loop device gets
`discard_max_bytes=0` (`m5_lab02_install.py:836` and `:908-917`; `verify_data_fs` rechecks it at `:817` on every later step). The reasons:

- A sparse backing file makes the lab XFS report free space that the host
  filesystem may not have. The helper's fail-closed checks would then pass on
  phantom space, and the failure would move to the loop device as write errors.
  That is an XFS shutdown in the middle of a capture or transition: an untyped,
  recovery-required failure instead of a typed `ErrBusy`. It would also eat
  lab02's shared filesystem.
- Without `-K`, mkfs's discard would punch the freshly allocated image back to
  sparse.
- A trim later (online discard, or Ubuntu's weekly `fstrim.timer`) reaches the
  loop driver as `PUNCH_HOLE` and re-sparsifies the image silently.
  `discard_max_bytes=0` stops that.

### A.5 G15 interaction

The helper's 61,824 peak is the K.1 ordinary resume, which the helper
currently refuses ([runbook G15](../runbooks/m5-lab02-installed-transition.md#g3-k1-resume)):
`readCheckpointProjectionBound` returns `ErrRecoveryRequired` while any
transition owner, transition authorization or typed predecessor disposal
record exists (`checkpoint_projection.go:76-79`). Until G15 is fixed, the
helper's real peak is the K.1 suspend (53,568). G3 sized for the fixed chain.

## Part A. Ways to reduce it without weakening the proof

None of the proof's nine claims
([what this proves](../runbooks/m5-lab02-installed-transition.md#what-this-proves-and-what-it-does-not))
names the desktop, a memory size, a snapshot budget or the order of K.2
relative to the K.1 resume. The levers below keep every claim. Figures are MiB
and come from the G3 formulas. The levers are listed in decreasing order of
effect.

| # | Lever | Kind of change | Usable need | Image | Image + 16 GiB floor |
| --- | --- | --- | --- | --- | --- |
| 0 | As merged (desktop 2048/6144/6144) | — | 155,136 | 160,768 | 177,152 |
| 1 | **Minimal Linux profile** 1 vCPU / 1024 + 512 / disk 3072 / snapshot 3072 (`linux_product_fixture.py:14`; images 2 GiB + 1 GiB, `build-linux-rootfs.sh:394-395`) | lab tool (G3 `SHAPE`, `LAB_IMAGE_SIZES`, candidate path and pins) and runbook (B.3 build, template, M5-H3 = `minimal`); **no product change** | 79,360 | 81,920 | 98,304 |
| 1a | … with `snapshot_mib` 512 | the same | 69,120 | 71,680 | 88,064 |
| 1b | … with `memory_mib` 512 and `snapshot_mib` 512 | the same, plus a measurement that the guest and the G8 probe run in 512 MiB | 62,976 | 65,536 | 81,920 |
| 2 | Desktop trimmed: `disk_mib` 5120 (exactly root+data), `snapshot_mib` 1024 | lab tool and template; no product change | 118,272 | 122,880 | 139,264 |
| 3 | **K.2 (collect the old capture) between the K.1 suspend and the K.1 resume** | runbook order, G3 chain table, G14 driver; no product change | desktop 138,624; minimal 71,040 | desktop 143,360; minimal 73,728 | desktop 159,744; minimal 90,112 |
| 4 | Size "occupied" by physical bytes instead of by reservations | G3 `data_fs_need_mib`; runbook risk note | desktop 101,888; minimal 52,736 | desktop 105,472; minimal 55,296 | desktop 121,856; minimal 71,680 |
| 5 | XFS overhead 3 % → 2 % (measured 2.0 %) | G3 constant | — | desktop 158,720 (−2,048) | — |
| 6 | Smaller qualification reserve | **product** (`qualification_lane.go:333` binds `R` to the profile's `M`) | −2 per MiB of `R` | | |
| 7 | Collect the source capture before the successor suspend | **product** (`checkpoint_transition_collect.go:118` requires a successor checkpoint); weakens the recovery path, not recommended | | | |
| 8 | Count reflinked bytes once, or drop the 3`c` CP suspend booking | **product**; weakens fail-closed accounting (`checkpoint.go:157-158` says so explicitly), not recommended | | | |

Notes on each lever:

1. **Smaller profile.** `c` falls from 8,256 to 4,160 and `M` from 12,288 to
   6,144, and `c` counts twelve times. The product accepts every one of these
   shapes:
   - `Shape.Valid` (`shape.go:26-28`) needs only `disk_mib` ≥ 1 and
     `snapshot_mib` ≥ 1.
   - The images must fit `disk_mib` (`artifact_bounds.go:26-41`).
   - The qualification reserve must hold the artifacts plus 177 MiB
     (`qualification_lane.go:114-127`): about 3.3 GiB for the minimal image,
     against `R` = 3,584 at `snapshot_mib` 512.

   The G8 probe needs bash, coreutils (`mkfifo`, `sha256sum`, `sleep`,
   `cat`, `date`) and `systemd-run` in the guest (`m5_continuity.py:59`,
   `:127-140`, `:166`, `:230-231`). The minimal rootfs is the signed Ubuntu Base
   tarball (`build-linux-rootfs.sh:203`; its Essential packages include bash
   and coreutils) plus `systemd-sysv` and the rest of the package list at
   `:265`; `systemd-sysv` depends on `systemd`, which ships `systemd-run`. The
   build removes none of these (`:215-300`, `:386-390`). This is read from the
   package set, not checked on a built minimal image; W1's qualification would
   be the first run of the probe on it.

   Cost: one minimal candidate must be built and qualified on lab02 in W1 (the
   runbook's [B.3](../runbooks/m5-lab02-installed-transition.md#b3-guest-image-the-minimal-linux-candidate)
   reason for preferring the desktop). Benefit beyond disk: memory copies are
   half the size, which also shortens the I.2–I.5 timing budget.

   A shrunk `snapshot_mib` only limits offline persistent snapshots, which the
   proof does not use.
2. **K.2 before the K.1 resume.** Confirmed in code and by existing tests:
   - The CP admits the collection while the machine is suspended on its
     successor: `currentMatches` for `DesiredState == "suspended"`, successor
     state `suspended` (`internal/machines/checkpoint_transition_collect.go:89,
     118, 125`). A suspend does not change `current_operation_id`, so the
     successor's start operation still matches. The CP integration test
     `TestTransitionCollectionPreservesSuccessorAllocations/suspended`
     (`checkpoint_transition_collect_integration_test.go:15`) runs exactly this
     order: successor suspend, then collection, with no ordinary resume.
   - The helper's `transitionCollectMatches` needs the successor's suspend
     receipt in `g.suspended`
     (`internal/hostruntime/checkpoint_transition_cleanup_collect.go:27`). That
     map keeps every suspend receipt (`checkpoint_projection.go:254`), so either
     order passes. `TestTransitionSuccessorCollectionRemovesOnlyConsumedEdge`
     collects with the successor only suspended.

   **Unconfirmed:** the ordinary K.1 resume *after* the collection. No CP or
   helper test resumes a successor after its predecessor was collected, and
   the helper refuses that resume today in either order (G15). Neither has
   this order been run on lab02, nor has the G15 owner confirmed it. The
   helper releases 3`c` on collection
   (`checkpoint_transition_cleanup_collect.go:216`,
   `checkpoint_projection.go:813`). The helper's peak drops from `M + 6c` to
   `M + 5c`.
   - The CP peak (61,824 for the desktop) is unchanged, so the fleet limit and
     node capacity stay as they are. Only the image shrinks, because the image
     is sized from the helper's actual sums, not from the limit.
   - Collection marks the transition owner collected, which releases its
     compute (`checkpoint_projection.go:814-821`). That would remove the
     **compute** half of G15.
   - It does **not** remove the projection-bound refusal: the owner and
     typed-disposal records stay (`:76-79`). G15 still needs its product fix.
   - The G15 owner must confirm the K.2-first order, and G15's fix needs a
     test of the ordinary resume after collection, before the runbook adopts
     it.
3. **Physical occupancy.** On the lab filesystem, disks are reflinked at
   capture and at resume (`checkpoint_backend_linux.go:221, 479`). Memory and
   state are byte-copied (`:223, 481`). The bytes physically present at the
   peak are therefore bounded by:
   - the images `I`;
   - about six memory copies and their state files;
   - the guest's own disk divergence;
   - the state margin.

   With a divergence allowance of 8 GiB (desktop) or 4 GiB (minimal), that is
   27,008 MiB for the desktop and 14,720 MiB for the minimal profile, instead of
   80,256 and 41,344. The free-check term itself (74,880 for the desktop) stays
   whole.

   Risk: a guest that writes more than the allowance makes a later admission
   fail with a typed `ErrBusy`, which stops the run (fail-closed, no wrong
   result).
4. **Sparse instead of fully allocated: rejected**, for the reasons in
   [A.4](#a4-the-image-160768-mib). A sparse image is safe only if the backing
   filesystem's free space were enforced at every step, and nothing enforces
   it.
5. **Image location.** `/opt` (root ext4, 23 GiB) can hold no variant. The
   data XFS can hold an image only under levers 1a/1b, 1+3 or 4.
6. **Workspace directly on the existing data XFS (no image, no loop).** The
   data XFS is already mounted `prjquota` with `reflink=1`
   ([16 November](evidence/fresh-m0-lab-02/data-filesystem.txt)), so G4
   option D's project quota works there.
   - `data_dir` `/var/lib/agents-cloud/m5-desktop-runtime` with its
     `workspace` below it passes `ValidateRuntimeWorkspace`, as the M3
     installs did.
   - The candidate images already sit on that filesystem, so `I` adds nothing.
   - The free space needed **now** is the need minus `I`: 76,288 MiB for the
     minimal profile at the fully conservative bound, against 91,649 free on
     19 November.
   - The product's checks were designed for a shared filesystem: each
     admission demands room for every reservation in full on top of current
     use.
   - What is lost: a fixed-size, lab-owned filesystem whose figures do not
     move with other lab activity, and teardown by unmount.
   - Cost: G3 `data-fs` and #483's loop and backing-file checks change.
   - The parent-side allocation question moves to lab02's `data.raw`, which
     the 16 November admission already budgeted at full size.

### What fits where

The data XFS figure is 91,649 MiB free on 19 November. Part B re-measures it.
"Image" layouts need the image plus the 16 GiB floor; "direct" needs the
usable need minus `I`.

| Profile and levers | Image on dedicated parent disk | Image on data XFS (≤ 91,649) | Workspace direct on data XFS (≤ 91,649) |
| --- | --- | --- | --- |
| Desktop as merged | 160,768 + parent space (see [parent](#parent-host)) | 177,152 — no | 150,016 — no |
| Desktop + 3 | 143,360 | 159,744 — no | 133,504 — no |
| Desktop + 3 + 4 | 97,280 | 113,664 — no | 88,512 — margin 3 GiB, too thin |
| Desktop trimmed (2) + 3 + 4 | 78,848 | 95,232 — no | 71,104 — margin 20 GiB |
| **Minimal (1)** | 81,920 | 98,304 — no | **76,288 — margin 15 GiB, at the conservative bound** |
| Minimal + 3 | 73,728 | 90,112 — margin 1.5 GiB, too thin | 67,968 |
| Minimal 1a + 3 | 63,488 | 79,872 — margin 11 GiB | 57,728 |
| Minimal + 4 | 55,296 | 71,680 — margin 19 GiB | 49,664 |

**Reading.** Without a parent-side disk, the robust options are:

- the **minimal profile with the workspace directly on the data XFS**, which
  needs no relaxation of G3's conservative occupancy bound; or
- the **minimal profile (snapshot 512) with K.2 first**, using a fully
  allocated image on the data XFS.

Keeping the desktop requires the dedicated parent disk (M5-H11), and that needs
a current parent capacity observation first.

## Part B. Read-only disk survey

### B.1 lab02 payload

`scripts/lab/m5_lab02/disk-survey.sh` (tests:
`scripts/lab/test_m5_lab02_disk_survey.py`, 17 tests, `/bin/bash` 3.2 and
`/usr/bin/python3` 3.9). Nothing is prepended. It refuses (exit 2) unless it
runs as root on host `agents-cloud-m0-02` with SMBIOS UUID
`cb9d447f-5fc1-4e42-9358-4db0d7925d83`, before any other command.

It prints, each section bounded:

- `df` (bytes, human, inodes) for every real filesystem, and tmpfs apart;
- the ext/xfs/btrfs/vfat mount table with options;
- `lsblk -b -o NAME,SIZE,TYPE,FSTYPE,SERIAL,MOUNTPOINTS`;
- loop devices and their backing files;
- swap;
- per XFS mount: `xfs_info`, `xfs_quota -x -c 'state -p'` and
  `-c 'report -p -n -b -N'`;
- `journalctl --disk-usage`;
- `du -x -k -s` of the root filesystem's top-level directories (including
  `/lost+found`, `/media` and `/mnt`);
- bounded `du -x -k --max-depth` (≤ 3, largest first) of `/var/lib`, the data
  XFS, `/opt`, `/srv`, `/home`, `/root`, `/var/log`, `/var/cache`, `/tmp`,
  `/var/tmp`, `/usr`, `/boot`, and Docker, containerd, PostgreSQL and snapd
  when present;
- allocated and apparent totals of the data XFS and `/opt/agents-cloud-lab`;
- every recovery anchor (`/etc|/opt|/var/lib/.agents-cloud-recovery-*`,
  `/var/lib/agents-cloud/.recovery-*`): mode, owner, totals, depth-2 `du`;
- every `*.dump` below `/opt/agents-cloud-lab` and the anchors: size,
  allocated blocks, mode, owner, path;
- every file over 256 MiB on every real filesystem, each walked from its
  mount point (so all of `/`, including top-level files such as a swap file):
  size, allocated blocks,
  path.

It reads no file content. It writes nothing:

- no here-document;
- `sort -S 32M` keeps sorting in memory;
- `xfs_quota` runs only `state` and `report`.

Every `du` and `find` is limited to one filesystem (`-x`/`-xdev`), runs under
`timeout -k 10` and prints its exit status (124 = timed out). Runtime is bounded:
after the host checks the shell lowers its own priority (`renice -n 19`,
`ionice -c 3`; every child inherits it, and the result is printed). The whole
survey has a 1,200 s budget, under the Mac side's 30 minute limit. Each
`du`/`find` gets the smaller of 300 s and what is left. Once less than 10 s
is left, every remaining `du`/`find` is skipped and a `budget_exhausted=`
line is printed in its place. Names pass through
a printable-ASCII filter and lines are cut at 300 characters. The whole output
is capped at 1,600 lines; a missing `===END` line means the cap was reached.

The tests run it on a relocated root with fakes. The `du` and `find` fakes
walk the tree as GNU `du`/`find` do for the payload's flags and refuse every
other flag. The tests compare the whole tree before and after, check the
refusals before any command, and check sections, bounds, timeouts, name
filtering, the anchors, the dumps and sparse files. These mutations are each caught by a failing test:

- dropping `-x`;
- depth 4;
- dropping the name filter;
- a section bound or the global bound;
- the 24-anchor cap;
- the dump name pattern;
- the large-file size;
- `sort` without `-S`;
- the symlink refusal;
- a hard-coded `du_status`;
- (review) a `du`/`find` without its budget slice, a fixed `timeout 300`, the
  300 s cap, the 10 s threshold, an ignored budget constant, no `renice`, a
  different `ionice` class, the old fixed large-file roots (which missed
  top-level files of `/`), no `uniq`, the extended top-level list.

Send it as the other M5 payloads are sent, after the pin PR:
`send "$E/disk-survey" "$X5/disk-survey.sh"`. Record the file's SHA-256 beside
the pin.

### B.2 How to read the output

Expected values, from the committed evidence:

| Item | Expected | What it decides |
| --- | --- | --- |
| `vda1` ext4 on `/` | ≈ 23,551 MiB size | `/opt` cannot host any image variant |
| `vdb` xfs on `/var/lib/agents-cloud` | 96 GiB, options include `prjquota`; `xfs_info` `reflink=1`, `projid32bit=1` | direct-workspace option and G4 option D on this filesystem |
| data XFS avail | ≈ 91,649 MiB (19 November), less what the FC2 teardown, purge and release staging added since | the "≤ 91,649" column above: replace it with this figure |
| project-quota report | only project `#0`; **no `#46104`** | G4's project ID is free on the data XFS |
| loop devices, swap | none expected | no G3 image exists yet |
| `totals=/var/lib/agents-cloud` | apparent > allocated if the candidate images are sparse (built with `truncate`, `build-desktop-rootfs.sh:379-380`) | real allocation of the candidates |
| anchors | `/{etc,opt,var/lib}/.agents-cloud-recovery-m3-20261118` and `-20261119`, `/var/lib/agents-cloud/.recovery-m3-2026111{8,9}` (each `700 root:root`), plus the d03d ones | how much the archived M3 workspaces hold (machine disks and checkpoint memory files land in the data-XFS anchors) |
| dumps | `/opt/agents-cloud-lab/m3-teardown-20261118/state/database.dump` 556,900 bytes and `…-20261119/state/database.dump` 539,463 bytes, both `400 root` ([18 Nov](m3-lab02-fresh-teardown-2026-11-19.md), [19 Nov](m3-lab02-fresh-cycle2-teardown-2026-11-19.md)) | the dumps are negligible (≈ 1 MiB together) |

Two cautions when reading it:

- **du over-counts on the reflink XFS.** `du` counts a reflinked extent once
  per file. Workspaces cloned from the candidates can add up to more than
  `df`'s used figure. `df` is the authority for free space. The difference
  between `df` used and the `du` total of the data XFS is the reflink sharing.
- **Nothing is deleted on the strength of the survey.** If it shows that
  archived anchors hold most of the data XFS, freeing them is a separate,
  reviewed decision (M5-H9 / the anchors' retention). Even freeing every byte
  on lab02 does not reach 173 GiB.

### Parent host

Prior reports observed the parent only through `parent-observe.py` (sha256
`9c2fc155…`, Mac-local, read-only SSH). It prints running containers,
services, a normalized firewall hash and lab01's domain UUID, and asserts that
UUID. It reports no capacity, and its pin is the equality baseline of every
lab runbook, so extending it would change that baseline. No other committed,
pinned parent observer exists. The 15 November `parent-capacity.json` and the
16 November admission figures came from one-off observations; no committed
script reproduces them. So, as instructed, **no parent view is added here.**

To decide M5-H11, a new read-only observer would need its own review and pin.
It would report:

- `virsh domblklist --details` of lab02 (by UUID);
- `virsh domblkinfo` for `vda` and `vdb` (capacity, allocation, physical);
- `stat -c '%s %b'` of each backing file (sparse or allocated);
- `df -B1` of `/var/lib/libvirt/images/agents-cloud-m0` and of the parent
  root.

Until then, M5-H11's 180 GiB disk should be treated as **not** fitting the
parent's 100 GiB reserve rule ([summary](#summary)).

## What this does not establish

- No current lab02 or parent figure. All free-space numbers are from the 16 and
  19 November reports.
- The physical-occupancy figures (lever 4) are bounds from code paths, not
  measurements.
- K.2-before-resume (lever 3): **the collection step is confirmed** by the CP
  code and by existing CP and helper tests. **The ordinary resume after it is
  unconfirmed:** there is no test, the helper refuses it today (G15), and the
  G15 owner has not confirmed the order.
- The minimal profile has not been built or qualified on lab02.
