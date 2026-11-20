# lab02 read-only disk survey (M5 sizing), 2026-11-19

**Result: the survey ran once and passed. Nothing on lab02, the parent or the
Mac was changed or deleted.**

This answers "what uses the disk that much" for lab02. It is part B of the
[disk sizing report](m5-lab02-disk-sizing-2026-11-19.md#part-b-read-only-disk-survey).

## Short answer

- **lab02 is nearly empty.** It has two disks:
  - the root ext4 is 22.2 GiB, with 4.0 GiB used and 18.2 GiB free;
  - the data XFS at `/var/lib/agents-cloud` is 95.9 GiB, with 9.0 GiB used and
    **87.0 GiB (89,058 MiB) free**.
- **What uses the data XFS:**
  - two desktop candidate images, 2.7 GiB each (5.3 GiB);
  - five Linux candidate images and their caches (1.9 GiB);
  - XFS's own metadata (about 1.6 GiB);
  - everything else is under 0.2 GiB together. That includes the archived M3
    and d03d workspaces, the lab object store and the reports.
- **What uses the root ext4:** the OS (`/usr` 2.1 GiB), the lab releases,
  toolchains and recovery copies in `/opt` (1.3 GiB), and apt caches and
  lists (0.45 GiB).
- **The space problem is the size of the requirement, not lab02's use.** The
  desktop G3 image needs 157 GiB plus a 16 GiB floor, more than both disks
  together (119 GiB). Freeing everything on lab02 would still not make it fit.
- **Teardown archives and dumps are tiny.** The two teardown directories are
  23.4 MiB and 12.0 MiB. The two database dumps are about 0.5 MiB each.

## Inputs

| Item | Value |
| --- | --- |
| Checkout | clean worktree at `origin/codex/network-retention-integration` `7a13103b67f67f63e2c523d00a3d13ffa8adb34b` (the tip at the start: merge of #493) |
| Payload | `scripts/lab/m5_lab02/disk-survey.sh`, SHA-256 **`2841e365f946753bd7963d3be109bb0333ad3b383e46a93aa3fc26edd44db179`**, equal to the pin (#491, #493). The runner's saved `payload.sh` is byte-equal to it. Nothing was prepended |
| Before/after observer | `scripts/lab/m3_lab02_qga/observe-state.sh`, SHA-256 `e53b9aa926738e4a51e1cc8b0b27b59106e4e7f65c5b266355150ab921c2de5c`, equal to its pin |
| Runner | `~/.local/share/agents-cloud-tools/fresh-m0-02-33oqxraz/qga.py`, SHA-256 `47478b0b1a1f531a4f986e6ffceff6d56bb840a9c582fe12f03df1176f48860e`, equal to its pin. It asserts lab02's domain UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83` on the parent before each send. Run as `/usr/bin/python3 -I` |
| Evidence (Mac, `0700`, new) | `~/.local/share/agents-cloud-tools/m5-lab02-disk-survey-20261119/`: the two payload copies, and `state-before/`, `survey/` and `state-after/` (each with `payload.sh`, `qga.json`, `output.txt` and `stderr.txt`), plus the send and return times |
| Lab gate | the brief names no gate file, and this window ran no Docker, so none was read or written |
| Parent | touched only by the runner's read-only SSH (`virsh domuuid`, `virsh qemu-agent-command`). `parent-observe.py` was not run |

## Sends (UTC)

Each payload was sent exactly once.

| # | Payload | Sent | Returned | `qga_exit` | stderr | Output SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `observe-state.sh` (before) | 20:06:05Z | 20:06:06Z | 0 | the expected "no such file" lines (no installation) | `ef6624a3ca8b8662fd0759f37d24b0be74657a953a33ff74be78676f03ef70ce` |
| 2 | **`disk-survey.sh`** | 20:06:10Z (lab02 clock 20:06:11Z) | 20:06:16Z | **0** | empty | `87abcf24fc4500c6eb7ebe3070756e2f80d3edac4042efe20c40f58d0b337ed0` (26,927 bytes, 0 bytes stderr) |
| 3 | `observe-state.sh` (after) | 20:06:33Z | 20:06:34Z | 0 | byte-equal to the before stderr | `2e13ad95d293e3e2d3d2565a41df5d86ce2752659823344da4c0ccd9a0bd4d43` |

About the survey run itself:
- It took about 5 seconds of its 1,200 s budget.
- `renice_status=0` and `ionice_status=0`.
- Every `du_status=` and `find_status=` was 0, and no `budget_exhausted=` line
  was printed.
- Boot was `d7a1d856-0f6c-4926-9782-064907e41b68` and uptime 217,336 s.

**State equality.** The before and after `observe-state.sh` outputs differ
only in their first line (the date) and in `MemAvailable`, which moved from
15,558,812 to 15,547,784 kB. Every other line is equal:
- the same boot;
- no `reboot-required` flag;
- the CP, helper, node and network units all `inactive`/`dead` with
  `NRestarts=0`;
- no installation identity;
- no listener on 18443 and `ip_forward=0`;
- `data_free_kib 91195756`;
- zero SSH sessions;
- `no_vmm`.

## Filesystems

`df -B1` (tmpfs listed apart):

| Mount | Device | Type | Size | Used | Free | Use |
| --- | --- | --- | --- | --- | --- | --- |
| `/` | `vda1` | ext4 | 23,843,045,376 B (22.2 GiB) | 4,334,575,616 B (4.0 GiB) | 19,491,692,544 B (18.2 GiB) | 19 % |
| `/boot` | `vda16` | ext4 | 923,156,480 B (881 MiB) | 121,995,264 B (116 MiB) | 736,518,144 B (702 MiB) | 15 % |
| `/boot/efi` | `vda15` | vfat | 109,395,456 B (104 MiB) | 6,399,488 B (6.1 MiB) | 102,995,968 B (98 MiB) | 6 % |
| **`/var/lib/agents-cloud`** | **`vdb`** | **xfs** | **103,012,106,240 B (95.9 GiB)** | **9,627,652,096 B (9.0 GiB, 9,182 MiB)** | **93,384,454,144 B (87.0 GiB, 89,058 MiB)** | **10 %** |
| `/var/lib/agents-cloud/local-object-store` | `loop0` | ext4 | 2,040,373,248 B (1.9 GiB) | 2,953,216 B (2.8 MiB) | 1,913,270,272 B (1.8 GiB) | 1 % |
| `/run`, `/dev/shm`, `/run/lock` | tmpfs | tmpfs | 1.6 GiB, 7.8 GiB, 5 MiB | 1.1 MiB, 1.0 MiB, 0 | — | ≤ 1 % |

Inodes are at most 5 % used everywhere. The root ext4 uses 130,982 of
3,014,656, and the data XFS uses 77,223 of 50,331,648.

The mount options are as expected:
- `/` is `rw,relatime,discard,errors=remount-ro,commit=30`.
- The data XFS is `rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,prjquota`.
- The object store is `rw,nosuid,nodev,noexec,relatime`.

## Block devices, loop and swap

| Device | Size (bytes) | Type | FS | Serial | Mount |
| --- | --- | --- | --- | --- | --- |
| `vda` | 25,769,803,776 (24 GiB) | disk | — | — | — |
| `vda1` | 24,694,996,480 | part | ext4 | — | `/` |
| `vda14` | 4,194,304 | part | — | — | — |
| `vda15` | 111,149,056 | part | vfat | — | `/boot/efi` |
| `vda16` | 957,350,400 | part | ext4 | — | `/boot` |
| `vdb` | 103,079,215,104 (96 GiB) | disk | xfs | `ac-m0-02-data` | `/var/lib/agents-cloud` |
| `loop0` | 2,147,483,648 (2 GiB) | loop | ext4 | — | `/var/lib/agents-cloud/local-object-store` |
| `sr0` | 378,880 | rom | iso9660 | `QM00001` | — |

- **Loop:** one device. `/dev/loop0` is backed by
  `/var/lib/agents-cloud/object-store.ext4`. That is the lab object store
  (`agents-cloud-local-object-store.service`), which is unrelated to the
  product. The sizing report's table expected no loop devices. This one is
  not a G3 image, so no G3 image exists yet.
- **Swap:** none.

## Data XFS geometry and project quota

`xfs_info /var/lib/agents-cloud`:
- `bsize=4096`, `blocks=25165824`, `agcount=4`;
- `crc=1`, `finobt=1`, `sparse=1`, **`rmapbt=1`**, **`reflink=1`**,
  `bigtime=1`, **`projid32bit=1`**;
- internal log of 16,384 blocks (64 MiB).

| Quota item | Value |
| --- | --- |
| Project quota accounting | **ON** |
| Project quota enforcement | **ON** |
| Report | one line: **project `#0`, 7,769,320 KiB used, no limits** |
| Project `#46104` (G4) | **absent**, so the ID is free |

## Journal

`journalctl --disk-usage`: **52.4 MiB**. `du` puts `/var/log/journal` at
52.5 MiB and all of `/var/log` at 59.6 MiB.

## Biggest directories per filesystem

All sizes are `du -x -k` allocated sizes, converted to MiB.

### Data XFS `/var/lib/agents-cloud` (df used 9,182 MiB)

| Path | MiB | What it is |
| --- | --- | --- |
| `desktop-images/` | **5,473.5** | two desktop candidates |
| ` candidate-tdhzf2wX` | 2,736.8 | 19 November desktop candidate (fresh release C.4), the current one |
| ` candidate-bXdzgpYY` | 2,736.8 | 18 November desktop candidate. Its `data.ext4` hash equals tdhzf2wX's ([fresh release](m3-lab02-fresh-release-2026-11-19.md)) |
| `linux-images/` | **1,916.0** | Linux (minimal-profile) candidates and caches |
| ` candidate-YtRcg9uJ` | 479.5 | the only Linux candidate holding `root.ext4`/`data.ext4` images |
| ` candidate-qlJGLlkO` | 391.4 | root tree only |
| ` candidate-G8jvIrWf` | 390.7 | root tree only |
| ` candidate-10iAnDk6` | 390.2 | root tree only |
| ` candidate-I8YA49M5` | 138.7 | root tree and package seed |
| ` snapshot-cache-20261116` | 108.3 | |
| ` package-cache-20261116` | 17.2 | |
| `object-store.ext4` (file) | 98.6 | the lab object store's backing file (2 GiB apparent) |
| `artifacts/` | 42.2 | |
| `.recovery-d03d/` | 38.8 | d03d archive (managed-run tree and runtime) |
| `.recovery-m3-20261118/` | 9.5 | 18 November M3 workspace archive |
| `.recovery-m3-20261119/` | 6.0 | 19 November M3 workspace archive |
| `reports/` | 2.5 | |
| **total (`du`)** | **7,587.2** | equals the quota report's 7,769,320 KiB |

The other two totals:
- **Apparent size: 20,125 MiB against 7,587 MiB allocated.** The candidate
  images are sparse.
- **df used minus `du`: 1,594 MiB.** This is XFS's own space: the 64 MiB log
  and the per-AG metadata reservations that `rmapbt=1` and `reflink=1` hold.
  As the sizing report says, df is the authority for free space.

**Since the 19 November figure.** Free space was 91,649 MiB (93,848,728 KiB) in
the fresh release's admission check, before the C.4 build. It is now 89,058 MiB.
The drop of 2,591 MiB is about the size of the desktop candidate tdhzf2wX
(2,737 MiB by `du`), which that build created. The archived 19 November
workspace adds 6 MiB.

### Root ext4 `/` (df used 4,134 MiB)

| Path | MiB |
| --- | --- |
| `/usr` | **2,113.7**: `lib` 1,215.2, `src` 310.6, `share` 290.6, `bin` 145.9 |
| `/opt` | **1,337.3** |
| ` /opt/agents-cloud-lab` | 1,110.3, broken down below |
| ` /opt/.agents-cloud-recovery-m3-20261119` | 103.8 (control-plane binaries, services release, input binaries) |
| ` /opt/.agents-cloud-recovery-m3-20261118` | 99.3 (the same) |
| ` /opt/.agents-cloud-recovery-d03d` | 23.9 |
| `/var` | **675.9**: `/var/lib` 330.5 (apt lists 206.7, PostgreSQL 16 75.4, dpkg 33.9), `/var/cache` 284.3 (apt 244.4, of which `archives` is 132.1), `/var/log` 59.6 |
| `/etc` | 6.7 |
| `/home`, `/root`, `/tmp`, `/srv`, `/mnt`, `/media`, `/snap` | under 0.1 each |

`/var/lib/docker` and `/var/lib/containerd` are absent, and snapd is 0.1 MiB.

`/opt/agents-cloud-lab` (1,110.3 MiB allocated, 1,096.2 MiB apparent):

| Directory | MiB |
| --- | --- |
| `delivery-e6c21ba-20261116` | 241.6 |
| `toolchains/seaweedfs-4.53` | 195.4 |
| `release-m3-85718976-20261119` | 195.1 |
| `release-m3-f0544afa-20261117` | 190.2 |
| `recovery-a0432516-20261117` | 168.6 |
| `witness-7d0-b13697d9` | 23.5 |
| `m3-teardown-20261118` | 23.4 |
| `release-v1.16.0-x86_64` | 22.8 |
| `m3-teardown-20261119` | 12.0 |
| `m3-purge-20261119` | 9.1 |
| `desktop-build-1801d2a0-20261117` | 7.4 |
| `desktop-build-85718976-20261119` | 7.4 |
| `witness-cdc7-fb6514bd` | 4.9 |

The payload bounds this section, so 24 smaller lines were cut.

### `/boot` (separate ext4)

116.3 MiB in all, of which `grub` is 10.6 MiB.

## Teardown archives, anchors and database dumps (18 and 19 November)

| Item | 18 November | 19 November |
| --- | --- | --- |
| `/opt/agents-cloud-lab/m3-teardown-<day>` | 23,976 KiB (23.4 MiB) | 12,324 KiB (12.0 MiB) |
| `…/state/database.dump` | **556,900 B**, 1,088 blocks, `400 root` | **539,463 B**, 1,056 blocks, `400 root` |
| `/opt/.agents-cloud-recovery-m3-<day>` | 101,664 KiB | 106,308 KiB |
| `/etc/.agents-cloud-recovery-m3-<day>` | 172 KiB | 144 KiB |
| `/var/lib/.agents-cloud-recovery-m3-<day>` | 76 KiB | 72 KiB |
| `/var/lib/agents-cloud/.recovery-m3-<day>` (XFS) | 9,748 KiB | 6,168 KiB |

Both dumps match the sizes in the sizing report's expectations.

The 12 anchors are all `700 root:root`. The d03d ones are: `/etc` 60 KiB,
`/opt` 24,496 KiB, `/var/lib` 12 KiB, and the XFS one 39,696 KiB (114,972 KiB
apparent).

One more dump exists:
`/opt/agents-cloud-lab/recovery-backup-f27a39b3-20261117/attempt-2/schema.dump`,
958,391 B, `600 root`.

## Large files (over 256 MiB, every real filesystem including `/`)

| File | Size | Allocated |
| --- | --- | --- |
| `desktop-images/candidate-tdhzf2wX/root.ext4` | 4,096 MiB | 1,178.1 MiB |
| `desktop-images/candidate-bXdzgpYY/root.ext4` | 4,096 MiB | 1,178.1 MiB |
| `linux-images/candidate-YtRcg9uJ/root.ext4` | 2,048 MiB | 210.9 MiB |
| `object-store.ext4` | 2,048 MiB | 98.6 MiB |
| `desktop-images/candidate-tdhzf2wX/data.ext4` | 1,024 MiB | 32.7 MiB |
| `desktop-images/candidate-bXdzgpYY/data.ext4` | 1,024 MiB | 32.7 MiB |
| `linux-images/candidate-YtRcg9uJ/data.ext4` | 1,024 MiB | 32.6 MiB |

All seven are on the data XFS, under `/var/lib/agents-cloud/`. Nothing on the
root ext4 is over 256 MiB, and there is no `/swap.img`.

## What is using lab02's disk

Very little.

**Data XFS (9 GiB of 96 GiB in use).**
- Most of it is the two desktop root-filesystem images built for the M3 cycles
  (5.3 GiB) and the minimal Linux images (1.9 GiB).
- About 1.6 GiB is XFS bookkeeping.
- Everything from the M3 and d03d runs that is kept for recovery fits in about
  55 MiB.

**Root ext4 (4 GiB of 22 GiB in use).**
- Mostly Ubuntu itself.
- About 1.1 GiB of lab release bundles, toolchains and recovery copies.
- About 0.45 GiB of apt caches and lists.

**Why M5 does not fit.** The desktop G3 image asks for 157 GiB plus a 16 GiB
floor. lab02's two disks together are 119 GiB.

### Free space for the minimal-profile M5 proof

Free on the data XFS now: **89,058 MiB (87.0 GiB)**. The figures below are the
sizing report's [fit table](m5-lab02-disk-sizing-2026-11-19.md#what-fits-where)
with this measurement in place of 91,649.

| Layout | Need (MiB) | Fits? | Margin |
| --- | --- | --- | --- |
| **Minimal, workspace directly on the existing data XFS, at G3's conservative bound** | **76,288** (74.5 GiB) | **yes** | **12,770 MiB (12.5 GiB)** |
| Minimal, fully allocated image on the data XFS (image + 16 GiB floor) | 98,304 | no | −9,246 MiB |
| Minimal + K.2 first (lever 3), image on the data XFS | 90,112 | no | −1,054 MiB (it was a 1.5 GiB margin; that margin is gone) |
| Minimal 1a (snapshot 512) + K.2 first, image on the data XFS | 79,872 | yes | 9,186 MiB |
| Minimal + lever 4, image on the data XFS | 71,680 | yes | 17,378 MiB |

### The ~80 GiB new host disk

> **Outcome (20 November): this host-disk path is not used.** The user
> re-decided M5-H11: no new host disk. The fully allocated G3 image moves to this
> data XFS, at `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`. The
> chosen minimal shape (#494) has a 65,536 MiB image, and with G3's 16 GiB floor
> it needs 81,920 MiB of the 89,058 MiB measured here, about 7 GiB to spare
> ([runbook](../runbooks/m5-lab02-installed-transition.md#g3-lab02-fit), PR #496).
> The analysis below is kept as it was.

Under the M5-H11 layout, the new disk is formatted ext4 and must hold the G3
image **plus** G3's 16 GiB free floor beside it.

- For the minimal profile (lever 1) that is 81,920 + 16,384 = **98,304 MiB
  (96 GiB)**. An 80 GiB disk (81,920 MiB raw, a little less after ext4
  formatting) **does not hold it** under the merged G3 rules. Even the image
  alone (81,920 MiB) equals the whole disk before any filesystem overhead.
- On an 80 GiB disk, within the rules, it would hold:
  - minimal + lever 4 (71,680 MiB with the floor, about 10 GiB of raw space to
    spare before formatting overhead);
  - minimal 1a + K.2 first (79,872 MiB, which leaves about 2 GiB of raw space
    and is too thin after formatting). K.2 first is still **unconfirmed** for
    the resume step.
- The existing data XFS already has more free space (87.0 GiB) than the new
  disk would give. The direct-workspace minimal layout fits there **with no new
  disk**, at the fully conservative bound, with a 12.5 GiB margin.

These are the sizing report's G3 formulas applied to today's figure. Its
caveats still hold: the minimal profile is not built or qualified on lab02,
and the direct layout needs the G3 `data-fs` and #483 changes it lists.

## What looks reclaimable (list only, nothing deleted)

Every item below needs the user's explicit decision and, where it applies, a
check that nothing retained still references it. Nothing here changes the M5
fit materially: all of it together is about 7.3 GiB (6.7 GiB on the data XFS, 0.55 GiB on the root ext4).

| Item | Filesystem | Allocated | Note |
| --- | --- | --- | --- |
| `desktop-images/candidate-bXdzgpYY` | data XFS | 2,737 MiB | the 18 November candidate, superseded by tdhzf2wX on 19 November. Check the retained 18 November anchors and the runbooks before removal |
| `desktop-images/candidate-tdhzf2wX` | data XFS | 2,737 MiB | only if no further desktop M3 or M5 run is planned on it; it is the current desktop candidate |
| older Linux candidates `qlJGLlkO`, `G8jvIrWf`, `10iAnDk6`, `I8YA49M5` | data XFS | 1,311 MiB | root trees without images. Which Linux candidate the minimal M5 profile would use is undecided, so keep at least `YtRcg9uJ` |
| `linux-images/snapshot-cache-20261116`, `package-cache-20261116` | data XFS | 126 MiB | build caches |
| `/opt/agents-cloud-lab/release-m3-f0544afa-20261117` | root ext4 | 190 MiB | an older M3 release, superseded by `85718976` |
| `/opt/agents-cloud-lab/delivery-e6c21ba-20261116` | root ext4 | 242 MiB | 16 November delivery bundle |
| `/var/cache/apt/archives` | root ext4 | 132 MiB | downloaded `.deb` files (`apt-get clean`) |

**Not reclaimable or not worth it:**
- the teardown archives, dumps and recovery anchors (about 0.3 GiB in all),
  which are retained under their own policy;
- the lab object store (in use, mounted);
- the journal (52 MiB);
- PostgreSQL (75 MiB).

## What this does not establish

- No parent capacity. The parent was not observed beyond the runner's
  read-only SSH, so the M5-H11 parent reserve question remains as in the
  [sizing report](m5-lab02-disk-sizing-2026-11-19.md#parent-host).
- `du` counts reflinked extents once per file. Here `du` is below df used, so
  no reflink over-count is visible.
- The minimal profile has not been built or qualified on lab02.
