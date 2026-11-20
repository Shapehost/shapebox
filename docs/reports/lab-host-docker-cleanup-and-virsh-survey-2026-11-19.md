# Lab parent host: Docker image cleanup and virsh survey (2026-11-19)

## Summary

- **Requested by** the user on 2026-11-19: "we have a lot of dockers, i think you
  can prune there, do some cleanup delete old images, leave only the last one,
  check also for virsh, how many images we have".
- **Host.** The lab parent (`192.168.50.141`, which runs the libvirt VMs lab01
  and lab02). Access was strict SSH as root, with the Bash sandbox off. lab02
  was **not** contacted (see [lab02](#lab02)).
- **Deleted.** Only Docker images on the parent: 18 of 22 dangling images pruned (the
  4 in use by containers are skipped by Docker), and 28 older image refs removed (listed
  [below](#deletion-list)). No containers, volumes, networks, buildx builders,
  libvirt objects or files were touched.
- **Reclaimed: 16,704,065,536 bytes (15.56 GiB).** The root filesystem went from
  186.0 GiB free (79 %) to 201.5 GiB free (77 %).
- **virsh.** 2 domains (both running), 2 `dir` pools on the root filesystem, 4
  attached disk images (198 GiB allocated in total), no snapshots, no backing
  chains. One unattached image: lab02's 593 MiB source cloud image.
- **lab02's M5 disk (M5-H11) does not fit yet.** Under the 16 November admission
  rule, adding a fully allocated 180 GiB disk needs about 387 GiB free on the
  parent root filesystem. 201.5 GiB is free, so about **185 GiB is missing**.
  Docker cleanup cannot close that gap. See
  [recommendation](#recommendation-where-180-gib-could-come-from).

## Evidence

The evidence directory is
`~/.local/share/agents-cloud-tools/lab-host-docker-cleanup-20261119/` on the
operator Mac (`0700`). It holds raw command output:

| File | SHA-256 (first 16) | Content |
| --- | --- | --- |
| `images-before.tsv` | `195aa7cc9d860926` | `docker images -a --digests --no-trunc` (408 rows) |
| `images-top-before.tsv` / `images-top-after.tsv` | `ee61695d6235d85d` / `6cb06816d337ea65` | `docker images --no-trunc` (139 → 111 rows) |
| `containers.tsv`, `container-image-ids.tsv` | `48dd8cf5b848c4ef` | every container (27) with its image ID |
| `docker-system-df-v-before.txt` / `-after.txt` | — | `docker system df -v` |
| `deletion-plan.tsv` | `d41a57016b215c84` | the 28 refs, written before deletion |
| `exec-prune.txt`, `exec-rmi.txt`, `exec-builder-prune.txt` | `feb4f511246c57a3`, `b361eec3015ae7a1`, `ad8a6b18dd08ac1c` | deletion output |
| `before-exec.txt` / `after-exec.txt` | `668607cd9e5e10eb` / `8f30a866dde7f0f9` | `df -B1 /` and `docker system df` around the deletion |
| `virsh-survey.txt` | `1078784c5633ff14` | domains, pools, volumes, block lists, snapshots |
| `qemu-img-and-stray.txt` | `baf3996617cf49a9` | `qemu-img info -U --backing-chain` and a search for stray images |
| `du-survey.txt` | `ca0dbc21e9529aaf` | `du -x` of the root filesystem |
| `lvm-misc.txt` | — | `vgs`, `pvs`, second-NVMe type, swap, `domblkinfo` |

## Parent host survey (before, 19:19Z)

### Disks

| Device | Size | Use |
| --- | --- | --- |
| `nvme1n1` (Samsung 980 PRO 1 TB) | 931.5 GiB | `/boot/efi`, `/boot`, and LVM PV `ubuntu-vg` (928.46 GiB, **VFree 0**) → one LV, ext4 `/` |
| `nvme0n1` (Samsung 980 PRO 1 TB) | 931.5 GiB | **not mounted**: `p1` vfat 100 MiB, `p2` 16 MiB, `p3` NTFS 930.5 GiB ("Basic data partition"), `p4` NTFS 887 MiB. This looks like a Windows install |

Root filesystem: ext4, 913 GiB. 730,556,592,128 bytes used and
199,702,507,520 bytes (186.0 GiB) available, 79 %. Swap is `/swap.img`, 8 GiB.

`du -x /` (681 GiB):

| Path | Size | Main parts |
| --- | --- | --- |
| `/var/lib/libvirt` | 198 GiB | lab01 149 GiB, lab02 49 GiB (below) |
| `/var/lib/docker` | 92 GiB | `volumes` 92 GiB, `containers` 430 MiB |
| `/var/lib/containerd` | 56 GiB | Docker image content (Docker 29.1.3 uses the containerd snapshotter) |
| `/opt` | 140 GiB | `askio-phase1-lab` 50G (checkouts 33G, artifacts 17G), `allv-connector-lab` 44G, `traffic-one-managed-infra-lab` 24G (firecracker 20G), `polytrade` 7.9G (incoming-backups 7.3G), `djistream-dev` 5.9G |
| `/home` | 136 GiB | `/home/cristian` 129G (`Projects` 80G, `devclash-linux-qa` 33G, `.config` 5.6G); `/home/allv-connector-lab` 5.2G |
| `/root` | 25 GiB | `.gradle` 6.8G |
| `/usr` | 14 GiB | |
| other | ≈ 13 GiB | `/var/lib/snapd` 5.5G (14 disabled snap revisions), `/var/log` 2.2G (journal 1.9G), `/.traffic-one` 2.2G, `/srv` 1.5G, `/var/lib/homevision-lab` 1.7G |

### Docker (before)

Docker 29.1.3, storage driver `overlayfs` with `io.containerd.snapshotter.v1`.

| Type | Total | Active | Size | Reclaimable |
| --- | --- | --- | --- | --- |
| Images | 106 | 18 | 59.94 GB | 3.709 GB (6 %) |
| Containers | 27 | 8 | 2.813 GB | 2.813 GB |
| Local volumes | 458 | 16 | 96.72 GB | 16.85 GB (17 %) |
| Build cache | 0 | 0 | 0 B | 0 B |

**Containers (27, 8 running).** None of them belong to agents-cloud. They come from
other projects:

- askio: `askio-p1-capacity-postgres` and `askio-p1-capacity-redis`
  (running), and `askio-p1-capacity-postgres-3cpu-20261111` (exited).
- polytrade: `polytrade-rust-dev-db-1` and
  `polytrade-rust-lab-history-history-1` (running).
- ffmail: `ffmail-lab-localstack` (running) and two release-test
  postgres containers (exited).
- traffic-one: `traffic-one-metadata-postgres` (running) and six
  `traffic-one-ga-*` stack containers (exited).
- allv: five allv-x64/allv-magic/allv-exact containers (exited).
- harness: `harness-desktop-v05` and `harness-guacd-v05` (exited).
- Three unnamed exited containers: `stoic_agnesi`, `keen_mccarthy` and
  `sharp_gates`.
- Two buildx builder containers, `buildx_buildkit_crowdarc-lab0` and
  `buildx_buildkit_ffmail-dashboard-live-parity-202610070`, both running with
  the `docker-container` driver.

The `docker buildx` CLI plugin is not installed (`docker: unknown command:
docker buildx`). 19 distinct image IDs are in use by containers, counting
stopped ones.

**Images per repository** (tagged; full list in `images-top-before.tsv`):

| Repository | Images (IDs) | Tags / notes |
| --- | --- | --- |
| `allv-connector-build` | 9 | `release40`…`release48` (14–15 Nov), 2.61–3.34 GB each, layered |
| `ghcr.io/ccycv/allv-landing` | 6 | `history-20261104`, `node-security{,-artifacts,-final}-20261104`, `mac29-{artifacts,release}-20261105` |
| `allv-platform` | 3 | `history-1df6988`, `history-dbfb21e`, `node22-cba65a3` (= `node22-security-20261104`) |
| `ffmail/dashboard-live-parity` | 4 | all 7 Oct |
| `127.0.0.1:327xx/traffic-one/build` | 8 repos, 15 images | one 92.5 MB base and one 6.8 MB build per local-registry port (11 Jul) |
| `traffic-one-e2e-proof`, `traffic-one-build-source`, `traffic-one-lab-mounts` | 1 each | 23, 23 and 8 tags on one image ID each |
| `postgres` | 9 | `16`, `16-alpine`, `16.16-trixie`, `17`, `17-alpine`, `18.6-alpine` and 3 digest-only |
| `node` | 5 | `22.22.0`, `22.22.3`, `22.23.4` (bookworm-slim), `22.23.4-alpine3.24`, `24.18.0-bookworm-slim` |
| `redis` | 4 | `7`, `7-alpine`, `7.4.12-alpine`, 1 digest-only |
| `moby/buildkit`, `busybox`, `debian`, `nginx` | 2 each | |
| 27 other repositories | 1 each | |

There were 22 dangling images (`docker images -f dangling=true`), 4 of them
used by containers. The largest was `21c21f659abb`, 9.34 GB (6.7 GB unique).

### Runbook-referenced images

Every image ID and digest prefix (353 values) was searched in this repository's
`docs`, `scripts` and `deploy`. The only hit is `dd2bf3ce2dc8` (`postgres:16`
16.16), named in `docs/reports/m7-disaster-recovery-local-drill-2026-11-17.md`.
That drill ran on the Mac. On the parent, the same index digest is
`postgres:16.16-trixie`, which is the newest in its line and was **kept**. No
runbook pins any other image on this host. None of the parent's images are
agents-cloud product images.

## Cleanup (19:23Z)

### Rules applied

1. Run `docker image prune -f` (dangling images only). Docker skips dangling
   images that a container uses.
2. **Project build repositories** (allv, ffmail, the local-registry
   traffic-one builds): keep the newest image by created time, and remove the
   older refs in the same repository.
3. **Upstream base images**: remove an image only when a newer patch release of
   the **same line and variant** is present: node 22.x bookworm-slim, and
   postgres 16 on Debian trixie (`postgres:16` is `PG_VERSION=16.14-1.pgdg13+1`;
   `16.16-trixie` is `16.16-1.pgdg13+1`). Different major versions and
   variants were treated as separate images. See [skipped](#skipped-as-ambiguous).
4. Never remove an image whose ID is used by any container, running or stopped,
   or whose ref is a container's `Config.Image`. The plan script asserted this.
   Immediately before deletion, the in-use set was read again from
   `docker inspect` of every container (19 IDs), and no planned ID was in it.
5. Remove refs by `repo:tag` with plain `docker rmi`: no `-f`, no
   `docker system prune`, no `--volumes`.

### Deletion list

Each ref below was the only tag on its image, so each `rmi` printed both
`Untagged` and `Deleted`. All 28 refs were removed, and none is in the after
listing.

| Ref | Image ID | Created (local) | Size | Reason |
| --- | --- | --- | --- | --- |
| `allv-connector-build:release47` | `dd2ce51072c5` | 2026-11-15 11:31 | 3.24 GB | older build; kept `release48` (`50d62d0436df`, 11-15 17:35) |
| `allv-connector-build:release46` | `782625d6d56d` | 2026-11-14 23:18 | 3.15 GB | same |
| `allv-connector-build:release45` | `078522e7eea7` | 2026-11-14 18:53 | 3.06 GB | same |
| `allv-connector-build:release44` | `ca137e6c70bd` | 2026-11-14 18:02 | 2.97 GB | same |
| `allv-connector-build:release43` | `dfa5e9f1ceda` | 2026-11-14 16:55 | 2.88 GB | same |
| `allv-connector-build:release42` | `4add344549bf` | 2026-11-14 15:46 | 2.79 GB | same |
| `allv-connector-build:release41` | `925660d5c362` | 2026-11-14 14:49 | 2.70 GB | same |
| `allv-connector-build:release40` | `c4918c05cc5f` | 2026-11-14 10:06 | 2.61 GB | same |
| `ghcr.io/ccycv/allv-landing:mac29-artifacts-20261105` | `3d9b1520c54b` | 2026-11-05 09:44 | 2.58 GB | older; kept `mac29-release-20261105` (`dbac482943ad`, 09:48) |
| `ghcr.io/ccycv/allv-landing:node-security-final-20261104` | `e01f0a23ab18` | 2026-11-04 22:19 | 2.51 GB | same |
| `ghcr.io/ccycv/allv-landing:node-security-artifacts-20261104` | `924f945891a9` | 2026-11-04 22:17 | 2.51 GB | same |
| `ghcr.io/ccycv/allv-landing:node-security-20261104` | `6b00590bda37` | 2026-11-04 22:14 | 2.51 GB | same |
| `ghcr.io/ccycv/allv-landing:history-20261104` | `72de5bfed2b8` | 2026-11-04 20:58 | 2.34 GB | same |
| `allv-platform:history-1df6988` | `c6d9a70cdf12` | 2026-11-04 21:01 | 793 MB | older; kept `node22-cba65a3` (`571ff5085245`, 21:45) |
| `allv-platform:history-dbfb21e` | `7b19e12bc50d` | 2026-11-04 20:54 | 793 MB | same |
| `ffmail/dashboard-live-parity:csv-20261007-231ebfcc37e1` | `c3c4b1e9c41e` | 2026-10-07 21:12 | 639 MB | older; kept `csv-history-20261007-7a87b95fd549` (`1a7dc58f76fa`, 21:39) |
| `ffmail/dashboard-live-parity:20261007-a54ea90974f4` | `66c83b5d5f55` | 2026-10-07 19:11 | 639 MB | same |
| `ffmail/dashboard-live-parity:20261007-2d610bf05948` | `9fc618009440` | 2026-10-07 18:14 | 639 MB | same |
| `127.0.0.1:32794/traffic-one/build:11442aac…` | `3578d8daafcf` | 2026-07-11 13:05 | 92.5 MB | older image in that repo; kept its `7072c81f…` build (13:06) |
| `127.0.0.1:32775/traffic-one/build:11442aac…` | `b39546b21dd6` | 2026-07-11 12:32 | 92.5 MB | same pattern; kept `b67430d2…` |
| `127.0.0.1:32774/traffic-one/build:11442aac…` | `edad53b360c3` | 2026-07-11 12:24 | 92.5 MB | kept `fadd82aa…` |
| `127.0.0.1:32773/traffic-one/build:11442aac…` | `38f073f7137d` | 2026-07-11 12:12 | 92.5 MB | kept `ad72cebc…` |
| `127.0.0.1:32772/traffic-one/build:11442aac…` | `f266b1e46d9a` | 2026-07-11 12:08 | 92.5 MB | kept `9d840f45…` |
| `127.0.0.1:32771/traffic-one/build:11442aac…` | `ad53307dc28b` | 2026-07-11 12:03 | 92.5 MB | kept `aa5d6e18…` |
| `127.0.0.1:32769/traffic-one/build:11442aac…` | `2c621edb8f99` | 2026-07-11 11:54 | 92.5 MB | kept `8bae8231…` |
| `node:22.22.0-bookworm-slim` | `dd9d21971ec4` | 2026-02-24 | 329 MB | superseded by `node:22.23.4-bookworm-slim` |
| `node:22.22.3-bookworm-slim` | `e21fc383b50d` | 2026-06-11 | 329 MB | same |
| `postgres:16` | `4b7183ac05f8` | 2026-05-20 | 642 MB | 16.14 (pgdg13/trixie), superseded by `postgres:16.16-trixie` |

Sizes are Docker's "SIZE" column, which counts shared layers. The disk freed is
the measured `df` delta below.

**Dangling prune.** `docker image prune -f` reported `Total reclaimed space:
3.056GB` (270 `deleted:` content lines). Four dangling images remain because
containers use them:

| Image | Size | Used by |
| --- | --- | --- |
| `505a5edfd68a` | 1.9 GB | `stoic_agnesi` |
| `d84be395e8b9` | 793 MB | `keen_mccarthy` |
| `e013e867e712` | 420 MB | `traffic-one-metadata-postgres` and `traffic-one-ga-metadata-…` |
| `6a06111c3b0a` | 163 MB | two `allv-x64-stable21-clean-ubuntu*` containers |

**Build cache.** `docker builder prune -f` (default builder only) reported
`Total reclaimed space: 0B`. The cache was already 0 B. The two `docker-container`
buildx builders and their state were not touched.

### After (19:23:14Z)

| | Before | After |
| --- | --- | --- |
| `/` used (bytes) | 730,556,653,568 | 713,852,588,032 |
| `/` available (bytes) | 199,702,446,080 (186.0 GiB) | 216,406,511,616 (201.5 GiB) |
| `/` use % | 79 % | 77 % |
| Docker images (total / size) | 106 / 59.94 GB | 60 / 43.24 GB |
| Containers | 27 (8 running) | 27 (8 running), same names and states |
| Volumes | 458 | 458 |
| Build cache | 0 B | 0 B |

**Reclaimed: 16,704,065,536 bytes (15.56 GiB).** After the cleanup, `docker system
df` shows 11.78 GB of images reclaimable. That is the kept newest images and the
skipped images below, none of which a container uses.

### Skipped as ambiguous

None of these are used by a container. They are left for the user to decide:

| Image(s) | Unique size | Why skipped |
| --- | --- | --- |
| `traffic-one-e2e-proof` (23 tags), `traffic-one-build-source` (23), `traffic-one-lab-mounts` (8) | ≈ 2.2 MB each | one image ID per repository; removing tags frees nothing |
| `postgres:18.6-alpine` | 433 MB | different major version from the in-use 16/17 lines |
| `postgres` digest-only `5db6dac2ef5d` | 554 MB | digest-pulled with no tag, so "newest" can't be ordered by tag. Probably an earlier `postgres:17`; a project may pin it by digest |
| `redis:7` (Debian) | 170 MB | different variant from the in-use `7-alpine` |
| `redis:7.4.12-alpine` | 58 MB | newer than the in-use `7-alpine` (kept) |
| `redis` digest-only `7aec734b2bb2` | 61 MB | digest-only |
| `node:24.18.0-bookworm-slim` | 349 MB | created timestamp is 1970 (reproducible build), so its age can't be compared. Different major version |
| `node:22.23.4-alpine3.24` | 230 MB | different variant |
| `busybox:1.36` and `busybox:latest` | ≈ 9 MB | pinned version vs floating tag |
| `debian` digest-only `62bd423aeee9`, `ubuntu` digest-only `68ee22004a91` | 119 MB each | digest-only |
| The 8 local-registry `127.0.0.1:327xx/traffic-one/build` repos' remaining images, `127.0.0.1:32768` (single image) | ≈ 26 MB | newest (or only) in their repos |
| Single-image repos: `allv-web-source` 5.1 GB, `allv-web-build` 4.2 GB, `opensearch` 2.5 GB, `mongo:7` 1.2 GB, `mysql:8` 1.1 GB, `homevision-claude-release-smoke` 986 MB, `apache/kafka` 604 MB, `hashicorp/vault` 535 MB and other small ones | — | already "the last one" |

## virsh / libvirt survey (read-only)

Nothing under libvirt was changed. `qemu-img info` used `-U` (force-share)
because both domains are running.

### Domains

| Domain | UUID | State | vCPU | Memory | Snapshots |
| --- | --- | --- | --- | --- | --- |
| `agents-cloud-m0-01` (lab01, retained/quarantined evidence) | `7d884427-4524-4109-a73b-fc847229a72d` | running | 4 | 16 GiB | none |
| `agents-cloud-m0-02` (lab02) | `cb9d447f-5fc1-4e42-9358-4db0d7925d83` | running | 4 | 16 GiB | none |

### Pools

Both pools are `dir` pools on the parent root filesystem, so their
capacity/available figures are the shared filesystem's (912.81 GiB).

| Pool | Path | State | Autostart |
| --- | --- | --- | --- |
| `agents-cloud-m0` | `/var/lib/libvirt/images/agents-cloud-m0` | running | yes |
| `agents-cloud-m0-02` | `/var/lib/libvirt/images/agents-cloud-m0-02` | running | yes |

### Disk images (virtual vs actual)

| Domain / target | File | Format | Virtual | Allocated on disk | Possible sparse growth | Backing chain |
| --- | --- | --- | --- | --- | --- | --- |
| lab01 `vda` | `agents-cloud-m0/noble-server-cloudimg-amd64.img` | qcow2 | 24 GiB | 21.6 GiB (23,209,574,400 B) | ≈ 2.4 GiB | none |
| lab01 `vdb` | `agents-cloud-m0/data.raw` | raw (sparse) | 160 GiB | 126.6 GiB (135,973,134,336 B) | 33.4 GiB (35,825,557,504 B) | — |
| lab01 `sda` (cdrom) | `agents-cloud-m0/seed.iso` | iso | 370 KiB | 372 KiB | — | — |
| lab02 `vda` | `agents-cloud-m0-02/os.qcow2` | qcow2 | 24 GiB | 9.11 GiB (9,781,051,392 B) | ≈ 14.9 GiB | none (standalone) |
| lab02 `vdb` | `agents-cloud-m0-02/data.raw` | raw (sparse) | 96 GiB | 39.6 GiB (42,501,001,216 B) | 56.4 GiB (60,578,213,888 B) | — |
| lab02 `sda` (cdrom) | `agents-cloud-m0-02/seed.iso` | iso | 370 KiB | 372 KiB | — | — |

Total allocated: **≈ 197 GiB** (lab01 148.2 GiB, lab02 48.7 GiB). Committed
sparse growth if the guests fill their disks: **≈ 107 GiB** (lab01 35.8 GiB,
lab02 71.3 GiB).

### Unattached and stray images

- `agents-cloud-m0-02/noble-server-cloudimg-amd64.img`: qcow2, 3.5 GiB virtual
  and 593 MiB actual. It is not attached to any domain and is not a backing file
  (`os.qcow2` has no backing chain). It is the verified Ubuntu source image of
  lab02's 16 November admission (same directory as `SHA256SUMS`,
  `SHA256SUMS.gpg` and `signature.log`). It is provenance, not waste. Kept.
- Pool metadata files (not images): `containers-before.txt`, `firewall-before.json`,
  `services-before.txt`, `meta-data`, `user-data`, `SHA256SUMS`, and lab02's
  `identity.json`, `preflight.json` and `domain.xml`.
- `find / -xdev` for `*.qcow2 *.img *.raw *.vmdk *.iso` over 100 MiB (excluding
  snaps) found only the four attached images above, the unattached cloud image,
  `/swap.img` (8 GiB), and two unrelated Raspberry Pi images under
  `/opt/djistream-dev/pi-image-20261020/` (6 GiB virtual, 2.7 GiB and 1.6 GiB
  actual).

## lab02

**No payload was sent to lab02.** The existing pinned observers in
`scripts/lab/m3_lab02_qga/` (`observe-state.sh`, `observe-settled.sh` and the
others) report only `data_free_kib` of `/var/lib/agents-cloud`. None covers
`/var/lib/docker` or Docker, so the brief's condition for a lab02 Docker
listing or a `/var/lib/docker` size is not met. Whether Docker exists on lab02
is **not observed**. The retained lab02 evidence
(`docs/reports/evidence/fresh-m0-lab-02/`) shows no Docker installation step.

Known lab02 disk facts:

- Parent side (above): `vda` is 24 GiB, `vdb` is 96 GiB.
- Guest side (M5 runbook, [G3 lab02 fit](../runbooks/m5-lab02-installed-transition.md)):
  - root ext4 `vda1` is 24,694,996,480 B (about 23 GiB) and holds `/opt/agents-cloud-lab`;
  - the data XFS on `vdb` at `/var/lib/agents-cloud` had 93,848,728 KiB
    (89.5 GiB) free on 19 November;
  - the G3 image plus its floor needs 177,152 MiB (173 GiB).

## Recommendation: where ~180 GiB could come from

> **Outcome (20 November): not needed.** M5-H11 was re-decided to use no new
> host disk: the minimal-profile image (64 GiB) lives on lab02's existing data
> XFS ([runbook](../runbooks/m5-lab02-installed-transition.md#g3-lab02-fit)). Nothing below was
> carried out.

No further deletions were made. These are options only.

**What M5-H11 needs on the parent.** lab02's 16 November admission recorded
this rule in `agents-cloud-m0-02/preflight.json`:

> free ≥ existing sparse growth + new full disk sizes + 100 GiB reserve

Its values then were `free_bytes` 286,690,455,552, `old_sparse_growth_bytes`
35,825,557,504, `new_full_budget_bytes` 130,996,502,528 and
`parent_reserve_bytes` 107,374,182,400.

Applying the same rule to a new fully allocated 180 GiB raw file on the root
filesystem gives:

| Term | Bytes |
| --- | --- |
| Sparse growth of lab01 and lab02 (table above) | 114,952,753,152 (107.1 GiB) |
| New 180 GiB disk | 193,273,528,320 |
| Reserve | 107,374,182,400 (100 GiB) |
| **Needed free** | **415,600,463,872 (387.1 GiB)** |
| Free now | 216,406,511,616 (201.5 GiB) |
| **Shortfall** | **≈ 199.2 GB (185.5 GiB)** |

Even ignoring sparse growth, 180 GiB + 100 GiB reserve is 78.5 GiB more than is
free.

The options, largest first. Each needs its owner's decision:

1. **Second NVMe `nvme0n1` (931.5 GiB, unmounted NTFS / Windows).** If its
   contents are not needed, it could become a separate filesystem (or a libvirt
   pool) holding lab02's 180 GiB disk. That fits with room to spare and does not
   draw on the root filesystem's reserve at all. It would destroy whatever is on
   the NTFS partitions, so it needs an explicit owner decision. Its NTFS free
   space was not measured (not mounted).
2. **Retire lab01 (`agents-cloud-m0-01`).** It holds about 148 GiB allocated and
   carries about 36 GiB of growth commitment, so retiring it would cover about
   184 GiB of the requirement. lab01 is retained evidence under the runbooks
   (`milestone-execution-order.md`, `failed-network-witness-retirement.md`), so
   this needs its own retirement or archive review. An archive copy elsewhere
   would be needed first.
3. **Other projects on the root filesystem:**
   - `/opt`: about 130 GiB (`askio-phase1-lab` 50G, `allv-connector-lab` 44G,
     `traffic-one-managed-infra-lab` 24G, `polytrade/incoming-backups` 7.3G,
     `djistream-dev` 5.9G);
   - `/home/cristian`: 129G, including `devclash-linux-qa` 33G;
   - unused Docker volumes: 16.85 GB reclaimable, 442 of 458 volumes not attached
     to a container;
   - remaining unused Docker images: 11.78 GB;
   - stopped containers: 2.8 GB;
   - `/root/.gradle`: 6.8 GiB;
   - 14 disabled snap revisions (about 3 GiB) and the journal (1.9 GiB).

   Only items the user owns or approves should go. Together these could cover
   the gap, but not without project-data decisions.

Recommended path: option 1 if the Windows disk is expendable, since it needs no
data decisions on the shared root filesystem. Otherwise, option 2 (an archived
lab01 retirement) plus about 10–20 GiB from option 3.
