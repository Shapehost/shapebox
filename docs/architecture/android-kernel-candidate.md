# Android lab candidate and qualification

Updated6November2026. The isolated lab has passed the first full Android14 boot, Binder/pressure/LMKD checks, real loopback ADB handshake and decoded software-rendered screenshot. Run [`android-7411828a221f`](../reports/evidence/m0-android/android-7411828a221f.json) passed in141.431707seconds with cleanup verified. Root visually confirmed the [720×1280 screenshot](../reports/evidence/m0-android/android-7411828a221f.png) contains a rendered launcher, wallpaper, readable status bar and icons; the [separate visual-review record](../reports/evidence/m0-android/android-7411828a221f-visual-review.json) binds that observation to its hash. Input and selected state persistence across same-container restart subsequently passed; Android full-VM/checkpoint/100-cycle qualification remains open.

## Current profile and evidence

All runtime work stays inside `agents-cloud-m0-01`; existing LAN-parent applications remain untouched. The Android microVM has2vCPUs/4GiB RAM, a4GiB ext4 root disk and8GiB ext4 data disk. Jailer imposes6GiB memory/no swap, two CPU equivalents and2048tasks. It is networkless externally; container networking and ADB remain inside the guest. Known-working Linux6.1.155 inputs remain separate rollback artifacts.

The current6.1.167 candidate enables Binder/binderfs, memfd, DMA-BUF system heap, IPv6, nftables IPv4/IPv6/inet families, masquerading and the required conntrack/NAT/compat flags. Guest boot arguments include `psi=1`, because this kernel compiles pressure-stall information but disables it by default. The harness checks pressure interfaces and LMKD health; kernel symbols alone are not runtime readiness.

Ubuntu Base24.04.5, systemd/udev, the static guest agent, Ubuntu ADB and Docker29.9.3/containerd2.4.2-3 form the rootfs. Docker uses overlay2/cgroupv2. `/dev/vdb` mounts at `/data`; Docker and containerd state resolve under `/data/runtime/`, Android writable data under `/data/android/`. Container logs are bounded and volatile journald is capped. The ADB client service uses `adb -L tcp:5037` and must prove an actual127.0.0.1 listener; the hostname-qualified syntax rejected by this ADB build is not used. Container ADB is published only to guest loopback.

The [candidate input receipt](../reports/evidence/m0-android/candidate-inputs.json) records compiler/package versions, exact file hashes, Ubuntu signature status and registry/archive identity. Source/config pinning and recorded package versions support candidate provenance; the Ubuntu dependency set is not a hermetic package snapshot and byte-identical compiler-independent builds are not claimed.

| Input | Pin |
|---|---|
| Amazon Linux source | Tag `microvm-kernel-6.1.167-27.319.amzn2023`, commit `b0247852c90459c6b671d5f8305e091a01896677` |
| Firecracker1.16 base config SHA-256 | `adbc70ab5e89213ba00594b12d25e09bdf8bb1ed3c252d7449326bb14c22963b` |
| Current nftables-capable kernel SHA-256 | `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f` |
| Ubuntu Base24.04.5 amd64 SHA-256 | `e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86` |
| Docker repository key SHA-256 | `1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570` |
| ReDroid14 amd64 registry manifest | `sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191` |
| Expected loaded image/config ID | `sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392` |
| Verified Docker archive SHA-256 | `caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8` |

Ubuntu checksum signature verification passed against distribution-installed keyrings, signer `843938DF228D22F7B3742BC0D94AA3F0EFE21092`. The source Git commit is pinned; no source-archive signature claim is made. ReDroid's old14.0.0 image is an experimental compatibility input, not a security-freshness endorsement.

## Pipeline and resource limits

The scripts reject other hostnames/architectures and require the dedicated lab data mount. Root stages the reviewed repository inside the isolated VM and installs build prerequisites there only. No script starts Docker on the builder or executes downloaded containers outside the inner guest.

| Stage | Admission and enforced bounds | Output |
|---|---|---|
| `build-android-kernel.sh` |20GiB free data disk,10GiB available RAM;2jobs/2CPUs,8GiB/no swap,128tasks,1hour service/45minute make | New retained source/config/compiler/kernel directory |
| `acquire-redroid.sh` |16GiB free disk;1CPU,2GiB/no swap,128tasks,20minutes,4GiB per output file | Daemonless Docker archive, verified registry/config identity and hashes |
| `build-android-rootfs.sh` |24GiB free disk,6GiB available RAM;2CPUs,4GiB/no swap,256tasks,40minutes/private mount namespace | New4GiB root/8GiB data images and package/signature manifests |
| `android_smoke.py` | Per-run jail/cgroup, explicit command/output/deadline bounds | Stage-specific receipt and scoped cleanup; optional verified imported cache |

Disk admission is not a filesystem quota. Keep headroom for image copies/checkpoints; preserve failed build directories and service exit/journal evidence. Run expensive builds/imports sequentially when needed to keep measurements meaningful and resource usage within the outer VM budget.

From the reviewed repository directory inside the lab, example commands are:

```sh
sudo bash scripts/lab/build-android-kernel.sh
sudo bash scripts/lab/acquire-redroid.sh
sudo bash scripts/lab/build-android-rootfs.sh \
  /opt/agents-cloud-lab/guest-agent-clock \
  /var/lib/agents-cloud/android-imports/redroid14-xdD3tSBc/redroid14.tar \
  caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8
sudo python3 scripts/lab/android_smoke.py \
  --image-dir /var/lib/agents-cloud/android-images/candidate-S9a2cuv2 \
  --prepare-cache
sudo python3 scripts/lab/android_smoke.py \
  --image-dir /var/lib/agents-cloud/android-images/candidate-importedbbad07fcc4a9 \
  --cached-import --android
```

Build commands create fresh unique paths; replace example candidate paths with their actual reported outputs. The harness expects the reviewed kernel at `/var/lib/agents-cloud/artifacts/vmlinux-6.1.167-android-nft-candidate` and verifies its pinned hash. Kernel promotion to that candidate path is a deliberate root integration step after Linux boot/vsock/block smoke; it does not replace the existing Linux kernel.

The rootfs builder can run without an archive argument for a base-only image. For Android import, use the already hash-verified archive. Skopeo uses an empty authfile and verifies manifest/config identity; `docker load` runs only inside the guest. The loaded image ID must match the pinned config digest; archive RepoDigests are not presumed preserved.

`--prepare-cache` cannot be combined with `--android` or `--cached-import`. It verifies import, stops Docker/containerd, checks inactive services, syncs and publishes matching root/data images with metadata and checksums. The root-owned read-only cache is an imported disk baseline, **not** a RAM/device checkpoint. `--cached-import --android` verifies cache metadata/kernel/image identity and uses fresh writable copies, skipping repeated expensive imports. ReDroid uses software rendering and the tested memfd setting. ADB listener, Android properties/Binder, screenshot decode and input must pass independently.

## Attempt history

All entries are from6November; source hashes and full diagnostics live in the linked receipts. Failures remain counted.

| Attempt | Observed result and correction |
|---|---|
| Initial kernel `candidate-duOUl7bX` | Built in5m58s; [Linux smoke passed](../reports/evidence/m0-android/kernel-linux-smoke.json). Later Docker work exposed missing nftables families. |
| [`android-b1f16475787e`](../reports/evidence/m0-android/android-b1f16475787e.json) | Guest readiness timed out120s; missing udev prevented systemd device-unit readiness. Builder now installs udev explicitly. |
| [`android-d32d853858f2`](../reports/evidence/m0-android/android-d32d853858f2.json), [`android-c07bf2ecef7c`](../reports/evidence/m0-android/android-c07bf2ecef7c.json) | Bounded Docker probes failed; diagnostics/minimal-field queries and readiness retries were corrected. |
| Kernel `candidate-2MYjkvxR`, rootfs `candidate-S9a2cuv2` | nftables-complete kernel [Linux smoke passed](../reports/evidence/m0-android/kernel-nft-linux-smoke.json); ADB/udev rootfs built in37.948s. |
| [`android-52f3dcf509cd`](../reports/evidence/m0-android/android-52f3dcf509cd.json) | Docker/data paths passed; import exceeded180s while making CPU/disk progress. Added bounded import-progress budget. |
| [`android-561ec96f0001`](../reports/evidence/m0-android/android-561ec96f0001.json) | Import completed in about418.4s; container start failed because compressed logging disallows `max-file=1`. Corrected to2. |
| [`android-1a581a4278cd`](../reports/evidence/m0-android/android-1a581a4278cd.json) | Cache preparation passed:383.625s import/402.067s total, exact image ID, Docker/data paths and cleanup. `android_requested=false`. |
| [`android-40a2d3535221`](../reports/evidence/m0-android/android-40a2d3535221.json) | Reached boot_completed1, Binder checks and720×1280 geometry; failed ADB service listener. Cleanup passed. [LMKD diagnostics](../reports/evidence/m0-android/android-40a2d3535221-lmkd.txt) motivated explicit `psi=1`. |
| [`android-e595de93e475`](../reports/evidence/m0-android/android-e595de93e475.json) | ADB journal rejected hostname-qualified listener syntax; changed to `-L tcp:5037` while retaining explicit127.0.0.1 listener assertion. Listener syntax corrected; subsequent attempt is recorded below. |
| [`android-366a43a0ac02`](../reports/evidence/m0-android/android-366a43a0ac02.json) | Corrected ADB daemon listener worked; an8-second startup property command timed out. Readiness now records/retries command timeouts within the unchanged180-second overall budget; the following attempt passed. |
| [`android-7411828a221f`](../reports/evidence/m0-android/android-7411828a221f.json) | Passed Android14 boot_completed1, Binder, pressure some/full, LMKD running, real loopback ADB and decoded720×1280PNG;141.431707s total, cleanup true. Separate visual review confirmed rendered home UI. |

The prepared cache is `/var/lib/agents-cloud/android-images/candidate-importedbbad07fcc4a9`. Near import completion, data usage reached approximately4.45GB with archive and expanded image both present; that is not an application-growth capacity promise. The parent preservation recheck retained8baseline containers,55services and normalized firewall rules.

## Remaining acceptance

M0-06 first-profile boot/ADB/software-display acceptance now has a passing receipt. Screenshot SHA-256 is `46852e222a267bf2dd452e0fb8830cc06f83801c1c12c13f53bbd7ff274bf11a` (685,912PNG bytes). The harness receipt correctly retains `visual_reviewed=false`; the separate subsequent review record establishes the human-visible rendering observation without rewriting the original receipt. The [input/container-persistence increment](../reports/m0-android-input-persistence-2026-11-06.md) subsequently passed with settled visual evidence; its forced stop after sync is not a general application-durability claim. Next qualify Android coordinated RAM/device/all-writable-disk checkpoint, clock/session recovery, failure cases and100counted cycles. The original independent dedicated-host/compatibility gates remain open; nested-lab success does not replace them.

Primary input references: [Amazon Linux source](https://github.com/amazonlinux/linux/tree/b0247852c90459c6b671d5f8305e091a01896677), [Firecracker1.16 config](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.1.config), [kernel policy](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/docs/kernel-policy.md), [ReDroid requirements](https://github.com/remote-android/redroid-doc/blob/eba9a489990f3f558b7115f25fdc782d610ee8ad/deploy/README.md), [Ubuntu Base](https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/), [Docker Ubuntu installation](https://docs.docker.com/engine/install/ubuntu/), [Skopeo copy](https://github.com/containers/skopeo/blob/main/docs/skopeo-copy.1.md), [Docker load](https://docs.docker.com/reference/cli/docker/image/load/).
