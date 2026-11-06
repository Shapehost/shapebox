# Android kernel candidate

Prepared 6 November 2026. Root subsequently built the pinned kernel in the isolated VM and passed Linux boot/vsock/block smoke; the coordinator performed no remote mutations. ReDroid, Android snapshot recovery and production security remain unqualified.

## Pinned inputs

Use the source version matching Firecracker 1.16.0's supplied configuration, as a separate candidate from the existing working Linux 6.1.155 artifact:

- Official [Amazon Linux source](https://github.com/amazonlinux/linux/tree/b0247852c90459c6b671d5f8305e091a01896677), tag `microvm-kernel-6.1.167-27.319.amzn2023`, resolved commit `b0247852c90459c6b671d5f8305e091a01896677`. The script fetches the named tag and rejects any different resolved commit.
- Official [Firecracker v1.16.0 config](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.1.config), SHA-256 `adbc70ab5e89213ba00594b12d25e09bdf8bb1ed3c252d7449326bb14c22963b`, checked before use.
- The config header names the matching 6.1.167 Amazon Linux release. Firecracker's [kernel policy](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/docs/kernel-policy.md) does not guarantee arbitrary upstream builds. This pinned source/config pair still needs lab qualification.
- [ReDroid requirements](https://github.com/remote-android/redroid-doc/blob/eba9a489990f3f558b7115f25fdc782d610ee8ad/deploy/README.md): Binder/binderfs, ashmem or memfd, IPv6, ION or DMA-BUF heaps, and 4KiB pages. The delta selects built-in Binder/binderfs, memfd, DMA-BUF system heap and preserves IPv6. x86_64 uses 4KiB base pages. The eventual container must use the tested memfd setting.

Git object identity pins source; this is not a claim that a source archive signature was verified. The alternative upstream 6.1.155 archive SHA-256 was researched from kernel.org but is deliberately not used, because matching the Firecracker Amazon Linux configuration is preferable. No existing kernel file is replaced.

## Resource admission and commands

Run only in `agents-cloud-m0-01`, never the LAN parent. The script rejects other hostnames/architectures, requires the existing dedicated `/var/lib/agents-cloud` mount, at least **20GiB free there** and **10GiB MemAvailable**. These are conservative admission budgets, not measured final build footprints. Source checkout and objects may take several GiB; debug build products can consume substantially more. The 64GiB data filesystem must retain room for subsequent checkpoint artifacts. Do not expand the VM or consume parent stores to bypass admission.

Install dependencies only in the isolated VM after root checks its current state:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends build-essential git curl ca-certificates flex bison libssl-dev libelf-dev bc python3 xz-utils
sudo /bin/bash /opt/agents-cloud-lab/repository/scripts/lab/build-android-kernel.sh
```

The repository path in the last command is a staging example: root must use the actual reviewed copied script path. Host tools include systemd-run, timeout, findmnt, coreutils and Perl, normally present on Ubuntu. No dependency installer is embedded in the build script.

The build runs as a transient systemd service with **2 CPU equivalents**, **8GiB memory**, **zero swap**, **128 tasks**, **one-hour overall maximum** and whole-cgroup termination. `make -j2 vmlinux` additionally has a 45-minute limit; fetch has a ten-minute limit. One invocation creates a new unique directory under `/var/lib/agents-cloud/kernel-builds`; failed attempts remain for diagnosis. Source checkout, olddefconfig and compilation are all under the service's limits. Root must preserve ample free disk during the run; this is an admission check, not a filesystem quota.

Toolchain identity is recorded. Stable build timestamp/user/host/version reduce incidental variability, but byte-identical reproducibility across compiler versions is not claimed. Pin the Ubuntu compiler/package versions before adopting a release artifact. A killed/OOM service may not execute the EXIT trap; capture `systemd-run` exit status and journal as well as `build.log` and any `exit-code` file.

## Review and acceptance

Prepared script: [build-android-kernel.sh](../../scripts/lab/build-android-kernel.sh). Static syntax check: `bash -n scripts/lab/build-android-kernel.sh` passed. Root built the candidate in5m58s and passed Linux-only smoke `m0-f5d6208e55f44bcc`, recorded in the [receipt](../reports/evidence/m0-android/kernel-linux-smoke.json). Candidate kernel SHA-256: `f585d4bf80d5e70d3edc060ba1888d4c42e8893ab9f5d5b02b73d3fb826231e0`. ReDroid boot/display and Android checkpoints have not run.

On success inspect `SHA256SUMS`, `candidate.json`, `source-commit.txt`, `compiler.txt`, `final.config` and `build.log`. Keep the known-working 6.1.155 kernel and root images unchanged. Import the candidate under a new name and hash; first repeat jailed Linux boot, real guest-agent vsock, block persistence and cleanup tests. Then prepare a sufficiently sized Linux/container rootfs, use the pinned ReDroid image, and validate boot_completed, Binder services, screenshot/input and application state. Only then attempt Android full checkpoint/restore and counted cycles. No successful compile alone closes M0-06.

## Next: small Docker-capable inner rootfs and offline image import

Recommended candidate is a **4GiB ext4 root disk** with Ubuntu Base Noble, systemd, the existing static guest agent, iproute2/iptables, procps, util-linux, e2fsprogs and Docker Engine packages. Keep the root ceiling at 8GiB; measure installed size before creating it and reject a >3GiB populated tree for the initial 4GiB image. Android data and Docker/containerd state belong on a separate data disk, initially budgeted at 8GiB subject to measured expanded image size and import headroom. These are planning allocations, not tested fits. Account for root+data copies in checkpoint disk admission.

Canonical's [Ubuntu Base release index](https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/) currently supplies `ubuntu-base-24.04.5-base-amd64.tar.gz`; [published SHA256SUMS](https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/SHA256SUMS) gives `e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86`. Verify that checksum and the detached checksum signature with the trusted Ubuntu image signing key before extracting. No base archive has been downloaded here.

Build under a fresh private mount namespace in the isolated outer VM, with package-service starts suppressed by `policy-rc.d` and private `/proc`, `/sys`, `/dev` mounts that are cleaned on failure. Install `systemd-sysv`, the listed utilities and version-pinned Docker packages using the [official Docker Ubuntu repository](https://docs.docker.com/engine/install/ubuntu/); record exact package versions and repository metadata. Docker supports Noble. Prefer packages for dependencies and service definitions; static Docker binaries are documented for testing but still require operating-system utilities. Do not start an outer Docker daemon to prepare the image. Do not bind the outer host's Docker socket or state into the rootfs.

Configure guest init to mount the designated data device before Docker/containerd and the guest agent's Android operations. Bind or configure `/var/lib/docker` and `/var/lib/containerd` under `/data/runtime/`, Android `/data` under `/data/android/`; bound journal/log storage on the same captured disk. Keep `/run` and temporary sockets ephemeral. Use classic `overlay2` explicitly if choosing Docker's classic image store, then verify `docker info` reports the intended driver/backing filesystem; otherwise configure and capture the containerd image-store paths explicitly. Do not rely on a version-dependent default.

The inspected pinned Firecracker config already enables cgroups, namespace types, seccomp, bridge/veth, IPv4 netfilter/NAT and OverlayFS. This is a promising prerequisite check, not proof that dockerd/runc work. Verify cgroup v2 mounts, `docker info`, a tiny pinned test container, storage placement and guest-agent availability before acquiring or loading ReDroid. Keep host isolation in the outer network namespace; guest Docker firewall rules are internal to the guest.

For offline import, use daemonless Skopeo in a bounded project-owned staging directory in the outer VM. [Skopeo copy](https://github.com/containers/skopeo/blob/main/docs/skopeo-copy.1.md) can copy the pinned registry image to a Docker archive without executing it:

```sh
skopeo copy --override-os linux --override-arch amd64 \
  docker://docker.io/redroid/redroid@sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191 \
  docker-archive:/PROJECT-STAGING/redroid14.tar:redroid-m0:14-pinned
sha256sum /PROJECT-STAGING/redroid14.tar
```

This is container-image offline import; a Docker archive is deliberately used because `docker load` is its supported interface, rather than assuming a raw OCI-layout archive is interchangeable. Save the registry manifest/config digest and archive hash in the acquisition receipt. Insert the verified archive into `/data/import/` while the data disk is detached and unmounted from any microVM, then within the guest run `docker image load --input /data/import/redroid14.tar`. Check loaded image ID against the recorded config digest and run by that ID; `docker load` need not preserve registry RepoDigests. Archive conversion is not a claim of preserved registry manifest identity. [Docker load documentation](https://docs.docker.com/reference/cli/docker/image/load/) describes the supported archive interface.

Do not run privileged ReDroid until the kernel Linux smoke and the container prerequisite tests pass. Initial Android can run with no external network; publish any ADB socket only to guest loopback, enable software rendering and memfd, and inspect `sys.boot_completed`/Binder/display through the guest channel. Preserve all acquisition/build failures. Expanded image size and actual dockerd/Android startup remain unverified. The prepared builder below implements signature checking, pinned Docker versions and candidate boot units; the builder has now executed successfully; inner-guest startup remains under test.

### Prepared rootfs builder

[build-android-rootfs.sh](../../scripts/lab/build-android-rootfs.sh) now prepares candidate root/data images without starting Docker or a container on the builder. Root reviews and runs it only inside the isolated VM:

```sh
sudo /bin/bash /REVIEWED-PATH/build-android-rootfs.sh /PATH/TO/STATIC/guest-agent
# Or seed an already acquired, hash-verified Docker archive:
sudo /bin/bash /REVIEWED-PATH/build-android-rootfs.sh /PATH/TO/STATIC/guest-agent /PATH/redroid14.tar ARCHIVE_SHA256
```

It requires 24GiB free data disk and6GiB available RAM, then caps the build at4GiB RAM/no swap, two CPUs,256 tasks and40minutes in a private mount namespace. It creates fresh 4GiB root/8GiB data images, rejects an oversized root tree/archive, preserves package metadata/versions, pins Docker29.9.3 and containerd2.4.2-3, and checks the Ubuntu Base and Docker repository key hashes. Version strings were checked against official Docker Noble package metadata on6November. Other Ubuntu package versions are recorded rather than frozen, so this is reproducible input provenance for a candidate, not a complete hermetic build.

The base byte hash is checked against the recorded official checksum; the builder now also requires successful detached signature verification using only distribution-installed Ubuntu archive/cloudimage/cdimage keyrings and requires the signed checksum entry to match the pin. This check subsequently passed in the first candidate build; install the trusted Ubuntu keyring package in the isolated builder if absent. Apt authenticates repository packages through its configured signing keys. The new Docker key bytes are separately hash-pinned. The script does not weaken signature checking or run an installation convenience script.

The guest uses systemd, `/dev/vdb` mounted at `/data`, Docker/containerd state linked under `/data/runtime`, the guest agent enabled over vsock and bounded volatile journald/container logs. Docker is configured for classic overlay2 explicitly. The build records optional archive provenance and seeds it into `/data/import/`; it does **not** import it automatically at boot or run ReDroid. DNS is deliberately a placeholder until the guest network configuration is installed. First boot must check Docker startup and all mount placement before loading the archive. A4GiB root fit and8GiB data import fit remain runtime checks; expanded image layers can exceed compressed archive size.

`bash -n scripts/lab/build-android-rootfs.sh` and `git diff --check` passed. Root subsequently built `candidate-FcK1wftP` successfully in53seconds and verified the Ubuntu checksum signature. First inner-guest systemd/Docker/import smoke is running; no completed Android result is claimed. The kernel itself subsequently compiled successfully and passed the separate [Linux-only smoke](../reports/evidence/m0-android/kernel-linux-smoke.json); this does not imply Docker or Android readiness.

### Prepared daemonless acquisition helper

[acquire-redroid.sh](../../scripts/lab/acquire-redroid.sh) requires Skopeo installed in the isolated builder and16GiB free data disk, then applies2GiB RAM/no swap, one CPU,128 tasks,20minutes and4GiB-per-file caps. It uses an empty authfile for public anonymous retrieval, verifies the exact registry manifest hash/config reference, copies to Docker archive and checks its image config bytes/platform. It never extracts or executes the container.

A direct read-only registry metadata check confirmed expected loaded image ID `sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392`, referenced by manifest `sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191`. Both manifest and config SHA-256 were recomputed from registry bytes; the image is Linux/amd64 with one layer (873,334,931 compressed bytes). The helper preserves manifest/acquisition receipt/archive SHA256. After guest `docker load`, require `docker image inspect --format '{{.Id}}' redroid-m0:14-pinned` equals that config digest before running. Do not use mutable tag matching or assume archive RepoDigests survive.

Root reports daemonless acquisition `redroid14-xdD3tSBc` completed successfully with pinned manifest/config checks. The archive and rootfs remain unqualified for Android until inner Docker import and ReDroid boot/display complete.

The first inner-guest boot exposed a missing rootfs dependency: systemd waited for device units despite kernel block devices being present. With `--no-install-recommends`, installing `systemd-sysv` did not ensure udev was included. The builder now explicitly installs `udev` so device discovery can drive `/dev/vdb` mount dependencies and serial-device units. Root will preserve the failed attempt and build a new candidate; the initial image must not be relabelled as passing guest startup. `bash -n` passed after the dependency correction.

The udev-corrected candidate `candidate-asdNVE5k` has been built and its first guest startup/import phase is running. The builder now also explicitly includes Ubuntu `adb` with its package-managed dependencies for the next candidate, allowing a real guest-loopback ADB handshake and screencap without a custom wire implementation. This future package change is not present in `candidate-asdNVE5k` and does not relabel its provenance. Official [ReDroid deployment instructions](https://github.com/remote-android/redroid-doc/blob/eba9a489990f3f558b7115f25fdc782d610ee8ad/deploy/README.md) require a separate ADB client; the [Ubuntu package](https://packages.ubuntu.com/noble/adb) supplies the client and dependency graph. Root will build it after the current prerequisite phase passes.

Inner Docker prerequisite work exposed missing nftables families in the first candidate: `CONFIG_NF_TABLES_IPV6` and `CONFIG_NF_TABLES_INET` were disabled despite legacy IPv6 iptables/NAT symbols being enabled. The next kernel builder revision explicitly enables and asserts built-in `NF_TABLES`, `NF_TABLES_IPV6` and `NF_TABLES_INET`. Root will create a new candidate and preserve the original Linux-smoke kernel. This is a kernel capability correction, not a relaxation of outer network isolation; explicit IPv6 denial tests remain required. `bash -n` passed; the new kernel is not yet built or runtime-qualified.

The nftables correction also enables `NFT_MASQ`, which the pinned base config disabled. Assertions cover existing built-in `NFT_COMPAT`, `NETFILTER_XTABLES`, `NF_CONNTRACK`, `NF_NAT`, `NFT_CT` and `NFT_NAT` so the candidate's Docker nftables dependencies are checked after `olddefconfig`. These additions came from peer inspection of the pinned kernel Kconfig and direct base-config verification; they still require a fresh boot and actual Docker IPv4/IPv6 rules test.

## Latest candidate evidence before incremental review

The nftables-complete kernel `candidate-2MYjkvxR` built successfully, SHA-256 `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f`. Separate Linux boot/vsock/block smoke passed in `m0-dbb0002b3ef74b93`; [receipt](../reports/evidence/m0-android/kernel-nft-linux-smoke.json). This supersedes the earlier kernel as the current Android candidate while preserving its provenance and known-working Linux6.1.155 rollback. It is still not an Android-qualified profile.

The adb-enabled rootfs `candidate-S9a2cuv2` built in37.948seconds. Earlier default phase [`android-52f3dcf509cd`](../reports/evidence/m0-android/android-52f3dcf509cd.json) passed Docker/data/runtime path assertions, then hit the180-second image-import timeout after approximately160CPU-seconds of progress. Root started a full Android attempt with the new kernel and a bounded600-second import-progress budget, without concurrent builds. Its outcome is pending. The previous timeout remains a counted failure, not a successful import. Other preserved startup/probe attempts are `android-b1f16475787e`, `android-c07bf2ecef7c` and `android-d32d853858f2` in the same evidence directory.

Next acceptance is successful offline image import with exact image ID, then real loopback ADB, boot_completed, Binder service availability and software-rendered screenshot/input. Android checkpoint and100-cycle evidence remain later gates. These documented attempts do not establish full M0 or the original two-dedicated-host qualification.
