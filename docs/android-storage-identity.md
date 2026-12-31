# Android root filesystem device identity

The Android candidate boots the kernel's root filesystem directly. Linux can report the mount source as `/dev/root`, even though the configured root disk is `/dev/vda`. The startup storage validator previously required the literal `/dev/vda` mount-source string, so it refused the real candidate before creating the Android container.

The fixed validator accepts either `/dev/vda` or `/dev/root` for the root ext4 mount only after checking the actual block-device identity. `/dev/vda` and `/dev/vdb` must resolve without symlinks, be root-owned block devices, and have device numbers equal to the mounted root/data filesystem identities respectively. Their major/minor numbers must also match mountinfo. Root and data must be distinct devices. Mountinfo must identify a complete filesystem root (`/`), not a bound subtree; foreign filesystems, unexpected sources and duplicate mountpoints refuse. Device nodes are inspected with `O_PATH`, without opening them for block I/O. Existing directory ownership, same-data-device and profile checks remain in force; the Android profile still specifies `/dev/vda` and `/dev/vdb`.

Actual run `android-persistent-1b0006d3fac5` reached healthy Docker startup but its Android startup service failed. Its final report records `passed=false`, readiness deadline expiry after 1024.646141 seconds, and `cleanup_verified=true`. The original failed disks remain retained beneath that report. Live read-only evidence showed `/dev/root / ext4`, which the former validator rejects. This correction does not turn that attempt into a pass; a fresh candidate and actual cold-reopen acceptance are required.

Validation before publication: native `go test -race ./internal/androidruntime` passed (1.205s); Linux ARM64 static test compilation and `git diff --check` passed. Portable tests cover both accepted source spellings and wrong device numbers, foreign filesystem/source, subtree bind roots, missing/duplicate mounts and shared root/data. Linux-only tests additionally inspect real regular files, symlinks and (when root with CAP_MKNOD) block versus character devices, mismatched mounted identity and foreign node ownership. Actual Linux execution is recorded below; fresh guest acceptance remains pending.

On 15 November 2026, exact source `f851d96ca0f94da127daffc2bdcf4c23122ca262` passed all four selected `TestStorage` suites on the isolated Ubuntu 24.04 AMD64 lab as root, without skips. The execution included real CAP_MKNOD block/character device checks, aliases, wrong mounted-device identity, foreign ownership and mountinfo refusal cases. The static test binary SHA-256 `3268f1d20ccf0ba0c4396d723116a8f112dedb449a4de536fa77c794904bcd83` was verified before execution. The test ran under a bounded systemd unit with 512 MiB memory, 100% CPU quota, a 120-second timeout and PrivateTmp. Private evidence: `agents-cloud-tools/storage-f851-linux.log`. Exact source review found no blockers. These tests verify the device validator, not a rebuilt guest's Android startup or cold-reopen behavior.

## Readiness observation uses the same storage identity

The managed controller's readiness observer independently checked the root mount
source and still required literal `/dev/vda` after the startup correction. The
readiness path now requires `androidruntime.VerifyStorageMounts` on the same
mountinfo bytes before it can credit storage. This shared verifier checks actual
root/data filesystem device IDs against real, root-owned, non-symlink block
nodes and exact ext4 mount identities. A missing verifier or rejected device
identity keeps readiness at `storage`; a `/dev/root` label alone is insufficient.
The declared profile remains `/dev/vda` and `/dev/vdb`.

The observer also recognizes a fixed set of kernel pseudo-filesystem mounts at
exact guest targets, without permitting those filesystems at arbitrary writable
paths or treating a different disk as a covered writable layer. This preserves
the existing refusal of foreign writable filesystems, unexpected nested Android/data mounts
and overlay upper/work directories outside the fixed data disk.

Native runtime/protocol race checks passed (1.209s and 1.205s). Linux/amd64 test
compilation passed; actual Linux readiness regression and a fresh candidate boot
remain pending. The earlier failed startup reports remain preserved. These source
changes do not qualify cold Android startup, two/100-cycle persistence, or Android
product APIs.


The actual guest mount table from cold candidate `6bf8778` was subsequently
compared against the correction. All eight added pseudo-filesystem target/source
pairs match: `securityfs`, `selinuxfs`, `hugetlbfs`, `debugfs`, `fusectl`, `pstore`
and `bpf` use their own names as sources; the fixed `autofs` target uses
`systemd-1`. The exact non-secret mount table is retained in
`internal/guestprotocol/testdata/android-captured-mountinfo.txt`, including
`254:0` `/dev/root` and distinct `254:16` `/dev/vdb`. A regression exercises the
complete captured table, failed identity verification, a foreign writable disk,
and altered pseudo-filesystem target/source. This comparison is source evidence;
it does not modify the frozen candidate or prove a fresh readiness pass.

## Installed Android mounts

On 29 December 2026 the installed guest reached the container stage, then
remained at storage until the cold readiness deadline. The guest inventory
and Docker configuration passed. In the container, Android mounted
`/system/etc` at `/etc` and projected the same filesystems at other paths.
The previous observer rejected these mounts. Two reads yielded the same
21 guest rows and 81 container rows after replacing runtime identifiers.

The observer now checks one private (`rprivate`) Docker data bind. For
the image pinned by `androidruntime.ImageID` it also requires the following
layout inside the container.

* The root overlay matches the guest's merged layer on the data disk,
  including its device, upper directory, work directory and filesystem
  options. The `/etc` and flattened APEX mounts use this overlay.
* The user-0 data, profile and media mounts project specific directories
  from the same ext4 disk as `/data`. The two empty-file mounts also
  come from this disk.
* The user, installer, Android-writable and storage views of emulated
  storage share one FUSE device and the observed mount options. Each has
  data-disk mounts for both `Android/data` and `Android/obb`. The
  pass-through path must also map to the data disk.

Each mount must have the expected parent in its own namespace. Mount IDs
and line order can change. Incomplete views leave readiness at `storage`
so the next observation can retry. A new image or changed layout needs
a fresh comparison. The [Linux regression](../internal/guestprotocol/android_installed_mounts_linux_test.go)
replays the anonymized tables through the first boot query. A live boot,
resume and fork still have to establish Android behavior and persistence.

Root reviewed exact source `2180259ded586acbea0e1f765db4066104aea850` with no
blocking findings. Actual Linux/arm64 execution of `^TestAndroid` passed all nine
top-level tests without skips, including the complete captured mount table and
identity-refusal readiness paths. The executed test binary SHA-256 was
`f345e104577f801155989e580d7c211e7f332e7ef73b8e5191c542e7c3dc85cc`.
Private evidence is retained at
`$HOME/.local/share/agents-cloud-readiness-2180259-6xe8t_33`
(`linux-root.log` and `result.json`); the result records exit 0, removal of the
owned test container and preservation of the original containers. This supersedes
the pending Linux regression statement above. It does not qualify an actual
Android guest cold boot or the managed two/100-cycle runtime gates; the frozen
candidate and earlier failed startup evidence remain unchanged.

## Frozen cold run remains failed

The unchanged `6bf8778` candidate run `android-persistent-17d7caae612c`
terminated with exit 1 and `Product Android readiness deadline exceeded` after
1034.960953 seconds. Its harness reports `passed=false` and
`cleanup_verified=true`; parent containers, services, firewall hash/normalization
and VM UUID matched the pre-run baseline. Private evidence is retained at
`$HOME/.local/share/agents-cloud-android-cold-6bf8778-kphp_obf`, including
`qga-state.json`, `terminal-report.log`, `startup-followup.log`,
`live-startup-observation.json` and the parent before/after records.

The guest startup service separately failed with only `Android startup
unconfirmed` after approximately 333 seconds. Its precise failing stage remains
unknown: startup discards child stderr and returns the same error for multiple
operations. Later read-only diagnostics raced normal cleanup and found the cgroup
already gone; the candidate was not restarted. The fixed static readiness defect
(`/dev/root` identity and kernel mount coverage) is independently established by
source and captured mount evidence, but is not an established cause of this
startup-service failure. Stage-specific sanitized startup diagnostics are a
separate next change. Neither this terminal failure nor successful fixture cleanup
grants cold, two-cycle or 100-cycle Android acceptance.
