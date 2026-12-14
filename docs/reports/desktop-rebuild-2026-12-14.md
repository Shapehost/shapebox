# Linux guest image rebuild, 14 December 2026

**Both templates reproduced their root and data disks byte for byte with the
guest agent from `5c2bfd537`.** This resolves the [earlier agent mismatch](m2-image-review-2026-12-14.md)
for these four candidates. M2-02 remains in progress. Both builders left
`qualified` and `reproducibility_verified` false.

## Release and build inputs

Both Linux amd64 archives from the [format 4 rehearsal](format4-rebuild-2026-12-14.md#recovery-view-build)
at `5c2bfd537db82e5d2554375c400da01ce4756824` matched SHA-256
`3489696b20c852ad4b48f612ce4cd33c0c62b4db9359351f58a063c6f4810ed9`.
Each contained one regular `bin/guest-agent` entry. Both copies matched the
7,952,160-byte staged binary byte for byte. Its SHA-256 was
`7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2`.

Lab02 ran kernel `6.8.0-155-generic`. The coordinator checked the source
files against the revision above and adjusted only the staging paths in
the admission scripts. All four admissions passed. The [minimal builder](../../scripts/lab/build-linux-rootfs.sh)
used `--network-rebind`. The [desktop builder](../../scripts/lab/build-desktop-rootfs.sh)
included Firefox 160.0. All runs used Ubuntu Base 24.04.5 amd64 and the
11 November 2026 Ubuntu snapshot. Each ran serially in a separate unit
and produced a fresh candidate directory on this one host.

## Candidate evidence

Times show when the monitor observed a zero exit status on 14 December UTC.
Each verifier record includes the SHA-256 of both disks, the build manifest,
the checksum list and the build log.

| Observed UTC | Template | Candidate and verifier record |
| --- | --- | --- |
| 08:02:12 | Minimal | [candidate-BH6fBgkb](evidence/desktop-rebuild-2026-12-14/check-m.txt) |
| 08:05:21 | Desktop | [candidate-tdhycxMC](evidence/desktop-rebuild-2026-12-14/check-a.txt) |
| 08:07:19 | Minimal | [candidate-SeSdCgjl](evidence/desktop-rebuild-2026-12-14/check-n.txt) |
| 08:09:31 | Desktop | [candidate-IEfU8LvM](evidence/desktop-rebuild-2026-12-14/check-b.txt) |

The [minimal verifier](../../scripts/lab/m5_lab02/minimal-verify.sh) and
[desktop verifier](../../scripts/lab/m3_lab02_fresh/candidate-verify.sh)
returned `CANDIDATE_OK` for every run. Each checked the embedded guest
agent and enabled file stream service. Both minimal runs verified the
base signature, all three suite signatures, network rebind profile and
absence of seeded caches. Both desktop runs retained 15 APT index files
and listed `hello` 2.10-3build1 without installing it.

## Disk comparison

Direct `cmp` checks matched both disks, package inventories and APT input
lists within each pair. A read-only `debugfs` check on the first root of
each pair showed `/dev/vdb /data ext4 defaults 0 0` in `/etc/fstab`.
Each data disk is 1 GiB. Both root hashes changed since the
[13 December builds](desktop-rebuild-2026-12-13.md). Each data hash
still matches its earlier template.

| Readback | Package rows | APT entries | Root SHA-256 | Data SHA-256 |
| --- | ---: | ---: | --- | --- |
| [Minimal, 2 GiB root](evidence/desktop-rebuild-2026-12-14/linux-readback.txt) | 126 | 57 | `2adf1851c23723c3d39c4d7429ae4bedc9381e819d55304b3d27a4d45112f533` | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |
| [Desktop, 4 GiB root](evidence/desktop-rebuild-2026-12-14/desktop-readback.txt) | 332 | 264 | `c6ee7eb44eb204363e1452aea79c3be10a79171bf88f9d6cc7690c46c87dd286` | `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828` |

The [desktop comparator](../runbooks/desktop-comparison.md) returned **1**.
Its [result](evidence/desktop-rebuild-2026-12-14/desktop-comparison.json)
shows no image, input or APT differences. Six metadata files differ.
They are the loader listing, both normalization reports, the build input
list, the manifest and the checksum list. The only differing field in
both desktop normalization reports and the minimal root normalization
report was `image_before_sha256`. Minimal data normalization matched.
Both pairs differ in the manifest's `inputs` field, checksum list and
build log. Preserve the individual records when selecting candidates.

## Remaining acceptance

For L02, bind the chosen pair to the exact release and verify the guest
protocol, writable root and data separation, desktop home placement,
package and file persistence through cold restart, unchanged template
disks and cleanup. The offline checks leave [LAB-21](../security/findings-register.md#lab-21)
and the two-host gate open. Recheck the agent and source pins if the
release changes.
