# Linux guest image reproducibility, 13 December 2026

**Both desktop builds produced byte-identical root and data images. Both minimal builds did too.** This addresses [BRW-02](../security/findings-register.md#brw-02) for the recorded inputs. The builders deliberately leave qualification and reproducibility flags false. This comparison adds external evidence. It does not change those flags or establish an installed desktop session.

## Environment and inputs

The renewed Linux window used the documented lab02 domain, verified by UUID and guest hostname. The parent had nested AMD KVM enabled and 145,425,575,936 bytes available before startup. The 100 GiB reserve remained intact at the recorded checks. Lab01 remained off and the CI guest stayed separate. Lab02 started from power off into kernel 6.8.0-155-generic with synchronized time, KVM, no pending reboot, no running Firecracker workload and XFS project quotas on the data disk. The guest had 92,510,068,736 bytes free on that disk before the builds and 85,835,841,536 after them.

Two Linux amd64 release builds from `c5297202a140194afa2a66867bea76f1374f9085` used the [format 4 procedure](../runbooks/release-n-format4.md) and a single disposable signing key. The offline recheck matched the build record. Archive SHA-256 was `e9f5882c680a58edf8cc96de601bafcc1b3d403b9bb5c46c93c695a9ac6ab660`. All four builds used the extracted guest agent with SHA-256 `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff`. The separately built guest bootstrap produced a 6,441,472-byte initramfs with SHA-256 `0a0b4e02cacde12ca64b00dd78b1fea6f062d997169530268320e0e187f04c4d`. It was not booted in this comparison.

The coordinator used strict parent SSH verification and the UUID-bound guest agent to stage only the non-secret builder inputs and guest binary. Each transfer wrote a private temporary file, verified exact size, owner, mode and digest, then linked without replacement. This one-off transfer did not use the loopback TLS fixture or install any services. Each build started in a new private directory with a distinct bounded systemd unit, fresh downloads and no seeded package cache. The runs shared the same host, pinned builder, Ubuntu 24.04.5 base and Ubuntu snapshot dated 11 November 2026.

## Results

| Template | First run | Second run | SHA-256 of both root images | SHA-256 of both data images |
|---|---|---|---|---|
| Desktop | [E2S7M92c](evidence/desktop-rebuild-2026-12-13/check-a.txt) | [9b24I0jb](evidence/desktop-rebuild-2026-12-13/check-b.txt) | `bcc0556417215f1d307e5faa48262baae8df3a552eaa85322f0c172b35c6db31` | `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828` |
| Minimal with network rebind | [oZhF8uI2](evidence/desktop-rebuild-2026-12-13/check-m.txt) | [StF3iKCN](evidence/desktop-rebuild-2026-12-13/check-n.txt) | `0a240a18817227aac515e04b95462935bfdbfdb55fecae844c1702967ced1323` | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |

- The [desktop verifier](../../scripts/lab/m3_lab02_fresh/candidate-verify.sh) and [minimal verifier](../../scripts/lab/m5_lab02/minimal-verify.sh) returned `CANDIDATE_OK` for both runs of each template. Offline readback checked the embedded agent, enabled file-stream service and template-specific prerequisites. Fifteen APT index files were present in each desktop. Both listed hello 2.10-3build1 without installing it. Both minimal runs checked the rebind unit, network profile, base signature and three suite signatures.
- Direct `cmp` checks passed for all four pairs of disk files. The desktop root is 4 GiB, the minimal root 2 GiB and each data disk 1 GiB. Reading the two templates' fstab files with debugfs showed the persistent ext4 mount at `/data` on `/dev/vdb`. The desktop home is under `/data/home/desktop`. The root is a separate writable disk.
- The [desktop comparison](evidence/desktop-rebuild-2026-12-13/desktop-comparison.json) from [the comparator](../runbooks/desktop-comparison.md) at `3b7b48a85` returned **1**. The disk, package and input differences were empty. The metadata differed. Comparing loader output after replacing hexadecimal addresses made the listings equal. Only that listing's hash changed in the build input list. The normalization reports differed only in pre-normalization hashes for both desktop disks and the minimal root. Those differences propagate to the manifests and checksum lists. The original files were preserved.
- Desktop package inventories had 332 rows and 264 APT input entries. Minimal inventories had 126 rows and 57 entries. Each pair matched within its template.

The fresh release still needs runtime qualification, package installation through the guest, display and file assertions, persistence through restart and cleanup. BRW-06, LAB-01, LAB-21 and TST-013 remain outstanding. Recheck the guest agent and any affected pins before reusing this evidence with later source changes.
