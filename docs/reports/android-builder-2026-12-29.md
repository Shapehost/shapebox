# Android build and coordinator replay on 29 December 2026

**B.1 and B.3a passed for `4328c71c157462e79cd441763a595cd52b09c832`.**
The coordinator verified the fresh candidate `candidate-HhKzHJPb` and
replayed the earlier candidate against its own release. Both returned
`qualified: false`. The [first installation](android-qualification-2026-12-29.md)
stopped before enrollment when the helper missed its startup deadline.
The [AMD pilot](android-qualification-amd-2026-12-29.md) later verified
the installed smoke receipt and registered a pending template for the
fresh release. The 100 managed cycles remain open.

## Release and handoff

The Linux AMD64 coordinator built the [format 4 release](../runbooks/release-n-format4.md)
with Go 1.27.3. The two verifier binaries matched, as did both sets of
signed release artifacts. The disposable lab key stayed in the offline
container. The release verifier rejected a wrong version. The dry upgrade
check refused to run without configuration.

The coordinator compared all 19 transferred files with the sender's
checksums before running the relocated verifier. The reconstructed record
matched the separately retained stdout byte for byte. Extraction verified
17 files, rejected the wrong version and removed scratch. GNU cpio checked
the initrd member list and the embedded bootstrap against the release.

| Release evidence | SHA-256 |
| --- | --- |
| B.1 stdout | `b7782de83443cf2d9b5d7556709b975d55500fd85589a062b1d4456a5af808a4` |
| Sender inventory | `90a5f497e215b45607cf84618e25905eba4746e49b7809742d4db0127fb3a58a` |
| Release archive | `b744cb495f4cc867725dd633354aac7f95d561f8ef4d66193f08211657bfa4eb` |
| Guest agent | `29821ebf1cf4e04d70fef3aa13985a0bdb587dc677687d7f79e615faea78c343` |
| Generated initrd | `2c4129ff4dda193eec315ff980878603454f724c78e2c5685ca2742c368130ed` |
| Planner stdout | `55de713cea70173e6818d2e54f2138c8d22770cdc2e2ddd07f9fa425cce8b4db` |
| Plan | `1a8b7afd790524492d39a17343743e23747c2c5fec99a8ebeb1f64f38fb14819` |
| Disposable builder | `2c25fecef1c64e41e66a05877c7087b7642b8cda74eacdd3b1b5a13c2cb5eaa5` |

The [disposable planner](../runbooks/release-n-lab02-install-tooling.md#prepare-a-disposable-android-build-guest-offline)
changed only the identity and invocation guard. A separate Mac checkout
at the same revision reproduced the script and plan from the two
independently pinned stdout files.

## Candidate and disk checks

The initial VM boot attempt wrote neither disk. Selecting the OS disk
explicitly brought up the guest. The inventory matched the builder, kernel,
ReDroid archive, text IME, BusyBox, release guest agent and launcher probe.
The guest had 7,727,243,264 bytes of memory available and 41,982,984,192
bytes free on its dedicated data volume. Both admission checks reported
the same boot ID and the six reviewed build inputs.

The package manager reported root downloads where its sandbox user lacked
access, and a terminal logging error involving `/dev/pts`. The build exited
successfully. The guest verified all 14 manifest rows. The coordinator
matched the generated builder hash and reconstructed the exact candidate
receipt using the directory name from the build log.

A separate KVM guest on the same lab host used a read-only copy of the
build volume. It reproduced the receipt and read the agent back from the
unmounted root disk. Both the 4 GiB root and 8 GiB data filesystems passed
`e2fsck -fn`. Read-only inspection also matched the Android profile, text IME,
BusyBox and the ReDroid archive.

The receiver streamed the manifest and all 14 payloads into a
1,049,333,019-byte gzip archive. It wrote `SHA256SUMS` first and sorted
the payloads by name. A separate streaming check compared the complete
compressed digest, member names, disk sizes and every payload hash with
the retained evidence. No expanded Android disk went to the workstation.

| Candidate evidence | SHA-256 |
| --- | --- |
| Candidate receipt | `f0bb7dd7fc88e5ca09c31ebd03b10d8a6e9695c68d73c83ff5e02e804f64468a` |
| Coordinator verification | `7e6874b69ef65a1382215eb0731760b51f613e1de4f121a1ca6e9d3caa27d45b` |
| Root readback | `888c0e36372d899b0650ddaecfecdfc2bfb092edc675aaf227373cb3354d00ae` |
| `candidate.tar.gz` | `a7cbf7abc397b8e775365a786c800e507d4ba3a03d1f3d1ea632c836f474ba22` |
| `root.ext4` | `d13bfffeb4477eb5f5762ab9f43915ab4354c183758ba2d132947a6d8cfeb1f6` |
| `data.ext4` | `decc1198555a20ea3bb085af89ed9d269bbb7b47a3f1ccfaaffa8f513e3e8cbc` |
| `SHA256SUMS` | `8443b0d471623ceb1a522dfb26d028d4f6529ceee4d8bfdd4309db475ba668ca` |
| `android-profile.json` | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |

## Earlier candidate replay

The earlier candidate, `candidate-ONkUraMj`, used the 28 December build.
The coordinator recovered the original B.1 files for
`b2cde99f3c1ebbfae2500b30498692f254cf1298` and matched the separately
recorded build and plan digests. Both the original and relocated B.1
checks reproduced the saved record. The original plan, manifest and
candidate receipt passed the complete coordinator comparison. A separate
read-only guest rechecked all 14 rows, reproduced the receipt and verified
the agent inside the earlier root disk.

| Earlier evidence | SHA-256 |
| --- | --- |
| B.1 stdout | `e30e1b3047162cee4ef5ec0228a4403e6f697fc48a81ddd6aeb68e282f604739` |
| Plan | `2bf6d56412860d75a1fe02e7c7b28533bd5c75d40f10181abac125c830712d0f` |
| Candidate manifest | `e6f66fa9df5146314622dd4310c6134f2c384566c6bd80aac6cad644d552fd0f` |
| Candidate receipt | `d2fb25d9fcb96a909b626a4445e681fea59ea115e678799daebc7fa5b95264a0` |
| Coordinator verification | `0326aab5709af5380386e5bcb81da65a6d1c38123e36f338526ef1f6a5eff1f6` |

The releases contain identical guest agents. The new release rejected the
earlier plan because its release inputs differed. The new plan rejected the
earlier manifest because its builder hash differed. Each check exited 2
with empty stdout. The release checker also rejected the earlier B.1
record digest against the new files.

## Ubuntu package inventory

Select this transfer explicitly with the
[inventory reader](../../scripts/release/android_guest_inventory.py).

```sh
python3 -IB scripts/release/android_guest_inventory.py --build-date 2026-12-29 "$transfer"
```

The unsigned SPDX document lists 136 Ubuntu packages recorded at build
time. It does not establish final installation status, package architecture
or the contents of ReDroid.

| Package evidence | SHA-256 |
| --- | --- |
| `packages.tsv` | `c97ae07e861c6532c3e31508b3ca887ebd48a5829245c1fe470d7276ae750fbf` |
| SPDX JSON with trailing newline | `2a4195647e16177c216c33f4f1d11c4407db004fd3cf177f8e18bf6a3434bbe1` |
