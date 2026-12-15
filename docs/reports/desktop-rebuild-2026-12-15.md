# Linux guest image rebuild, 15 December 2026

**Both templates reproduced their root and data disks byte for byte with the
guest agent from `4b4fd2469`.** The [previous builds](desktop-rebuild-2026-12-14.md)
used a different agent. Changes to file stream handling, operator repair and
recovery warranted a new build. M2-02 remains in progress. Both builders
left `qualified` and `reproducibility_verified` false.

## Release and build inputs

The [paired observation rehearsal](merged-build-2026-12-14.md#paired-observation-candidate-on-15-december)
at `4b4fd2469c6d896c8b33319b070bdc7647214b33` produced matching Linux
amd64 archives with SHA-256
`d48294c1db98447b25729aefb9d5b08e966a4238e1b534fdc2cbd59d1e0132a2`.
The staged 7,951,955-byte guest agent had SHA-256
`3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567`.

Lab02 ran kernel `6.8.0-155-generic`. The coordinator checked the source
files against the revision above and adjusted only the staging paths in
the admission scripts. All four admissions passed. The [minimal builder](../../scripts/lab/build-linux-rootfs.sh)
used `--network-rebind`. The [desktop builder](../../scripts/lab/build-desktop-rootfs.sh)
included Firefox 160.0. All runs used Ubuntu Base 24.04.5 amd64 and the
11 November 2026 Ubuntu snapshot. Each ran serially in a separate unit
and produced a fresh candidate directory on this one host.

## Candidate evidence

Times show when the monitor observed a zero exit status on 15 December UTC.
Each verifier record includes the SHA-256 of both disks, the build manifest,
the checksum list and the build log.

| Observed UTC | Template | Candidate and verifier record |
| --- | --- | --- |
| 04:24:51 | Minimal | [candidate-BQskcx6Y](evidence/desktop-rebuild-2026-12-15/check-m.txt) |
| 04:27:49 | Desktop | [candidate-nLMlpl6r](evidence/desktop-rebuild-2026-12-15/check-a.txt) |
| 04:29:26 | Minimal | [candidate-yZxuNcVl](evidence/desktop-rebuild-2026-12-15/check-n.txt) |
| 04:31:39 | Desktop | [candidate-CFjHoTuz](evidence/desktop-rebuild-2026-12-15/check-b.txt) |

The [minimal verifier](../../scripts/lab/m5_lab02/minimal-verify.sh) and
[desktop verifier](../../scripts/lab/m3_lab02_fresh/candidate-verify.sh)
returned `CANDIDATE_OK` for every run. Each checked the embedded guest
agent and enabled file stream service. Both minimal runs verified the
base signature, all three suite signatures, network rebind profile and
absence of seeded caches. The minimal records show a successful check
against the supplied agent digest without repeating its value. Both desktop runs retained 15 APT index files
and listed `hello` 2.10-3build1 without installing it.

## Disk comparison

Direct `cmp` checks matched both disks, package inventories and APT input
lists within each pair. A read-only `debugfs` check on the first root of
each pair showed `/dev/vdb /data ext4 defaults 0 0` in `/etc/fstab`.
Each data disk is 1 GiB. Both root hashes changed since the
[14 December builds](desktop-rebuild-2026-12-14.md). Each data hash
still matches its earlier template.

| Readback | Package rows | APT entries | Root SHA-256 | Data SHA-256 |
| --- | ---: | ---: | --- | --- |
| [Minimal, 2 GiB root](evidence/desktop-rebuild-2026-12-15/linux-readback.txt) | 126 | 57 | `609dac365d4c26edb3b6041c862f2f9ca577affc0c9076dab5bcdbd69d0c514d` | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |
| [Desktop, 4 GiB root](evidence/desktop-rebuild-2026-12-15/desktop-readback.txt) | 332 | 264 | `f10ad7932e77fbd05cd4d855761d9d978cbd87f45761aca0a158f956cf2c0dc4` | `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828` |

The [desktop comparator](../runbooks/desktop-comparison.md) returned **1**.
Its [result](evidence/desktop-rebuild-2026-12-15/desktop-comparison.json)
reports `identical=false` with no image, input or APT differences. Six metadata files differ.
They are the loader listing, both normalization reports, the build input
list, the manifest and the checksum list. The only differing field in
both desktop normalization reports and the minimal root normalization
report was `image_before_sha256`. Minimal data normalization matched.
Both pairs differ in the manifest's `inputs` field, checksum list and
build log. Preserve the individual records when selecting candidates.

## Lab handback

Staging waited for background package and network activity to finish.
The fresh idle check passed at 04:23 UTC. Available XFS space went from
79,108,263,936 to 72,434,102,272 bytes. After the orderly shutdown at
04:32 UTC, the parent had 124,427,018,240 bytes available and 70,424,633,344
bytes after projected active disk growth. The approved exception excluded
only the powered-off lab01 disk growth. The full inventory still failed
the capacity check. The shared gate reopened, and repeat checks confirmed
lab02 was off and the CI guest unchanged. All retained archives stayed intact.

## Remaining acceptance

For L02, bind the chosen pair to the exact release and verify the guest
protocol, writable root and data separation, desktop home placement,
package and file persistence through cold restart, unchanged template
disks and cleanup. The offline checks leave [LAB-21](../security/findings-register.md#lab-21)
and the two-host gate open. Recheck the agent and source pins if the
release changes.

## Minimal inventory retrieval

At 05:18 UTC the coordinator started lab02 again inside the approved
window. The check waited for the network dispatcher to finish and the
guest clock to synchronize. Five files per minimal build were copied
read-only and checked against the original verifier records. The package
tables retain the trailing space in each dpkg status field to preserve
their exact digests. Only those two tables use the same Git whitespace
exception as the preceding build.

After graceful shutdown, both inventory checks matched and the shared
gate reopened. Available parent storage was 124,433,551,360 bytes, with
70,431,166,464 bytes left after projected active growth. Lab01 remained
off and the separate CI guest remained running. No image was rebuilt,
installed or removed during this readback.

## Offline software inventories

The unsigned [desktop SPDX 2.3 document](evidence/rel12-desktop-4b4fd2469-2026-12-15.spdx.json)
covers the new root and its 332 Ubuntu package versions, 32 explicit
pins, Firefox 160.0, BusyBox and the guest agent. Both desktop candidates
name the exact digests of the retained package table, requested pins
and Firefox version output. The [desktop reader](../../scripts/release/desktop_guest_inventory.py)
matched those records before generating the inventory.

The [companion tool](../../scripts/release/guest_spdx.py) checks all four
pinned verifier records and reports the two root and data pairs separately
from the November kernel, Firecracker and jailer records. The
[runtime comparison](evidence/rel12-runtime-2026-12-15.spdx.json) checked
local copies of Linux guest kernel 6.1.155, Firecracker and jailer 1.16.0
against those historical hashes. It matched the local guest agent against
both new image inventories. The previous guest agent was rejected.

| SPDX output | SHA-256 |
| --- | --- |
| Minimal | `a9bc0a58114f59d532e75fdabf55ec39666ad5079bbb897ec6dec856102b83ec` |
| Desktop | `3c9cb1f32701d9bcc07381a61ec240f7aa9843221d03115e52b40cf77de7ab2b` |
| Companion | `6094871fc0a2f7eedfebadd1a4361ba209a54890d4a1a11d0010715d5556aaaf` |
| Runtime | `210cbeb845e535bccd07f987bcd900ca374f5baa636510beaeb0e46cebd7abec` |

Set `RUNTIME` to the directory containing `vmlinux`, `firecracker` and
`jailer`, and `AGENT` to the staged Linux AMD64 guest agent.

```sh
d=docs/reports/evidence
b="$d/desktop-rebuild-2026-12-15"
python3 -IB scripts/release/minimal_guest_inventory.py "$b/check-m.txt" "$b/check-n.txt" \
  --pins 384140157e471b9419275c94900600c88271100e8d492504b7d256967ebf018f \
  047de2904876497a645d6ddf701899e2a8e5b20c882fc6d6ec41dadd75f929e5 \
  --records "$b/m" "$b/n" --spdx | cmp - "$d/rel12-minimal-4b4fd2469-2026-12-15.spdx.json"
python3 -IB scripts/release/desktop_guest_inventory.py \
  "$d/desktop-rebuild-2026-12-15" "$d/m3-desktop-integration" |
  cmp - "$d/rel12-desktop-4b4fd2469-2026-12-15.spdx.json"
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-4b4fd2469
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-4b4fd2469 \
  --check-runtime "$RUNTIME" "$AGENT" | cmp - "$d/rel12-runtime-2026-12-15.spdx.json"
```

All four outputs passed SPDX 2.3 schema validation. The shared, minimal,
desktop, Android and Compose PostgreSQL inventory suites passed 36 tests
on each of Python 3.9, 3.11, 3.12 and 3.13. The checks reject replacing
any of the four verifier records with its 14 December counterpart.

The [minimal reader](../../scripts/release/minimal_guest_inventory.py)
matched the recovered [first](evidence/desktop-rebuild-2026-12-15/m/SHA256SUMS)
and [second](evidence/desktop-rebuild-2026-12-15/n/SHA256SUMS) checksum lists
and build manifests to their respective verifier pins. Both records agreed
on the package table, requested pins, APT inputs and guest agent. The
[unsigned minimal SPDX document](evidence/rel12-minimal-4b4fd2469-2026-12-15.spdx.json)
covers 126 installed Ubuntu packages, including nine explicit pins.
APT records supply archive hashes for 40 packages. The other 86 have
name, architecture and version evidence only.

No disk bytes were read during these
offline comparisons. [REL-11](../security/findings-register.md#rel-11)
and [REL-12](../security/findings-register.md#rel-12) remain open.
These documents establish neither a joint installation nor a signature.

### Optional disk verification for a retained build

When both original, unmounted image pairs are available, keep them
unchanged throughout the check. Set `MINIMAL` and `DESKTOP` to their
respective directories. Each must contain regular files named
`root.ext4` and `data.ext4`. Use the same evidence directory, runtime
and guest agent as above.

```sh
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-4b4fd2469 \
  --check-runtime "$RUNTIME" "$AGENT" --check-disks "$MINIMAL" "$DESKTOP"
```

The check streams 8 GiB across the four files and compares their sizes
and SHA-256 values with the selected build's expected sizes and paired
verifier records. It emits one unsigned SPDX document for all eight
files only after every check succeeds. Omitting `--rebuild-4b4fd2469`
selects the 14 December records. Keep each run's inputs together.

[Fixture tests](../../scripts/release/test_guest_inventory.py) cover both
record sets with small synthetic files, including a change in the last
byte of a second chunk. The original disk bytes still require a separate
check. A match does not establish signing or installed qualification.
