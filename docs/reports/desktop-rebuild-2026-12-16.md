# Linux guest images, 16 December 2026

The [agent review](m2-image-review-2026-12-16.md) found that the previous
images contained an older agent. M2-02 remains open. This build uses
`099cfea86a52a515d07a9c2e60eaacddbbc9894c` on lab02 with kernel
`6.8.0-155-generic`. The two Linux amd64 format 4 archives built with
Go 1.27.3 matched at SHA-256
`a0d3596f40858b3aa12c26033bad0fba0a73458e9649ed35453768eec35fdb84`.
Both Ed25519 signatures verified over the [release domain and manifest](../../internal/release/archive.go).
The first manual check omitted the domain prefix and was rejected.
Independent reads matched all 17 regular files per archive against the
signed names, modes, sizes and digests. The 7,952,131-byte guest agent
matched `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c`.
These signatures use a disposable lab key.

## First minimal build

The parent had 123,366,940,672 bytes available immediately before lab02
started. The full capacity check refused. Excluding only future growth
of the powered-off lab01 under the six-hour exception left 69,364,555,776
bytes projected free. The first guest preflight stopped before staging.
The next passed with the guest clock synchronized. The staged build tools
matched the selected revision. Only staging paths changed in admission.

At 09:04:22 UTC the first minimal build exited successfully with the
network rebind profile. The [verifier record](evidence/desktop-rebuild-2026-12-16/check-m.txt)
for `candidate-u9YLNuHQ` confirms the embedded agent, signed Ubuntu
snapshot, file stream service and disk sizes. Compared with [15 December](desktop-rebuild-2026-12-15.md#candidate-evidence),
the root digest changed and the data digest stayed the same. A single
build cannot establish reproducibility. The candidate is unqualified.

## Agent comparison after the acceptance changes

At `07ba3d795af42322325a3ce9be2a5b31576f2674` the
[agent build command](m2-image-review-2026-12-16.md#source-checks)
using Go 1.27.3 and GOAMD64 v1 produced the same size and SHA-256
as the signed input above. A byte comparison with the agent staged
for the replacement Android build passed. This covers the agent only.

## First desktop build

At 09:30:08 UTC the monitor observed a successful exit for
`candidate-SDjdN59j`. The [desktop verification record](evidence/desktop-rebuild-2026-12-16/check-a.txt)
confirms the embedded agent, enabled file stream service, 15 retained
APT indexes and checksum list. The 4 GiB root digest changed from
[15 December](evidence/desktop-rebuild-2026-12-15/check-a.txt).
The 1 GiB data digest matched. This first check covers image contents
only. No desktop session or guest workload ran.

## Second minimal build

At 09:36:33 UTC the monitor observed a successful exit for
`candidate-csNuiDcw`. Its [verification record](evidence/desktop-rebuild-2026-12-16/check-n.txt)
and the first minimal record report the same root and data digests.
Each candidate passed its own checksum and embedded agent checks.

## Comparison and independent disk checks

At 09:52:12 UTC the second desktop build exited successfully.
Its [verifier](evidence/desktop-rebuild-2026-12-16/check-b.txt) checked
`candidate-mk6JG2Yw`. The [minimal](evidence/desktop-rebuild-2026-12-16/linux-readback.txt)
and [desktop](evidence/desktop-rebuild-2026-12-16/desktop-readback.txt)
comparisons used `cmp` on each root disk, data disk, package table and
APT input list. Each matched its independently built counterpart. Both
root filesystems specified `/dev/vdb /data ext4 defaults 0 0` in fstab.

| Template | Root SHA-256 | Data SHA-256 |
| --- | --- | --- |
| Minimal | `40d9f2abdf6ded3617bce615cb9a16b92a5b9dad31c36e15511a053a76864596` | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |
| Desktop | `25d83c153ba03debefb1f9ae817bbc10de23c53c74e8a6a96b68a2b56c193916` | `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828` |

The [desktop comparison](evidence/desktop-rebuild-2026-12-16/desktop-comparison.json)
returned 1. Six metadata files differed, including the loader report,
normalization records and dependent checksums. The only differing
normalization field was `image_before_sha256`. Image, input and APT
difference lists were empty. The complete candidate directories differ.
Both builders left qualification and reproducibility flags false.

After all four units exited, a separate read-only pass rehashed 16 GiB
across the eight files plus four manifests and checksum lists. It checked
file identity before and after each pair, exact sizes, EOF, ownership,
mounts and the corresponding verifier digests. All matched. The private
comparison record has SHA-256
`dd61b6eb0217232656e064108c1a1cf5364afbf280a9dd9a8b7c91a24c8bbd3a`.
The public records do not contain disk bytes.

## Inventory replay

The [minimal inventory](evidence/rel12-minimal-099cfea86-2026-12-16.spdx.json)
uses both retained package tables. The [desktop inventory](evidence/rel12-desktop-099cfea86-2026-12-16.spdx.json)
checks the retained desktop package records against both new builds.
The [disk companion](evidence/rel12-disks-099cfea86-2026-12-16.spdx.json)
uses receipt hashes and the historical runtime record.
The [runtime comparison](evidence/rel12-runtime-2026-12-16.spdx.json)
separately verified the retained Linux 6.1.155 kernel, Firecracker
and jailer 1.16.0 and the staged guest agent. No joint installation ran.

From a trusted checkout, replay the evidence with the following commands.
For the last check set RUNTIME to the directory containing the three
runtime files and AGENT to the verified guest executable.

```sh
d=docs/reports/evidence
python3 -IB scripts/release/test_guest_inventory.py
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-099cfea86 \
  | cmp - "$d/rel12-disks-099cfea86-2026-12-16.spdx.json"
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-099cfea86 \
  --check-runtime "$RUNTIME" "$AGENT" | cmp - "$d/rel12-runtime-2026-12-16.spdx.json"
```

All 44 inventory tests passed. The four Linux documents and the
[AMD64 Compose inventory](rel12-compose-postgres-2026-12-14.md#amd64-image-readback-on-16-december)
passed SPDX 2.3 schema validation. The 14 and 15 December runtime checks
reproduced the historical documents using their respective agents.

## Lab handback

Lab02 started at 08:53 UTC and returned to `shut off (shutdown)`
before the 09:54 UTC parent checks. No builder, VMM or candidate mount
remained active before shutdown. All 98 capacity readings in the four
monitor logs, collection and return logs met the approved limits. The
lowest free and projected values were 123,069,136,896 and 69,069,905,920
bytes respectively. The exception excluded only future lab01 growth.
Lab01 remained off. The separate CI guest remained running and the
32 archive markers were preserved. The parent and guest inventory
matched twice after shutdown. The shared gate and backup reopened.
[Installed persistence checks](m2-image-review-2026-12-16.md#installed-evidence-still-needed)
and independent host qualification remain open.

## Joint runtime and disk verification still required

The separate disk readback and runtime comparison above did not produce
an eight-package SPDX document. On an authorized offline host, identify
the four original candidate directories from their build records. Keep
the disks unmounted and read-only. Each directory must contain regular
files named `root.ext4` and `data.ext4`. Check the two independent sets
in this order, without reusing a directory for the second run.

| Set | Minimal directory | Desktop directory |
| --- | --- | --- |
| First | `MINIMAL_M` = `candidate-u9YLNuHQ` | `DESKTOP_A` = `candidate-SDjdN59j` |
| Second | `MINIMAL_N` = `candidate-csNuiDcw` | `DESKTOP_B` = `candidate-mk6JG2Yw` |

Set those four variables to the corresponding absolute paths. Use the same
`RUNTIME` and `AGENT` as in [inventory replay](#inventory-replay) and an
empty output directory `OUT` outside the inputs. From the trusted checkout,
run both comparisons and require identical output.

```sh
set -eu
d=docs/reports/evidence
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-099cfea86 \
  --check-runtime "$RUNTIME" "$AGENT" --check-disks "$MINIMAL_M" "$DESKTOP_A" \
  > "$OUT/first.spdx.json"
python3 -IB scripts/release/guest_spdx.py --companion "$d" --rebuild-099cfea86 \
  --check-runtime "$RUNTIME" "$AGENT" --check-disks "$MINIMAL_N" "$DESKTOP_B" \
  > "$OUT/second.spdx.json"
cmp "$OUT/first.spdx.json" "$OUT/second.spdx.json"
```

Each run streams 8 GiB of disk bytes. The verifier holds both directories
and all four disk files open during hashing and rechecks their identities
and names. These observations cannot prove continuous immutability or
independent build provenance. Validate the matching document against SPDX
2.3 and record its SHA-256 and both input sets. Expect the kernel,
Firecracker, jailer, guest agent and four disks. Keep the unsigned result
separate from the [signature rehearsal](rel12-inventory-signature-2026-12-16.md).
The earlier signatures do not cover this document. Installed qualification
and production signing remain open.
