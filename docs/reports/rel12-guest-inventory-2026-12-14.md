# REL-12 offline guest dependency inventory

The [inventory](evidence/rel12-guest-inventory-2026-12-14.json) describes the
retained [13 November Ubuntu candidate](m3-owned-guest-pty-2026-11-13.md).
It contains 126 installed package versions, including nine explicit pins.
The builder's APT list supplies archive hashes for 40 of the packages.
The other 86 have only dpkg name, architecture and version evidence.

| Component | Recorded version | Evidence |
| --- | --- | --- |
| Ubuntu Base | 24.04.5 amd64 | [Candidate manifest](evidence/m3-owned-guest-pty/images/candidate-HyMlpykt/build-manifest.json) and base archive pin |
| Guest kernel | 6.1.155 | [Acquisition record](../../scripts/lab/artifacts.json) matched to the guest kernel digest |
| Firecracker and jailer | 1.16.0 | [Version output](evidence/fresh-m0-lab-02/firecracker.json) matched by each executable's digest |

The [reader](../../scripts/release/guest_inventory.py) compares package
records with the requested pins, checksum list and build manifest. It matches
both ext4 normalization results with the candidate provenance and the
[smoke receipt](evidence/m3-owned-guest-pty/service-split-939e8ab6f236.json).
It recomputes the receipt and host generation digests before matching the
external runtime records. The guest kernel version comes from the acquisition
filename. The host kernel version in the receipt describes a different system.

## Challenge and snapshot consistency

The [reader](../../scripts/release/guest_inventory.py) now checks that
the operation ID, challenge ID and acceptance identify one run. Both
epochs must be positive signed 64-bit integers and match. It checks the
receipt version, profile and helper against the host generation. For the
archived UTC timestamps it preserves nanosecond precision and checks
the challenge window, increasing start and finish times, the two-minute
duration limit, the five-second clock allowance and a positive acceptance
lifetime. See [qualification acceptance](../../internal/enrollment/qualification.go)
and [smoke evidence](../../internal/hostruntime/generation.go).
These historical checks do not authorize reuse of an expired receipt.

Both this inventory and the [paired minimal comparison](rel12-minimal-2026-12-14.md)
now share a check against the [nine pinned Ubuntu indexes](../../scripts/lab/linux_snapshot_pins.json).
Each of three suites requires its InRelease, main and universe records.
The check also rejects unexpected InRelease entries. The original
inventory matched all nine hashes.

Before the change, 16 inconsistent smoke records and 11 altered snapshot
lists produced inventories in isolated tests. The [regressions](../../scripts/release/test_guest_inventory.py)
recompute the enclosing receipt or checksum digest. All are now refused.
A positive control at the exact duration and clock limits passed. One
additional nanosecond of clock difference failed.

## Reproduction

Run from the repository root with Python 3.9 or later. No network, guest boot,
mount or signing key is needed. The reader accepts the archived Ubuntu base
profile and the original service-split JSON field order. It reads only fixed
filenames under the supplied candidate, the three explicit JSON inputs
and the repository's reviewed snapshot pins.
Use a trusted local evidence directory.

```sh
d=docs/reports/evidence/m3-owned-guest-pty
python3 -I -B scripts/release/guest_inventory.py \
  "$d/images/candidate-HyMlpykt" "$d/service-split-939e8ab6f236.json" \
  scripts/lab/artifacts.json docs/reports/evidence/fresh-m0-lab-02/firecracker.json \
  | cmp - docs/reports/evidence/rel12-guest-inventory-2026-12-14.json
python3 -I -B -W error scripts/release/test_guest_inventory.py -v
python3 -I -B -W error scripts/release/test_minimal_guest_inventory.py
python3 -I -B -W error scripts/release/test_desktop_guest_inventory.py
```

All 18 tests across the three suites passed on Python 3.9.6, 3.11.15,
3.12.13 and 3.13.13. Each interpreter reproduced the original inventory
byte for byte. The tests check deterministic
output, substitutions, ambiguous package and JSON records, mismatched pins,
non-installed packages and unsafe or oversized inputs. Output SHA-256 was
`5d345712338a60d8dddd45aa1b7f76393b9bcb0018643371302eda7aa22a5e56`.

## Limits

This unsigned historical report checks consistency among retained records.
It cannot authenticate the records or verify the absent disk images, binaries,
deb archives or distribution signatures. The original smoke receipt has
`ready=false`. The report provides no current qualification or release
authorization. [REL-12](../security/findings-register.md#rel-12) stays open
for installed guest coverage and signing. The [Compose PostgreSQL inventory](rel12-compose-postgres-2026-12-14.md)
has separate development evidence. Release archive contents and verification are
unchanged.

## Supplemental disk and runtime inventory

At `9aa34be8f` the [SPDX renderer](../../scripts/release/guest_spdx.py)
produced a separate unsigned document from five retained records.
It lists both minimal and desktop root and data disks from the December
paired builds, plus kernel 6.1.155, Firecracker 1.16.0 and jailer 1.16.0
from the November inventory. No relationship asserts that these seven
artifacts were installed together.

```sh
python3 -IB scripts/release/guest_spdx.py --companion docs/reports/evidence
```

The 5,259-byte SPDX 2.3 output has SHA-256
`6038dfc5a9fce7dbaa828b7fb04f7689f15570cd9f2323b5a6133b5f4f42e6c2`.
Independent comparison matched both receipts for each disk pair and
all three runtime hashes. Schema validation passed. All 23 tests passed
on Python 3.9, 3.11, 3.12 and 3.13, including refusal of each changed
input with empty stdout. The earlier guest and development PostgreSQL
documents still reproduce byte for byte. No installed disk was read
and no signing key was used. REL-12 remains open.

## Local runtime comparison

At `efd1a501fd571dbeb0f05b46c88217038046e072`, Go 1.27.3 rebuilt the
Linux AMD64 guest agent. Its 7,952,160 bytes hashed to
`7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2`,
matching both December image inventories. Each inventory's root hash
matched the corresponding paired build records. The cached kernel
(44,279,576 bytes), Firecracker (3,527,104 bytes) and jailer (2,181,256
bytes) matched the November runtime hashes.

Build the agent in the checkout above. Set OUT to an empty temporary
directory and set RUNTIME to the directory containing the three
cached files named `vmlinux`, `firecracker` and `jailer`. Run the comparison
from the checkout containing the [four-package SPDX document](evidence/rel12-runtime-2026-12-14.spdx.json).

```sh
GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 go build -mod=readonly \
  -trimpath -buildvcs=false -ldflags=-buildid= -o "$OUT/guest-agent" ./cmd/guest-agent
python3 -IB scripts/release/guest_spdx.py --companion docs/reports/evidence \
  --check-runtime "$RUNTIME" "$OUT/guest-agent" |
  cmp - docs/reports/evidence/rel12-runtime-2026-12-14.spdx.json
```

Python 3.9, 3.11, 3.12 and 3.13 produced identical output with SHA-256
`9f6f11df3fe52e89397f8942480594c64991eb93c4932b8f47e3ee55da360697`.
All 28 inventory tests passed on each version. The automated runtime
test uses synthetic files. The local comparison used actual binaries. The document passed
SPDX 2.3 schema validation. No disk bytes were read. The second Paris
drill used a different minimal root despite the matching guest agent.
This unsigned comparison leaves installed verification and signing open.
