# LW18 pre-install inventory

This [read-only collector and offline verifier](../../scripts/lab/lw18_inventory.py)
covers part of the [hardware worksheet](../reports/hardware-admission-2026-12-13.md)
for a future disposable Ubuntu 24.04 x86_64 server. Only synthetic tests have
run. No host is admitted. No pin, lab hold or installation changes.

## Scope and prerequisites

Use the [LW18 gates](lw18-two-host-lab.md#0-human-gates) and a reviewed
[lab identity](../../scripts/lab/lab_identity.py) before capture. The collector
requires root and checks the existing hostname and SMBIOS pair twice. The
offline verifier separately checks the captured pair against the reviewed
`lab_identity.py` table even when the supplied evidence pins match. No new
physical host is pinned. Keep both Python files in a trusted, protected
directory and record their digests with the run. Use CPython 3.12 with the
host's standard Ubuntu util-linux and dpkg tools.

The profile covers a **blank, directly attached PCIe NVMe namespace** of at
least 500,000,000,000 bytes. It requires the kernel's direct controller
namespace path, an unambiguous OS disk and distinct device and serial
observations. A single partitioned OS disk with an LVM root can qualify
for this inventory check. Choose the namespace using the provider's physical
inventory. The collector checks the controller path and absence of kernel
holders twice. The verifier compares the kernel device name, number and
reported bytes against sysfs sectors of 512 bytes, even on a 4 KiB drive.
It refuses missing or ambiguous serials and recognized virtual hardware
indicators. A PCIe interface and a plausible model string alone cannot
establish local physical backing.
A repeated device in the tree, RAID or multipath ambiguity, a mounted data
disk, a partition table, children, swap or a filesystem signature requires
manual review. Do not clear anything to pass this check. Repeat on a
replacement or reboot before provisioning. Once provisioned, follow LW18
for the separate mounted XFS, reflink, quota and reserve observations.

## Private capture on an authorized future host

Run in a new private evidence directory. Substitute the reviewed disk name
without a device path. The collector writes only standard output. The shell
creates the evidence file. Keep the receipt and its authenticated digest
separately. Preserve failures and discard partial output as verification input.

```sh
umask 077
set -C
python3.12 -IB "$TOOLS/lw18_inventory.py" capture "$DISK" > inventory.json &&
  sha256sum inventory.json
```

The current receipt uses `lw18-preinstall/v2`. Version 1 lacks the PCI
vendor, sector count and full dpkg status. Retain any earlier capture
unchanged and collect a fresh receipt for this verifier.

The receipt includes hostname, SMBIOS and boot identities, BIOS, processor
flags and microcode, topology, memory, OS, kernel build, on-disk kernel
SHA-256, cgroup mount type, NVMe controller and block tree, and the package
list with versions, architectures and installation states. It hashes each
text observation. Only a digest of the kernel command line is retained
because arguments can contain secrets. Record any separately reviewed
sanitized flags in the worksheet. The collector checks the block tree,
package listing, on-disk kernel hash and CPU 0 microcode again before
emitting a receipt. A change stops capture.
These readings cannot provide an atomic snapshot. Keep serials, mount
paths, package lists and raw identifiers private.

## Review the historical boot workaround

Before leaving the authorized host, use the separately authenticated digest
of this boot's inventory. Run in the same private directory with the
same protected tools, restrictive umask and shell overwrite protection.

```sh
python3.12 -IB "$TOOLS/lw18_inventory.py" boot-review inventory.json "$INVENTORY_SHA256" > boot-review.json &&
sha256sum boot-review.json
```

Record the result and its digest alongside the inventory. The command
checks the inventory structure, pinned host, boot identity and current
command line digest. It emits only the inventory digest, scope,
`no_kvmapf_marker` and `admission: false`. It never prints the boot arguments.
Keep the [offline verification](#offline-verification) step below.

A true result flags the historical [REL-09](../security/findings-register.md#rel-09)
text for review, including underscore spellings and embedded matches.
A substring can occur inside a value. A false result means neither spelling
occurred in the recorded command line. Neither result proves the running
kernel's behavior or resolves the earlier hang. Record the reviewer's
explanation before matrix sign-off. Do not copy the workaround into a
new profile on the strength of the [77-cycle run](../reports/m5-checkpoint-io-reliability-2026-11-15.md#terminal-failure-of-the-fresh-no-kvmapf-run).
If the inventory and the current boot differ, preserve the old evidence
and capture a fresh inventory under the normal prerequisites.

## Compare the boot layout on the same boot

The [Paris worksheets](../reports/lw18-paris-inventory-2026-12-16.md)
retained different command-line digests. Those hosts have been released.
The digests alone cannot establish what differed. On future pinned hosts
with a single `root=UUID=` argument, run this optional check before
leaving each host. Keep the original marker check and exact inventory
digest comparison.

Prepare one independently reviewed boot template for the intended pair.
In the expected command line replace only the root filesystem UUID with
the literal ASCII text `{ROOT_UUID}`, making the argument
`root=UUID={ROOT_UUID}`. Preserve the exact order, spaces and final LF.
Use the SHA-256 of those bytes for both hosts. Keep the template private.
Never build it from either observation or put raw boot arguments on the
command line.

```sh
umask 077
set -C
python3.12 -IB "$TOOLS/lw18_inventory.py" boot-template-review \
  inventory.json "$INVENTORY_SHA256" "$TEMPLATE_SHA256" > boot-template.json &&
  sha256sum boot-template.json
```

The check requires the pinned host and boot, the exact recorded kernel
command line and two matching UUID readings for the mounted root from
`findmnt`. Only one space-delimited root argument with that lowercase
UUID is supported. Quoting, escapes, nonprintable or non-ASCII bytes,
a standalone `--` and ambiguous root arguments require separate review.
The output contains the two supplied digests, the comparison scope,
`matches` and `admission=false`. A successful command can report
`matches=false`. Treat that result, a refusal or a missing record as
unresolved.

Verify both receipt digests and their respective inventory bindings.
Two matches against the same approved template with different original
command-line hashes isolate the byte difference to the root UUID.
This check cannot establish effective boot behavior, image provenance,
physical device ownership or checkpoint compatibility.

## Offline verification

Prepare an independent reviewed JSON file with exactly three objects.
Authenticate the file's SHA-256 out of band. Do not derive expected hashes
from the inventory or artifact directory being checked.

- `host` contains strings named `hostname`, `uuid`, `boot`, `serial`, `release`,
  `kernel_sha256`, `cmdline_sha256`, `bios_vendor`, `bios_version`,
  `firmware_rev`, `microcode`, `model`, `pci_vendor` and `disk_bytes`.
  Supply the reviewed data drive model, lowercase PCI vendor ID with a
  `0x` prefix and capacity as a decimal byte string. Use the separate
  machine and boot review,
  expected boot arguments including the final newline for hashing, and
  authenticated kernel image bytes. The serial and firmware revision refer
  to the data controller. Use the sysfs spelling of microcode. Trim surrounding
  whitespace from text pins.
- `packages` maps each exact package name to a two-string array containing
  version then architecture. Include `linux-image-RELEASE`, `linux-modules-RELEASE`,
  `linux-firmware` and either `intel-microcode` or `amd64-microcode`. Replace
  RELEASE with the full running kernel release. Use the signed Ubuntu package
  indexes to bind each name, version and architecture to its archive hash.
  The four packages must each have one `install ok installed` or
  `hold ok installed` record. The verifier requires `amd64`, allowing
  `all` for `linux-firmware` only.
- `artifacts` maps the four package names with `.deb` appended, `os.img` and
  `bios.bin` to lowercase SHA-256 values. Place those six regular files under
  those fixed names in a trusted private directory. Use the original OS
  provisioning image and matching vendor BIOS update with authenticated
  provenance. A missing original leaves verification incomplete.

```sh
python3.12 -IB "$TOOLS/lw18_inventory.py" verify inventory.json "$INVENTORY_SHA256" \
  pins.json "$PINS_SHA256" "$ARTIFACTS"
```

The verifier rehashes the six files and compares installed package identities
with the supplied metadata. It checks the byte count, size and change time
while hashing each file and checks that its path still names the same device
and inode at the end of the read. Keep the directory protected throughout
the procedure. The verifier trusts the independent metadata review. It
does not authenticate signatures, unpack archives, attest installation of
an OS image or BIOS, or establish that a kernel on disk is the running image.
A successful summary has `admission=false`. Compare the kernel package hashes
across hosts and keep the full reviewed pins with both records.

Separate evidence remains necessary for physical ownership, absence of remote
backing or other users, destruction authority, power independence, boot
provenance, KVM parameters and API, network and NIC firmware, workload capacity
and restore compatibility. Never derive a checkpoint class from this inventory.

## Compare two verified inventories offline

Supply both sets of five verification inputs. Each inventory and its pin
file need separate authenticated digests. Both hosts must already appear
in the reviewed lab identity table. This command makes no host connection.

```sh
python3.12 -IB "$TOOLS/lw18_inventory.py" compare \
  --first "$A/inventory.json" "$A_INVENTORY_SHA256" "$A/pins.json" "$A_PINS_SHA256" "$A/artifacts" \
  --second "$B/inventory.json" "$B_INVENTORY_SHA256" "$B/pins.json" "$B_PINS_SHA256" "$B/artifacts"
```

The command verifies each input set and refuses a repeated hostname, SMBIOS
UUID or boot ID. Every whole disk, including spares, needs a distinct
serial within its host and across the pair. The check
ignores surrounding whitespace and case. At the top level, only a
loop device named `loopN` with major number 7 and no serial can skip
the disk check. Unknown or differently capitalized top-level device types
block the comparison. Partitions and logical volumes may appear under a disk.
Processor numbers must be unique
within a host and each processor record must have unambiguous fields.
The output contains only field names and status flags.

An exit status of zero means the comparison ran. Inspect `differences`
even when `kernel_packages_match` is true. That flag compares the kernel
image and modules package names, versions, architectures and archive
digests. A different on-disk kernel hash, kernel build string or command
line is reported separately. A false flag fails the
[tier 2 kernel requirement](lw18-two-host-lab.md#11-admission-refuse-the-host-if-any-fails).

Both single-host review and comparison require exactly one `MemTotal`
line in `/proc/meminfo`. The value must be a positive ASCII decimal
without leading zeros followed by a space and `kB`. A second declaration
invalidates the record even if malformed. Different totals appear under
`memory_kib`. Changes in `MemFree` do not affect this comparison.

The comparison also covers processor identity and feature sets, microcode,
total memory, the OS image, BIOS, firmware packages and the selected NVMe
model, firmware, vendor and size. Each processor record must include
physical and virtual bit widths in `address sizes` and an explicit `bugs`
line. The list can be empty. When Linux reports `vmx flags`, compare these
controls separately from the generic `vmx` feature on the same processor.
An omitted line and an empty line differ. Duplicate names within a flag,
VMX control or bug list invalidate comparison. Changes appear under
`processors`. Each processor's hexadecimal microcode revision must match
CPU 0's sysfs reading. Use Linux x86 spelling with `0x` and one to eight
hexadecimal digits. Compare revisions numerically across the pair.
The comparison ignores processor order, flag and bug order, and transient CPU speeds.

For topology, compare the reported socket,
core-per-socket, thread-per-core and NUMA node counts. Each count must
appear exactly once as a positive integer. Review CPU placement and
offline CPUs separately. A `packages_sha256` difference means that the
complete package listing changed, including any change in row order.
Review the original protected records before attributing the difference
to a package version. Record the remaining hardware worksheet fields
separately. An empty difference list does not establish
independent hardware or equal checkpoint classes. See the
[synthetic comparison results](../reports/s07-paired-inventory-2026-12-14.md).

## Synthetic regression tests

From the repository root, run the [fixtures](../../scripts/lab/test_lw18_inventory.py)
without host access or external commands.

```sh
python3.12 -B -m unittest discover -s scripts/lab -p test_lw18_inventory.py -v
```

On 14 December 2026 all ten synthetic tests passed on macOS with CPython
3.9.6 and 3.12.13. The fixtures included a kernel image or microcode change
during capture and a directory replacement during hashing, even when the new
file had identical contents. The earlier verifier accepted the replacement
and kernel change on 3.12.13, and three tests errored on 3.9.6 because
`hashlib.file_digest` was unavailable. The live Ubuntu procedure still uses
3.12 and needs independent physical evidence.

The [expanded suite](../reports/s07-paired-inventory-2026-12-14.md)
passed 14 tests on CPython 3.9.6, 3.12.13 and 3.13.13, including the
paired comparison and processor checks.

On 15 December 2026 all 23 offline fixtures passed with warnings treated
as errors on the same three Python versions. They included reuse of a root
disk serial as a data controller serial and changes to address widths or
bugs on just one processor. These results grant no host admission or
checkpoint compatibility credit.
