# Two dedicated Paris hosts, 16 December 2026

**Hold pool admission.** The hosts matched on the measured CPU, microcode,
kernel image and KVM parameters. BIOS versions and kernel command-line
digests differed. The [LW18 pool rule](../runbooks/lw18-two-host-lab.md#12-inventory-record-both-hosts-same-commands)
also needs the installed compatibility fields. This is the initial
hardware worksheet for M0-01. It supplies no installed or recovery credit.

## Scope and method

The owner allowed one hourly EM-L420E-NVME in each of two Scaleway Paris
zones, up to four hours and €8.12 before VAT including cleanup. The
listed rate was €1.014 per host-hour with zero setup fee and no options
enabled. Four hours for both would cost €8.112 before VAT. No invoice
was checked. Separate cleanup watchers were armed before either order.

Both default Ubuntu layouts used all four drives in RAID. The provider
validated a custom UEFI, swap, boot and root layout on the first NVMe
only in both zones. Both bound server records returned that layout.
Initial IPv4 SSH attempts timed out. IPv6 attempts did not establish
access. Both hosts became reachable via IPv4 with their individual
temporary keys. SSH used first-connection host key acceptance and
pinned subsequent connections. This does not satisfy the independent
[lab identity review](../runbooks/lw18-two-host-lab.md#2-the-identity-pin-separate-reviewed-change).

The manual worksheet ran twice on each host with a ten-second pause.
Each read checked hostname, SMBIOS UUID, boot ID, kernel image, block
tree and package rows again before emitting output. A separate read
checked controller paths, serials, kernel holders, cgroup limits,
CPU topology and ECC. All six records reported no unavailable fields.
The two server IDs, system UUIDs and boot IDs were distinct. The two
sets of four drive serials were disjoint. No pinned lab harness ran.

## Measurements

| Observation | Paris zone 1 | Paris zone 2 |
| --- | --- | --- |
| BIOS, American Megatrends | 2.6a, 28 September 2023 | 3.0, 29 July 2024 |
| CPU | AMD EPYC 7272, family 23, model 49, stepping 0 | Same |
| Topology | 1 socket, 1 NUMA node, 12 cores, 24 online threads | Same |
| Features and microcode | 133 flags including svm, npt, sha_ni and avx2, microcode `0x830107c` | Same |
| Ubuntu 24.04 x86_64 | `6.8.0-146-generic`, image and modules `6.8.0-146.146` | Same |
| KVM | API 12, 23 kvm and 20 kvm_amd parameters, nested enabled | Same |
| Unified cgroup v2 | cpuset, cpu, io, memory, hugetlb, pids, rdma, misc | Same |
| MemTotal and DMI error correction | 131,765,176 KiB, multi-bit ECC | 131,758,644 KiB, multi-bit ECC |
| Ancestor PID limit observed | 339180 | 339107 |
| NVMe | 4 × WD Red SN700, 4,000,787,030,016 bytes each, firmware 11C120WD | Same |
| Network | Two ixgbe interfaces, firmware 0x80001743, 1.3082.0, MTU 1500 | Same |
| IP routing | One physical interface with IPv4 and IPv6, six IPv4 and three IPv6 routes | Same |

Both kernel images hashed to
`bae162f72d687f8f87909f1dfedea1dfe16adefe40da51f649d9a9b6d498342b`.
All 705 package records agreed, including installation states. Their
SHA-256 was `845e5b2958fc4be4be9a85a04247bc8b0f98000eeb3f7189a38a6af18ca33a12`.
The two CPU microcode sources agreed. Scaling frequency and BogoMIPS
differed. No CPU within a host differed on the selected identity fields.
Boot argument hashes were stable within each boot and differed between
hosts. Neither contained the historical workaround marker. Raw arguments
were deliberately omitted, so the cause of the difference is unknown.

Each NVMe namespace matched its controller and block device number,
serial, model, firmware and sector count times 512. All reported direct
PCIe transport and PCI vendor `0x15b7`. The first disk had four OS
partitions including the mounted root. The other three per host showed no
children, holders, partition table, filesystem or mount. No data disk
was formatted. These facts do not measure XFS behavior or capacity
under a workload.

## Evidence and cleanup

SHA-256 values below identify private records. Keep addresses, serials,
UUIDs, full package lists and raw network observations out of public logs.

| Record | Paris zone 1 | Paris zone 2 |
| --- | --- | --- |
| First worksheet | `89c9e6ac3a9bd8e3d647f3d289b500f0f76ae99f50c5d095003611c0744af8cd` | `cf9b681332e728004f413558bd010639774b604c8007e807fda9801c6671ed8c` |
| Second worksheet | `f7d9ea4f60916f370e91adabc845e15fd95a0de5d6ec3d1686a9469f6df091e1` | `520d3e82a3f95201702f85a9ce6ff21156948dac5be3460794b43ae80a929a34` |
| Supplemental observation | `cc8b84889f59a52f599e22471fcf1aea70e6adceecdc7468ab9f8a6f87f5fab9` | `4afdf03b6824dd161a139c9873743dc038872e64a4426a4799170eba786e5ae7` |
| Watcher start to confirmed absence, UTC | 16:14:30–16:31:52 | 16:14:29–16:31:51 |

The private worksheet and supplement scripts hashed to
`b11ab5ae798e7486e655d73371dd13b540f1abbdce07899cf21b173257fb6efc`
and `8365d677ef3177732666daf122896a5a15dfb700ad42c5e13e9444322552f4a4`.
Both watchers observed four consecutive absent results for their server
and key. At 16:32:04 UTC the project key list and all six regional zone
server lists were empty. The cleanup summary hashed to
`55efe02d3f2b77e3475056ab4f8169935906c7e9ec8fefcf9afebbfc243b9a10`.
The two local rental keys were removed after matching their public pins.

## Limits

No firewall change, test reboot, fencing, Shapebox installation, VM
creation, workload, snapshot or restore occurred. An API query alone
does not exercise VM creation. Review boot flags and firmware, verify
identities and independent power targets on the actual pair, and collect
the full product compatibility class before making a pool decision.
Recheck storage, network isolation and installed behavior separately.
L18 and L18R remain held. The [G0 review](g0-gap-review-2026-12-14.md)
still needs the installed report and human decision.

## Follow-up for future hosts

At `b08f6cf35` all 28 inventory tests passed with warnings treated as
errors on Python 3.9.6 and 3.12.13. The [boot template check](../runbooks/lw18-preinstall-inventory.md#compare-the-boot-layout-on-the-same-boot)
uses synthetic UUID readings in those tests. A read-only Linux container
with util-linux 2.38.1 accepted the query but returned only a newline for
its overlay root. That result cannot supply a UUID. A positive comparison
still needs a pinned host with a filesystem UUID and a template reviewed
before collection. Neither Paris worksheet supports a retrospective match.
