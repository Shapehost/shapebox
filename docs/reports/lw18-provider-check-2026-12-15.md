# LW18 hardware options on 15 December 2026

**The Amsterdam order stopped after one server.** At the observed
hourly rate two EM-I220E-NVME units would cost €1.260 per hour or €5.04
for four hours before VAT and extras. The offer showed low stock with
no count. The [attempt](#amsterdam-order-and-cleanup) confirmed that
the listing could not establish availability of two units.

## Hourly inventory

Scaleway CLI 2.68.0 returned 159 hourly offers across fr-par-1, fr-par-2,
nl-ams-1, nl-ams-2, pl-waw-2 and pl-waw-3. These were the least expensive
available offers listing NVMe drives. All five showed low stock. Prices
are per machine, excluding VAT and optional services.

| Zone | Elastic Metal model | Advertised AMD EPYC | NVMe drives | EUR/hour | Default Ubuntu 24.04 layout |
| --- | --- | --- | --- | ---: | --- |
| nl-ams-1 | EM-I220E-NVME | 8124P | 2 × 960 GB | 0.630 | RAID 1 |
| fr-par-1 | EM-L420E-NVME | 7272 | 4 × 4 TB | 1.014 | RAID 5 |
| nl-ams-1 | EM-I420E-NVME | 8324P | 2 × 1.92 TB | 1.233 | Unchecked |
| fr-par-1 | EM-I620E-NVME | 8534P | 2 × 3.84 TB | 1.863 | RAID 1 |
| nl-ams-2 | EM-I620E-NVME | 8534P | 2 × 3.84 TB | 1.863 | RAID 1 |

Only the I620E appeared in two zones. A Paris and Amsterdam pair would
cost €3.726 per hour or €14.904 for four hours. Cross-region networking
and latency need separate review. Neither estimate includes time beyond
four hours for setup or cleanup. A 72-hour soak alone would cost €90.72
on two I220E servers or €268.272 on two I620E servers at these rates.
The [earlier bare-metal test](hardware-admission-2026-12-13.md) found a
different CPU from the offer and SATA drives. Recheck actual hardware.

## Ubuntu layout validation

For each of the four checked rows, `scw baremetal partitioning-schemas
get-default` included every disk in the OS layout. That leaves no blank
data drive for [pre-install inventory](../runbooks/lw18-preinstall-inventory.md).
With the corresponding zonal offer and Ubuntu 24.04 OS identifiers,
`scw baremetal partitioning-schemas validate` returned `Success` with
empty details for the following schema on all four. This was an API
validation only. No installation or disk write occurred.

| Disk | Partition number and label | CLI size | Format | Mount |
| --- | --- | --- | --- | --- |
| /dev/nvme0n1 | 1 uefi | 1G | fat32 | /boot/efi |
| /dev/nvme0n1 | 2 boot | 1G | ext4 | /boot |
| /dev/nvme0n1 | 3 root | all remaining space | ext4 | / |

Only partition 3 used `use-all-available-space=true` with size omitted.
The request omitted other disks, RAID and swap. Changing the root
mountpoint to `/missing-root` produced a mountpoint error and exit 1
for each offer. Acceptance of the original request proves neither
bootability nor preservation of unlisted disks.

Before any order, recheck rates, quota and availability of both units,
agree on a total budget including cleanup, and resolve the applicable
[LW18 approvals](../runbooks/lw18-two-host-lab.md#0-human-gates).
Use disposable hardware only. Verify each physical disk by identity
after installation. Stop on RAID, a shared serial, an ambiguous OS disk
or prior data on the intended blank device. Record the kernel, KVM,
CPU, firmware and storage checks on both hosts before comparing them.
A matching model alone earns no compatibility or recovery credit.

## Amsterdam order and cleanup

At 18:29 UTC the disposable inventory window allowed up to four hours
including cleanup for two I220E units in nl-ams-1. Immediately before
ordering, the project had no servers or SSH keys. The hourly price,
zero setup fee, disabled extra options, Ubuntu eligibility and single-drive
schema passed again. Two independent cleanup processes were armed before
the requests.

The first order was accepted with the single-drive Ubuntu layout.
The second returned “Server stock is empty”. Cleanup started immediately.
The provider initially refused deletion while the first server awaited
delivery. The cleanup process retried until the provider accepted deletion.
The rejected order left a temporary SSH key. After checking the rejection
and confirming no matching server, the operator restarted cleanup for
that key alone.

The cleanup receipts confirmed absence after 96 and 83 seconds respectively.
A separate inventory check found zero servers across all six zones and
zero project SSH keys. Both local key pairs were removed within 104 seconds.
A second inventory check confirmed the same result. Provider billing was
not measured. No SSH login, data formatting, KVM probe or host comparison
ran. Neither the layout nor physical independence is verified. For a future
pair, confirm capacity for two machines before allocating either one.
