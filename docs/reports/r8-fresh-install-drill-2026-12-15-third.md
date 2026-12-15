# Paris guest image build on 15 December 2026 UTC

The [R8 drill](../runbooks/r8-fresh-install-drill.md) stopped at step 5
before node enrollment. The image builder returned 100. Subsequent
requests for all three Ubuntu snapshot indexes returned HTTP 503 from
both the guest and the operator workstation. The failed command remains
unknown. This run provides no installed verdict on the paired disk checks,
running stop, renewal or workload reboot.

## Candidate

The [#1156 merge](https://github.com/Shapehost/shapebox/pull/1156)
`208a271342d73f1d1ec0abfbef6a5d2d42f4d625` includes #1034, #1037,
#1038, #1040, #1044, #1080, #1092, #1136, #1138, #1139, #1150 and #1151.
The [previous attempt](r8-fresh-install-drill-2026-12-15-second.md)
reached workload creation. This attempt stopped earlier.

Two isolated Go 1.27.3 Linux AMD64 builds of `v0.0.0-drill.1` matched
with an ephemeral rehearsal key. All five programs matched an independent
unsigned build. Emulation verified the companion. At 09:56 UTC ten
anonymous public source comparisons and four browser licence checks
passed. The Mac and Linux checks agreed with the 17-file manifest.
GNU tar 1.35 on Linux and in the guest produced the same normalized
tree digest after independent verification and extraction.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `4c0457069a5cc0324e8cc2edef886cd62ffa3ade9f447588613c5b702cf059d9` |
| Manifest | `2286adc93e655d2c2acfa55278f55bd46a4af23c0fe6a8a5b860e5a38cd6f88c` |
| Normalized Linux tree | `12137477e5cb39b94552be140db5eb8b22d0f7296305c11e2341e8dc91a0e8df` |

### Manifest paths

```text
LICENSE
NOTICE
THIRD_PARTY_NOTICES
bin/control-plane
bin/control-plane-recovery
bin/guest-agent
bin/node-agent
bin/shapebox
sbom/control-plane-recovery.spdx.json
sbom/control-plane.spdx.json
sbom/guest-agent.spdx.json
sbom/node-agent.spdx.json
sbom/shapebox.spdx.json
share/systemd/shapebox-control-plane-backup.service
share/systemd/shapebox-control-plane-backup.timer
share/systemd/shapebox-control-plane.service
share/sysusers.d/shapebox-control-plane.conf
```

## Installation and teardown

- **Release and guest** — Seven SSH connection timeouts and two refusals preceded access.
   The first successful connection confirmed clean state. The Ubuntu
   24.04 parent had a Xeon E5-2650 v2, 32 logical CPUs and two SATA SSDs.
   RAID1 was resynchronizing with both members present. No performance
   claim or two-host NVMe evidence follows. Nested VMX, KVM API 12 and
   VM creation passed. The signed Noble image matched SHA-256
   `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`.
   The single guest had eight vCPUs, 32 GiB RAM and 48 GiB OS and
   320 GiB data disks. After the setup reboot the guest ran
   `6.8.0-155-generic`. Cloud-init, NTP, nested KVM, writable XFS
   clones and project quota accounting and enforcement passed.
- **Baseline** — The baseline found only the expected generated data mount unit.
- **Control plane** — Control plane installation, loopback bootstrap and login passed
   with PostgreSQL 16.16.
- **Backup** — The scheduled encrypted backup ran once from 10:28:01 to 10:28:22 UTC.
   The guest lower bound preceded service start. Status, verification,
   metrics and the local test hook agreed. The service exited zero and
   became inactive. Offsite storage was outside this test.
- **Image build** — The builder, agent, Firecracker, jailer, kernel and installed BusyBox
   passed their input digest checks. The unchanged [image script](evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh)
   ran in a private mount namespace. Exit 100 occurred before BusyBox
   readback or publication. Temporary logs disappeared with that namespace.
   APT update, package lookup and cleanup can propagate 100. Follow-up GETs
   for `noble`, `noble-updates` and `noble-security` InRelease files at
   `20261111T000000Z` returned 503. The [operator check](../../scripts/lab/r8_snapshot_check.py)
   independently observed three 503 responses at 10:34 UTC. At 10:41 UTC
   all three downloads matched the pinned sizes and hashes on the
   workstation. These later observations cannot identify the original error. No build retry,
   substitute source or node installation followed.
- **Workload** — Steps 6–9 were skipped. There was no enrolled node or machine.
- **Teardown** — Step 5 found no plan, ticket or installed node services.
   Step 10 verified an empty node inventory. The control plane and backup timer
   were stopped and disabled. The backup service was stopped. No node
   revocation or reinstall applied.
- **Final sweep** — Step 11 found no teardown anchors or unclassified names.
   Step 12 was skipped. No Compose counts exist for this build.
   The setup reboot cannot substitute for step 8.

## Private evidence review

Before guest deletion the transcript reviewer matched all twelve step
records against the separate tally. The counts cover wrapper invocations.
Nested commands, sweep transfer and infrastructure cleanup have separate
records. Step 1 commands 4–12 returned 255. Step 5 command 1 returned
100. Every other recorded invocation returned zero.

| Step | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Commands | 23 | 2 | 1 | 4 | 2 | 0 | 0 | 0 | 0 | 2 | 2 | 0 |

The independent sweep reviewer accepted `stopped-before-workload`.
Both copies listed the following mount labels in order.

| Sweep | Ordered labels | Unfiltered journal lines | Residual lines |
| --- | --- | --- | --- |
| baseline | devices, run, root, shared_memory, locks, cgroup, boot, efi, data, root_runtime | 0 | 0 |
| torn-down | devices, run, root, shared_memory, locks, cgroup, boot, efi, data, root_runtime | 1 | 0 |

The single journal match was a frozen backup identifier under rule 2.
All seven filtered files per sweep were empty, including search errors.
No service apply, running or rebooted sweep was due.

After poweroff the VM process and loopback forwarding were absent.
Guest removal returned parent free space to 883 GiB, the same rounded
value as before preparation. The watchdog confirmed the server and key
absent after 34 minutes 33 seconds. Independent inventory found no
servers in six zones and no project SSH keys. The matching local key
pair and disposable build and transfer directories were removed.
