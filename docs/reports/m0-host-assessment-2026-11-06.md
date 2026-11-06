# M0 host assessment — 6 November 2026

Status: **read-only assessment complete; lab not provisioned or qualified**. User nominated `root@192.168.50.141` for lab testing and requested existing-server and cloud-VM options before dedicated-server testing. See [cloud and nested-lab options](../m0-lab-options.md) and [prerequisites](../prerequisites.md).

Observations were collected around 15:35–15:37 Europe/Bucharest. Values are point-in-time observations, not resource reservations. No packages, host settings, disks, services, firewall rules or cloud resources were changed. No guest was launched. This report is a sanitized observation record, not a raw terminal transcript.

## Selected LAN host

| Property | Observed result | Implication |
|---|---|---|
| SSH | `root@192.168.50.141:22`; existing known host keys accepted with strict verification; configured identity has owner-only permissions | Access works; no new host trust or identity configuration needed |
| OS / kernel | Ubuntu 26.04.1 LTS; `7.0.0-42-generic`; x86_64 | Does not match the source's Ubuntu 24.04 first-host profile |
| CPU | AMD Ryzen 9 7950X, 16 physical cores / 32 threads, AMD-V; microcode `0xa60120a` | Strong candidate for bounded experiments; no capacity qualification yet |
| KVM | `/dev/kvm` exists; open plus `KVM_GET_API_VERSION` ioctl returns 12 | KVM interface accessible as root; this is not a guest-boot test |
| Nesting | `/sys/module/kvm_amd/parameters/nested` = `1` | Candidate for isolated Ubuntu 24.04 outer VMs; actual nested KVM still needs testing |
| cgroups | `cgroup2fs` | Required hierarchy present; limits not exercised |
| RAM | About 60 GiB total, 54 GiB available; 8 GiB swap unused | Capacity available at inspection, shared with existing workloads |
| Linux disk | Samsung 980 PRO 1 TB NVMe; root on ext4 LVM; approximately 442 GiB available | Useful for bounded files/full copies; not the planned native XFS backend |
| Volume group | `ubuntu-vg` has 0 GiB unallocated | No ready unused LV space |
| Other disk | Another Samsung 980 PRO 1 TB with existing EFI/NTFS partitions | Not disposable; no formatting or repartitioning assumed |
| Network | Wi-Fi uplink, LAN `192.168.50.0/24`, libvirt `192.168.122.0/24`, Docker `172.17.0.0/16` through `172.22.0.0/16`, named-network interface | Guest ranges must avoid these and broader infrastructure ranges; wired-style bandwidth assumptions invalid |
| Firewall | UFW, Docker and libvirt chains; 287 nft rules at inspection; IPv4/IPv6 FORWARD policies drop | A new table alone may not make traffic work; preserve existing policy and validate traversal |
| Forwarding / IPv6 | IPv4 forwarding enabled; IPv6 forwarding disabled; host has IPv6 addresses/routes | Explicit guest IPv6 policy required; host IPv6 must be preserved |
| Clock / outbound access | Clock synchronized; NTP active; HTTPS requests to GitHub and go.dev returned 200 | Basic clock/DNS/TLS egress observed; artifact/object-store endpoints remain untested |
| Existing workloads | 55 running services, 8 running Docker containers; PolyTrade, Askio databases, Allv, HomeVision, OnPath and other labs | Shared development machine, not a disposable dedicated test host |
| Existing failure baseline | 14 failed units, including earlier Askio checks, an Allv RDP unit and an OnPath backup unit | Pre-existing findings; causes not investigated and no remediation performed |
| Existing virtualization | No domains in `virsh list --all`; no process matched exact name `firecracker` | No current runtime found through these checks; other users/transient runtimes are not exhaustively excluded |

## Available tools and reusable material

- `/usr/local/bin/firecracker --version` reports **1.16.0**. SHA-256: `9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61`. Provenance and release compatibility have not been verified; do not overwrite or adopt this binary as the pinned project runtime yet.
- Jailer, Go and XFS utilities were absent from root's PATH and the selected candidate paths checked. This is not a whole-filesystem absence claim.
- Git 2.53.0, GCC 15.2.0, make, Docker server 29.1.3, libvirt/QEMU, nftables, curl and jq are available.
- ADB 34.0.5-debian and scrcpy 3.3.4 are present. Host installations do not establish Android guest-image support.
- Existing LocalStack runs for another project, and a cached MinIO image exists. Neither is allocated to this project or a qualified artifact store. Do not reuse another application's namespace or credentials.
- No pinned Linux guest/kernel, matching jailer, ReDroid image or complete project toolchain was established. A bounded artifact-path search is not an exhaustive image audit.
- `/opt/agents-cloud-lab`, `/var/lib/agents-cloud-lab` and `/var/lib/vmctl` did not exist. These are possible future project-owned paths, not newly created directories.

## Other existing environments checked

| Environment | Evidence level | Assessment |
|---|---|---|
| `servio-staging` / `ubuntu@51.254.129.200` | Live read-only inspection: Ubuntu 26.04, kernel 7.0.0-43, x86_64 KVM guest, 2 vCPUs, 3.7 GiB RAM, about 31 GiB available ext4, `/dev/kvm` present, cgroups v2 | Existing dedicated application staging environment; too constrained for the proposed Android/checkpoint lab. KVM device presence is not a nested-boot qualification. Do not repurpose. |
| Mac / Colima | Live `uname -m` and `colima list --json`: ARM64 Mac; all ten listed profiles aarch64, three running | Useful for editing or applicable unit/contract tests; not the initial x86_64 qualification profile or a separate physical host. |
| PolyTrade production | Owning deployment/inventory documentation identifies application production | Excluded by role; no live capacity claim or remote inspection in this task. |
| ION validator/oracle/API fleet | Owning inventory identifies blockchain workloads and a consolidated KVM oracle host | Excluded by role; existing KVM infrastructure is not evidence of spare, disposable capacity. No fleet-wide scan or live suitability claim. |

Discovery consulted `~/.ssh/config`, `~/.codex/infrastructure/{servers,environments,deployments}.md`, Askio's `backend/packages/vulnerabilities/LINUX-LAB.md`, PolyTrade's `docs/production-inventory-20261022.md`, and Cloudstack's `ion-blockchain-new-infra-summary-2026-04-28.md`. Inventory is discovery context; only the LAN host, Servio staging and local Colima observations above are live. No separate unused physical x86_64 host was identified in this bounded assessment.

## Prerequisite disposition

| ID | Assessment | Remaining work |
|---|---|---|
| P0-01 | Partial: user selected LAN lab host; read-only inventory performed | Name engineering owner, choose native/nested/cloud profile, document exact setup and cleanup scope; destructive testing remains separate |
| P0-02 | Partial: CPU/KVM/cgroups accessible, but native OS is 26.04 and machine is shared | Use isolated Ubuntu 24.04 outer VMs for development or explicitly record native 26.04 experimental deviation; dedicated baseline still pending |
| P0-03 | Partial: substantial available CPU/RAM/disk | Establish enforceable project budget, concurrency, reserve floors and checkpoint-growth accounting |
| P0-04 | Open: ext4 and fully allocated LVM; other drive has existing partitions | New project-owned virtual data disk for nested development, or separately selected XFS device for dedicated qualification; never reformat existing disks implicitly |
| P0-05 | Partial: routes/firewall/clock/egress inspected | Guest subnets, NAT/isolation, IPv6, access and cleanup plan; preserve other workloads |
| P0-06 | Open: existing Firecracker candidate only | Verify provenance and pin matching jailer plus guest kernel/images |
| P0-07 | Partial: build/container/virtualization tools available | Pin isolated Go/kernel/image toolchain; avoid changes to other labs' toolchains |
| P0-08 | Partial: tracker and report template exist | Implement bounded harness, assertions and restricted artifact location |
| P0-09 | Open: no second dedicated host selected | Two outer VMs can develop two-node behavior but are not independent physical failure domains |
| P0-10 | Open | Build/pin ReDroid guest and validate required kernel features and sample apps |
| P0-11 | Open | Project-isolated object store and scoped credentials; no reuse of existing app stores assumed |
| P0-12 | Open | No lifecycle cycles, qualification benchmarks or gate sign-off yet |

## Reproduction record

Remote commands used strict existing-host verification and batch authentication. Relevant commands: `cat /etc/os-release`, `uname`, `lscpu`, `free -h`, `lsblk`, `df -hT`, `vgs`, `lvs`, `stat -fc %T /sys/fs/cgroup`, `ip route`, `ip -6 route`, `timedatectl status`, `virsh list --all`, `systemctl` unit listings, `docker ps`, `docker network ls`, `docker images`, `nft -j list ruleset`, `ss -ltn`, selected version checks and bounded file-path inspection. HTTPS probes used a 12-second timeout. No package manager or mutation command ran remotely.

The KVM check used Python to open `/dev/kvm`, call `fcntl.ioctl(fd, 0xAE00, 0)` and close the descriptor. It returned 12 and did not create a VM. Tool and service inspection returned the observations above; missing optional tools were recorded rather than installed.

**Conclusion:** the nominated LAN machine can be a development-lab candidate, preferably through isolated Ubuntu 24.04 outer VMs when testing before dedicated hardware. It is not yet ready for M0 execution, and this inspection does not pass the original dedicated-host M0 exit gate.
