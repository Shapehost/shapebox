# M0 lab options: nested VMs before dedicated hardware

Researched: 6 November 2026. Status: **proposal, no resources created**. Complements the [live host assessment](reports/m0-host-assessment-2026-11-06.md), [prerequisites](prerequisites.md) and [tracker](implementation-tracker.md). Provider availability, quota, pricing and exact VM configuration must be checked at provisioning time.

For dedicated hosts, see the [15 December NVMe prices and Ubuntu layout checks](reports/lw18-provider-check-2026-12-15.md). The nested VM estimates below cover development only.

## Recommendation

Yes, develop and test the primitives on nested-virtualization-capable Linux VMs before dedicated hardware. Firecracker's [development setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/dev-machine-setup.md) permits either hardware virtualization on bare metal or a VM with nested virtualization. Provider support for KVM is a prerequisite, not proof that our guest images, Android or checkpoint protocol work.

Two practical paths:

1. **Use the nominated LAN machine first:** create one isolated Ubuntu 24.04 x86_64 outer VM, expose AMD-V/KVM and give it a separate virtual data disk for XFS. Add a second outer VM after the first works. The existing host's nested AMD KVM parameter is enabled, but nested guest boot remains untested. This avoids changing its host OS or formatting its physical disks. It adds no cloud compute rental and preserves other labs when resource limits and cleanup are implemented.
2. **For a separate cloud lab, prefer GCP N2 or AWS M8i with nesting explicitly enabled.** Start with one machine and add the second after the jailed Linux boot/checkpoint smoke test passes. Use a disposable project/VPC and immutable OS/runtime pins.

DigitalOcean is worth a bounded capability probe if preferred, but current documentation does not give us a sufficient per-plan KVM compatibility guarantee to choose it as the reference lab without testing. Existing Servio staging and production workloads are not lab capacity.

## Provider comparison

| Provider | Current primary-source evidence | Assessment for this project |
|---|---|---|
| Google Compute Engine | [Nested virtualization overview](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview) supports Linux KVM with exclusions, including E2 and ARM. [Machine comparison](https://docs.cloud.google.com/compute/docs/machine-resource) lists N2 among supporting series. [Enablement](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/enabling) requires the nesting configuration; organization policy can prohibit it. | Recommended cloud candidate: `n2-standard-8`, pending region/quota and live KVM/boot checks. Keep both nodes in one tested CPU/runtime class. |
| AWS EC2 | [Current EC2 guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html) supports KVM on selected virtual instance families, including M8i, C8i and R8i, with explicit `NestedVirtualization=enabled`. [AWS announcement](https://aws.amazon.com/about-aws/whats-new/2026/02/amazon-ec2-nested-virtualization-on-virtual/) dates non-metal support to February 2026. | Recommended alternative. Do not assume every EC2 family works or repeat the obsolete blanket requirement for `.metal`. Query supported features for the exact region/type. |
| Azure | [Dsv5 specifications](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dsv5-series) explicitly list nested virtualization; `Standard_D8s_v5` has 8 vCPUs and 32 GiB. | Viable candidate; exact Linux image, security configuration and KVM access need admission testing. Not tested by this project. |
| DigitalOcean | [Current live-migration documentation](https://docs.digitalocean.com/products/droplets/details/live-migration/) acknowledges nested VMs and says they must restart after a live migration. [Droplet limits](https://docs.digitalocean.com/products/droplets/details/limits/) restrict traffic with non-Droplet source IP/MAC. | Conditional candidate, not a blanket “impossible.” No per-SKU virtualization guarantee was established from the current primary docs inspected. Require a disposable Ubuntu 24.04 probe and provider clarification for the chosen plan. Use guest NAT rather than assuming bridged extra MACs work. |
| Hetzner Cloud | [Official Cloud FAQ](https://docs.hetzner.com/cloud/servers/faq/) explicitly says nested virtualization is not possible on Cloud servers. | Exclude Cloud servers for Firecracker compute; they could host ordinary control-plane services. Dedicated servers are a separate later option. |

Scaleway's general instance documentation did not establish a supported nested-KVM profile in this research; it is not shortlisted without a more specific provider statement and probe. “Dedicated vCPU” alone does not mean bare metal or exposed virtualization extensions.

## Initial sizing and topology — estimates, not measured capacity

For a cloud Linux+Android lab, start with **one 8-vCPU / approximately 32-GiB x86_64 instance**, Ubuntu 24.04, a modest OS disk and a **separate approximately 128-GiB SSD-backed virtual data disk** for XFS. These are proposed experiment budgets, not minimum platform requirements or supported density claims. Run one Android guest at a time initially. GCP's [N2 sizing table](https://docs.cloud.google.com/compute/docs/general-purpose-machines) lists `n2-standard-8` as 8 vCPUs and 32 GB memory.

Add a second identically configured cloud instance only after the first qualifies the basic workflow. Use isolated object storage for artifacts and keep the future control-plane development services on a separate small VM or the development machine when practical. Provider-managed remote block storage can test filesystem behavior, but its latency/durability is not evidence about local dedicated-host NVMe.

For the shared LAN host, start smaller: **one outer VM with 4 vCPUs and 16 GiB RAM**, one active inner guest, and a project-wide physical disk-use cap of **100 GiB** for the first phase. Account for OS disk, virtual data disk, images and checkpoints inside that cap; fail before exhausting it. Check current free RAM/disk before allocation. Add a second outer VM only after re-budgeting all host and project use. Virtual-disk logical size and sparse-file physical allocation both need limits; a sparse file is not a reservation.

Create XFS only on a positively identified **new project-owned virtual data disk**, never an existing physical device. This exercises XFS semantics in the nested guest while leaving the LAN host ext4 unchanged. Native XFS/NVMe durability and performance still require dedicated-host testing.

No account, region, billable SKU or budget has been selected. Quote compute + OS/data disks + object storage + egress + IP charges before creating cloud resources. Stopped instances may retain billable disks/IPs; teardown needs an explicit artifact-retention decision. Prefer on-demand instances for initial repeatability; test involuntary interruption separately.

## Admission checks before scaling a provider experiment

1. Resolve the exact image, region, SKU, architecture, provider nesting flag and organization constraints; record the outer VM's immutable identity and configuration.
2. Verify `vmx`/`svm`, usable `/dev/kvm`, KVM API, cgroups v2, OS/kernel and effective CPU model/features inside the outer VM. Missing KVM means this is not a Firecracker compute node; software emulation is not a substitute for this gate.
3. Verify a matching, authenticated Firecracker/jailer pair and boot a minimal Linux guest through jailer. Check vsock, block I/O, resource limits and teardown.
4. Verify XFS reflinks on the new data disk and independent writable copies. Test same-outer-VM full checkpoint/resume before cross-node restore.
5. Configure nested guest egress through the outer VM; block tenant access to cloud metadata, host management and other tenants. Cloud firewalls do not replace guest/host isolation rules.
6. Capture CPU/runtime fingerprints after provider stop/start, maintenance or migration. Refuse incompatible resume; do not treat the same SKU or instance name as a stable CPU guarantee.
7. Run Android readiness/display and repeated cycles only after Linux passes. Record provider interruptions separately from unexplained application state loss.
8. Before a second runtime can continue a checkpoint, prove the source runtime terminated or fence its outer VM with trusted provider state. A failed heartbeat is insufficient.

AWS's current guide provides a read-only admission query:

```sh
aws ec2 describe-instance-types --region REGION   --instance-types INSTANCE_TYPE   --query 'InstanceTypes[].ProcessorInfo.SupportedFeatures'
```

Replace the placeholders with the chosen region/type; expect `nested-virtualization` before provisioning. This query was not executed in this assessment; no cloud account was accessed.

## What nested tests establish

| Test area | Useful before dedicated hardware | Remaining dedicated-host evidence |
|---|---|---|
| Lifecycle and host/guest integration | Jailer boot, vsock, idempotency, journals, cleanup, guest restart and resource enforcement | Actual target kernel/CPU/jailer stack and long-run behavior |
| Storage and snapshots | XFS clone logic, multi-disk generation handling, hashes, manifest publication and fault injection | Local NVMe behavior, physical storage pressure and real power-loss durability |
| Android | Guest kernel/ReDroid compatibility, ADB/display, app data and resume correctness | Software-rendering density and latency on target hardware |
| Two-node workflow | Enrollment/scheduling, remote disk restore, object transfers, fenced logical recovery | Independent physical failure domains, homogeneous bare-metal RAM-restore qualification |
| Capacity/security | Bounded-resource regression and negative isolation tests within the observed topology | Dedicated-host sizing, hardware/security review and production claims |

Two outer VMs on the same LAN machine share one physical failure domain. Two cloud VMs also do not automatically prove separate physical placement. Provider snapshots are not a replacement for our coordinated memory/device/disk checkpoint protocol.

## Relationship to the original M0 gate

Use a **nested development stage** to find implementation defects early, then run **dedicated qualification** on the intended hardware. Record environment class on every report. The original plan is preserved unchanged: its two-dedicated-host milestone exit and 100 Linux + 100 Android regression cycles are not waived by this proposal. Nested cycle results remain valuable but do not silently close the dedicated gate. Any later acceptance of a different supported-host profile needs an explicit recorded decision and evidence.
