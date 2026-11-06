# Nested M0 lab prepared — 6 November 2026

User authorized creating an isolated Ubuntu 24.04 VM on the nominated LAN host while preserving existing applications. Codex performed the setup. Status: **outer VM prepared; Firecracker guest boot and M0 qualification pending**.

## Runtime and access

- Parent: `root@192.168.50.141`, existing strict SSH host verification and configured identity.
- Libvirt domain: `agents-cloud-m0-01`, UUID `7d884427-4524-4109-a73b-fc847229a72d`.
- Guest address at verification: `192.168.122.124` (DHCP; discover with `virsh domifaddr agents-cloud-m0-01`).
- Ubuntu 24.04.5, kernel `6.8.0-147-generic`, x86_64, cgroups v2.
- Four vCPUs, host-passthrough CPU, 16 GiB RAM. Per-vCPU quota 100000/100000; no CPU pinning or exclusive cores claimed.
- Persistent domain, autostart disabled, AppArmor enforcing. Management uses the libvirt QEMU guest-agent channel; no new host SSH exposure or credentials created. Guest password SSH is disabled.
- Existing libvirt `default` NAT network reused unchanged. This is an administrative development VM, not an environment approved for hostile tenants. Nested microVM network isolation remains M0 work.
- Parent storage: `/var/lib/libvirt/images/agents-cloud-m0`, root-owned with traversal for `libvirt-qemu`.
- Guest OS disk: 24 GiB qcow2; new data disk: 64 GiB raw sparse file, serial `agents-cloud-data`. Logical disk capacity totals 88 GiB; observed allocated parent storage was 1.8 GiB after setup. Recheck growth and preserve the initial 100 GiB project budget before adding artifacts/disks.
- Data mount: `/var/lib/agents-cloud`, XFS with reflink enabled, UUID-backed fstab, mode 0700. No physical disk was formatted.

## Images and tools

Ubuntu image downloaded from the official [Noble cloud-image index](https://cloud-images.ubuntu.com/noble/current/) and verified against its HTTPS SHA256SUMS before resize. The downloaded checksum manifest is retained on the parent. The mutable image URL is acquisition provenance; retain the checksum entry for exact reproduction.

Cloud-init installed qemu-guest-agent, XFS tools, Git, build-essential, curl, jq, Python, uidmap, nftables and Go (observed `go1.22.2`). This is an available candidate toolchain, not a final project Go pin.

Guest runtime directory: `/opt/agents-cloud-lab/release-v1.16.0-x86_64`. Firecracker and matching jailer report 1.16.0. The [official release](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.16.0) archive SHA-256 from GitHub's release metadata is `bd04e26952d4e158085778c6230a0b383d2619c319182e27eaa9d61a212e92d6`; verification passed. The parent's existing Firecracker binary was untouched.

## Verification and corrections

- Nested `/dev/kvm`: API version 12; `KVM_CREATE_VM` succeeded and its descriptor was closed. No vCPU executed; this is not a guest-boot result.
- XFS: `reflink=1`; `cp --reflink=always` succeeded and modifying the clone preserved the original. Temporary test files removed.
- Firecracker/jailer archive checksum and version commands passed.
- All eight pre-existing containers remained running with their original IDs; all services running in the baseline remained running.
- Parsed nftables rules before/after were identical after removing packet/byte counters and metadata.
- No parent package installation, reboot, service restart, firewall replacement, physical disk alteration or changes to other project directories occurred.
- Initial checksum selection failed because the manifest uses an optional filename marker; corrected selection verified the image before use.
- First domain launch refused directory traversal; project-directory group access was corrected before successful creation.
- Cloud-init's initial disk-serial check used a nonexistent sysfs path and correctly refused formatting. Recovered by checking `lsblk` serial equals `agents-cloud-data` and that no filesystem exists, then formatted only that new virtual disk. The bootstrap marker alone is not evidence that storage setup passed; explicit mount/reflink checks above are authoritative.

## Operator controls and evidence

From the parent, use `virsh dominfo agents-cloud-m0-01`, `virsh domifaddr agents-cloud-m0-01` and `virsh qemu-agent-command agents-cloud-m0-01 '{"execute":"guest-ping"}'` for inspection. The guest-agent execution channel provides privileged administration without trusting a new SSH host key. Treat its commands as root actions confined to this VM.

Graceful stop: `virsh shutdown agents-cloud-m0-01`; verify it is shut off. Start: `virsh start agents-cloud-m0-01`. No parent reboot is needed. Do not run global libvirt, Docker or firewall cleanup. Destructive removal of the domain/disks is separate from stopping and requires checking retained artifacts first.

Parent evidence in the project directory includes `containers-before.txt`, `services-before.txt`, `firewall-before.json`, `domain.xml`, cloud-init seed sources and checksum manifest. Keep these restricted; do not publish raw environment inventory. The saved XML predates quota adjustment; use `virsh dumpxml` for current settings.

## Tracker disposition and next work

P0-01: current setup authorized and performed. P0-02/P0-04/P0-07: nested-development environment prepared, with kernel, KVM, XFS and tools observed. P0-03/P0-05/P0-06/P0-08 remain partial: resource-growth admission, hostile-guest networking, pinned inner kernel/root/data images, toolchain policy and reproducible harness still need implementation. This does not close dedicated-hardware prerequisites.

Next: implement M0-02 harness and M0-04 jailed Linux boot, then coordinated checkpoint experiments. Android images, 100-cycle gates, second node, object-store durability and dedicated qualification remain pending. No milestone sign-off is claimed.
