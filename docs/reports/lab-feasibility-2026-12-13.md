# Single-host lab assessment, 13 December 2026

**One physical host is available for nested Linux qualification.** A second guest on the same host can exercise scheduling and node-to-node transfers, but it shares the same failure domain. At the original inspection lab02 was on without an active Shapebox installation and had a pending kernel update. The [14 December test](firecracker-cut-2026-12-14.md#lab-return) used kernel 6.8.0-155-generic. After a [short metadata readback](../plans/completion/execution.md#minimal-image-metadata-readback), lab02 is off and the CI guest remains running. No live workload, recovery or capacity gate is credited by this inspection.

## Scope and method

The [main revision](https://github.com/Shapehost/shapebox/commit/eb20ab6049cd81239ccfb30542890b2256d7885f) and local integration revision `338161069` had the same Git tree at inspection. The inventory was taken early on 13 December UTC, before the new drill VM was present in the domain list. The measurements are point-in-time observations, and any subsequent drill has its own evidence.

I used strict host-key verification against the [documented parent](m0-host-assessment-2026-11-06.md). I inspected the Linux version, cgroup type, KVM device, CPU count, memory, libvirt domain list, disk allocations, free space and volume group. For lab02, I checked the [existing domain UUID](fresh-m0-lab-02-2026-11-16.md) against the domain name, then used the QEMU guest agent for read-only OS, storage, clock, service and process queries. I did not start or stop domains, change services, install packages, read credentials or change files in the lab.

## Measured baseline

| Resource | Observation | Implication |
| --- | --- | --- |
| Parent | Ubuntu 26.04.1 x86_64, kernel 7.0.0-44-generic, 32 logical processors, nested AMD KVM enabled, cgroup v2 | Use an Ubuntu 24.04 guest for the [supported node profile](../supported-versions.md). |
| Parent memory and disk | About 40 GiB available out of 60 GiB RAM. Root ext4 had 154,513,952,768 bytes free initially. Volume group had no free extents. | Only about 44 GiB of additional physical writes before the [100 GiB reserve](../lab-capacity-160g.md) at that instant. Recheck before allocating and throughout a run. Sparse disk capacity can exceed physical space. |
| Domains | lab02 and the dedicated CI guest were running. lab01 remained off. | Preserve lab01 and exclude the CI guest from workload testing. |
| lab02 | Ubuntu 24.04.5 amd64, kernel 6.8.0-151-generic, 4 vCPU, 16 GiB configured, about 13 GiB available, no swap. KVM device present, AMD virtualization flag visible, cgroup v2, clock synchronized. | Hardware checks are promising for small Linux workloads. A Firecracker launch still requires release-specific preflight and qualification. |
| lab02 disks | About 16 GiB free on the OS disk. The 96 GiB XFS data disk had about 87 GiB free, reflink enabled and project quotas. Its parent backing allocation was about 39.8 GiB. | The guest meets the 64 GiB free-space threshold of the disk-cycle procedure at this point. It cannot safely assume all 87 GiB are physically available. |
| lab02 services | PostgreSQL 16 main cluster online, no loaded product units in the service listing, no Firecracker process. A prior Firecracker 1.16.0 archive and historical lab directories remain. | The guest is powered on after the previous installation's teardown. Do not treat historical images or directories as an approved current release. |
| lab02 update | Reboot-required marker present, including kernel 6.8.0-155-generic. | A fresh install must first establish a clean boot and recheck identity, kernel, free space and preflight. Existing boot evidence cannot carry forward. |

## Constraints on the next run

- The [release-N installer](../../scripts/lab/release_n_lab02_install.py) contains unfilled release and candidate pins and expects the former CLI, account, path and unit names. The [current archive](../../internal/releasebuild/build.go) ships the Shapebox names. Follow the [pinning procedure](../runbooks/release-n-lab02-install-tooling.md) after updating the tooling and testing its refusals. Do not reuse historical approvals, old release pins or stale lab keys.
- The [fresh-install drill](../runbooks/r8-fresh-install-drill.md) provides a separate procedure for a disposable VM and includes a reboot, qualification and teardown. It requires its own data mount. A drill pass does not imply the dedicated release-N workflow ran. The December 11 [reinstall confirmation](r8-p4-confirmation-2026-12-11.md) applies to that earlier build.
- The [Android resource contract](../../scripts/lab/android_managed_contract.py) returns identical minima for 2 and 100 cycles. Both require 6 vCPU, 22,011,707,392 bytes of available memory (20.5 GiB) and 210,856,050,688 bytes of free disk (196.375 GiB). lab02 misses all three minima. The parent cannot currently back a fresh Android data disk of that size even before its reserve. Reproduce from `scripts/lab` with `python3 -B -c 'import android_managed_contract as c; print(c.resources(2), c.resources(100))'`.
- For long Mac-driven windows the [lab evidence plan](../lab-evidence-plan.md#inputs-and-assumptions) calls for AC power and the lid open. At inspection AC was attached and the clamshell sensor reported closed. Check again at the actual window.

## Scope by window

This table maps the [lab evidence plan](../lab-evidence-plan.md#windows) to the observed baseline. It describes the work each window could test, without recording a pass.

| Window | Scope and remaining dependency |
| --- | --- |
| LW1 | Build, sign with lab-only custody, verify the release and bake both guest images. Update and pin the install tool, install, qualify and observe two certificate renewals on a single build. |
| LW8 disk | The [disk run](../runbooks/release-n-linux-100-cycle.md) belongs between LW1 build and installation in the S0 slot. Check physical write headroom, guest capacity, database and fixture compatibility before the 100 cycles. A failure needing retained evidence changes the install plan. |
| LW2–LW4 | One installation can exercise terminal, desktop, files, revocation, project isolation, request limits, interruption recovery and helper metrics. The installed tests require live guests and scoped accounts. |
| LW5–LW7 | One isolated installation can test checkpoint faults, guest network limits and OOM behavior. Helper interruption, pressure and fault injection need a dedicated window, preserved diagnostics and a recovery plan. |
| LW8 network | The external witness, access and prior windows are prerequisites. A network witness cannot act as another compute host. |
| LW9–LW10 | Same-parent object-store and extra-node VMs could test publication, retention, partitions, drain and rotation within measured capacity. Separate storage, a second node and test key custody still have to be provisioned for those cases. |
| LW11 | A measured load profile, stable installed stack and uninterrupted 72-hour slot are required for soak evidence. Short tests cannot establish supported capacity. |
| LW12 | Installed disaster recovery and CA replacement require scratch storage, independent key custody for the drill and at least two enrolled nodes for the CA exercise. Local PostgreSQL rehearsals have narrower scope. |
| LW13–LW14 | Reserve power-loss and shutdown windows for the end of the installation. Recovery, revocation and teardown must preserve required evidence and exclude unrelated guests. |
| LW15–LW17 | Managed Android exceeds the observed resources. Retained recovery requires separate authority over lab01. Public preview needs its separate DNS, certificate and externally reachable deployment. |
| LW18 | Independent-host testing needs another physical failure domain, including compatible hardware for durable suspend. The current lab cannot supply that evidence. |
