# Supported versions and beta policy

**Beta policy adopted 14 December 2026 ([U5](decisions-brief.md#upgrade-and-release)).** No production-supported release has been published. The [M0-11 matrix](reports/m0-baseline-and-compatibility-2026-11-17.md) records nested VMs on one parent. The [December hardware review](reports/hardware-admission-2026-12-13.md) adds a bare-metal SATA smoke test. The two-host compatibility matrix required by D-02 and M0-11 remains open.

## Version pins recorded in the repository

| Component | Recorded pin | Evidence in repository |
| --- | --- | --- |
| Host OS | Ubuntu 24.04 LTS, amd64 (x86_64) | [Linux user workflow](runbooks/linux-user-workflow.md), [node installer preflight report](reports/m1-installer-preflight-2026-11-06.md) |
| Host kernels observed | 6.8.0-147-generic, then 6.8.0-149-generic after later reboots of both lab VMs (Ubuntu 24.04 lab); lab 01 also ran with the unproven `no-kvmapf` boot parameter from 2026-11-15 | [M1 installer preflight](reports/m1-installer-preflight-2026-11-06.md), [fresh lab 02 report](reports/fresh-m0-lab-02-2026-11-16.md), [M0-11 consolidated matrix](reports/m0-baseline-and-compatibility-2026-11-17.md) |
| Host requirements | KVM (`/dev/kvm`), cgroup v2, explicitly selected XFS/reflink data storage | [Linux user workflow](runbooks/linux-user-workflow.md) |
| Firecracker and jailer | v1.16.0 x86_64, release archive SHA-256 `bd04e26952d4e158085778c6230a0b383d2619c319182e27eaa9d61a212e92d6` | [Firecracker adapter](architecture/firecracker-adapter.md), [fresh lab 02 report](reports/fresh-m0-lab-02-2026-11-16.md) |
| Go toolchain (build) | go1.27.3, enforced by `release-build` and `go.mod` | [signed release archives](signed-release-archives.md) |
| Release target | linux/amd64 only | [signed release archives](signed-release-archives.md) |
| PostgreSQL (qualification) | 16.15 | [M1 control-plane qualification](reports/m1-control-plane-qualification-2026-11-07.md) |
| Qualified Linux guest | Ubuntu 24.04.5, one qualified base profile | [qualified Linux base](reports/m2-qualified-linux-base-2026-11-13.md) |
| Android guest kernel (candidate) | 6.1.167 (candidate, not a supported release) | [Android kernel candidate](architecture/android-kernel-candidate.md) |

The Ubuntu 26.04 / kernel 7.0 machine described in the [M0 host assessment](reports/m0-host-assessment-2026-11-06.md) is a recorded deviation used for development only; it is not part of this matrix.

These observations cover bounded capabilities on isolated lab systems. Each report identifies what was tested. A new host kernel or Firecracker version needs reviewed qualification evidence before adoption.

## Release verification and installation

- Verify the signed manifest against the independently pinned production key and the expected version and target. The [test builds](reports/format4-rebuild-2026-12-14.md) carry disposable signatures only.
- Deliver fixes in a fresh signed release with updated SBOMs and notices. Use fresh installation until an upgrade procedure is qualified.
- An older signed archive may still verify. Operators can specify a minimum security epoch during verification or extraction. Reinstalling an older control plane cannot undo a schema upgrade. See [REL-05](security/findings-register.md#rel-05) and [upgrade limits](operator/upgrade.md).
- Update the Firecracker, kernel and Go toolchain pins together with the corresponding code changes and qualification evidence.

## Beta release policy

- **Fixes.** Only the latest beta release receives fixes, including security fixes. There are no backports to earlier beta releases.
- **Packaging.** The control plane and node agent ship together in one [signed Linux amd64 archive](signed-release-archives.md). Compose remains development-only.
- Give **30 days’ notice** before planned withdrawal of support for a Linux host or Firecracker version. For urgent security changes, give **immediate notice**. This notice policy does not extend fixes to older beta releases.
- **Release trust.** The owner chose offline Ed25519 custody with one sealed backup ([K1](decisions-brief.md#keys-and-custody)). Provisioning the production key and distributing its public key independently remain outstanding. Rotation is deferred past beta.
- **Project license.** The owner chose Apache-2.0 on 5 December 2026 (G4). See [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Release archives built from current source ship both files, and their SBOMs and `THIRD_PARTY_NOTICES` name Apache-2.0 ([#959](https://github.com/Shapehost/shapebox/pull/959)). Earlier builds, including the M5 lab releases, omit these files.
- **Host qualification.** The beta covers one tested Linux distribution and kernel pair. The exact pair still needs selection and qualification. Observing a kernel in a lab does not make it supported.

See [SECURITY.md](../SECURITY.md) for private vulnerability reporting and disclosure timelines.

See the [operator documentation](operator/README.md) and [known gaps](operator/known-gaps.md) for installation, upgrade, uninstall and recovery limits.

## Additional lab observations

The [lab Linux guest kernel](../scripts/lab/artifacts.json) is 6.1.155 x86_64, SHA-256 `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2`. [Independent publisher authentication](reports/s07-paired-inventory-2026-12-14.md) remains open.

The [December inventory](reports/hardware-admission-2026-12-13.md) additionally records Ubuntu host kernels `6.8.0-146-generic`, `6.8.0-151-generic` and `6.8.0-155-generic`, and PostgreSQL 16.16. These observations do not select the beta kernel. Use the [offline pair comparison](runbooks/lw18-preinstall-inventory.md#compare-two-verified-inventories-offline) to check kernel package agreement before a two-host drill.
