# Supported versions policy (draft)

Status: DRAFT for owner review (tracker M7-05). This document records the version pins that the repository and its lab qualification reports already use, as a starting point for a supported matrix. These pins were exercised only in nested lab VMs on a single parent machine; this is not the two-host compatibility matrix required by D-02 and M0-11, which remains open. The [M0-11 consolidated matrix](reports/m0-baseline-and-compatibility-2026-11-17.md) records the same single-parent pins from existing receipts. It does not declare any release production-supported, and it does not commit to a support window. Items marked OPEN DECISION need the owner.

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

These pins describe what was qualified, in isolated labs, for bounded capabilities. They are not a statement that every listed combination has passed every acceptance test; consult each report for its scope. Qualification of new host kernels (for example a later Ubuntu 24.04 HWE kernel) and new Firecracker releases requires a fresh reviewed qualification run before the matrix is widened.

## Proposed policy (to adopt or amend)

- Only combinations in the table above are supported. A host OS, kernel series, Firecracker/jailer version or CPU architecture outside the table is unsupported until a qualification report adds it.
- A release is supported only if its signed manifest verifies against the independently pinned production key (see the trust caveat in [signed release archives](signed-release-archives.md)), and only for the target in that manifest.
- Security fixes are published as a new signed release with updated SBOMs and notices. In-place upgrade and rollback are not delivered yet, so every fix is delivered by fresh installation until an upgrade procedure is accepted. Release verification has no automatic anti-rollback check: an operator can assert a floor with `shapebox release verify|extract --min-security-epoch N`, and the node agent and control plane record and report their security floors without refusing yet ([REL-05](security/findings-register.md#rel-05), slices A0–A3). The only refusing downgrade guard is that a control-plane binary refuses a database with a migration version it does not know, so a schema upgraded by a newer control plane cannot be rolled back by reinstalling the older binary (see [operator upgrade notes](operator/upgrade.md)).
- Firecracker, kernel and Go toolchain updates change the pins in this document and in the code in the same reviewed change, with qualification evidence.

## OPEN DECISIONS for the owner

1. **Support window.** Which release lines receive security fixes and for how long: `<OWNER TO FILL IN, for example latest minor only / last N minors / N months>`.
2. **Backport policy.** Whether fixes are backported to older minors or only shipped on the newest line: `<OWNER TO FILL IN>`.
3. **End-of-life notice period** before a release line or a host OS/Firecracker pin stops being supported: `<OWNER TO FILL IN>`.
4. **Production signing key custody** and the public-key distribution channel (D-03/D-04). Until decided, no release is production-supported.
5. **Project license**: decided 2026-12-05 (D-03, brief G4): Apache-2.0, see [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Release archives built from current source ship both files, and their SBOMs and `THIRD_PARTY_NOTICES` name Apache-2.0 ([#959](https://github.com/ccycv/agents-cloud/pull/959)); releases built earlier, including the M5 lab releases, do not.
6. Which host kernels beyond the observed 6.8.0-147-generic and 6.8.0-149-generic are accepted for Ubuntu 24.04.

Vulnerability reporting: see [SECURITY.md](../SECURITY.md) (decided 2026-12-05, brief G5).

Operator install, upgrade, uninstall and recovery boundaries: see [operator documentation](operator/README.md) and its [known gaps](operator/known-gaps.md).
