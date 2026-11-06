# Agents Cloud

Implementation workspace for a self-hosted, open-source Firecracker orchestrator for Linux and Android environments.

**Current stage:** M0 nested-lab qualification remains in progress; bounded M1 durable operation/outbox/migration foundation is being integrated separately. Linux100-cycle checkpoint, restricted networking, storage/clock and first Android boot/ADB/software-display evidence are recorded. See the tracker for measured results and remaining gates; the complete product and dedicated-host qualification are not ready. The source plan proposes Apache-2.0 for original code; no license decision or license grant is made by this README. The working CLI name `vmctl` remains illustrative.

## Start here

1. Read the [implementation plan](firecracker-orchestrator-implementation-plan.md), copied unchanged from the supplied document dated 6 November 2026.
2. Complete the **Start Milestone 0** checklist in [prerequisites](docs/prerequisites.md). Later milestone prerequisites are listed separately.
3. Work through [the implementation tracker](docs/implementation-tracker.md), recording owners, blockers, commits and evidence as work proceeds.
4. Use the [development guide](docs/development.md) for the Go1.27.3 toolchain and isolated PostgreSQL checks.
5. Record exact version pins and measurements using the [lab qualification report template](docs/lab-qualification-report-template.md). Copy it for each qualification run; an empty template is not evidence.

The first engineering deliverable is a reproducible two-host Linux KVM lab and a measured compatibility report. Android support, suspend/resume correctness and storage behavior must be demonstrated before the product relies on them. A macOS checkout can support editing and applicable unit/contract checks; runtime qualification takes place on dedicated supported Linux KVM hosts.

## Lab assessment

The nominated LAN host has working KVM access but runs Ubuntu 26.04 on ext4 with other active labs. Read the [live host assessment](docs/reports/m0-host-assessment-2026-11-06.md) and [VM-first lab options](docs/m0-lab-options.md) before setup. Nested development can precede dedicated qualification; [one nested lab VM is now prepared](docs/reports/m0-lab-provisioned-2026-11-06.md), and the [first jailed Linux boot has passed](docs/reports/m0-first-jailed-boot-2026-11-06.md). Broader M0 qualification remains open.

## Working rules

- Keep the supplied plan intact as the planning baseline. Record accepted deviations and their rationale in the tracker and link a decision document when necessary.
- Use a dedicated feature/fix branch, focused local validation, a descriptive commit and a GitHub pull request for completed changes. Never commit directly to `main`.
- Review the latest revision and satisfy relevant tests, required checks and required approvals before merging. Do not introduce hosted CI workflows without an explicit decision.
- Do not store credentials, enrollment tickets, private keys, access-bearing URLs, tenant disks or memory checkpoints in Git. Keep sensitive test artifacts in restricted storage; track sanitized reports and non-secret artifact identifiers here.
- Provisioning, device erasure and production deployment require their own authorized scope. These planning documents do not provision or authorize changes to a host.

The tracker is the execution record, the prerequisites document is the readiness checklist, and the source plan is the architectural baseline. Milestone estimates are planning ranges from the source, not committed dates.
