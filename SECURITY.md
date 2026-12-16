# Security policy

Status: policy decided by the owner on 2026-12-05 (decisions brief G5). The channel is live: the repository is public and GitHub private vulnerability reporting is enabled for it (both since 2026-12-10).

## Reporting a vulnerability

Report privately through **GitHub private vulnerability reporting** for this repository: open the repository's **Security** tab and choose **Report a vulnerability** (`https://github.com/Shapehost/shapebox/security/advisories/new`). The report and the discussion stay private between you and the maintainers until an advisory is published.

- **Acknowledgement:** within **5 business days** of your report.
- **Disclosure window:** **90 days** from the report. We aim to ship a fix and publish an advisory within that window. If a fix needs longer, we agree a date with you before the 90 days end. If a fix ships sooner, we coordinate the advisory date with you.
- **Credit:** reporters are credited in the advisory unless they ask not to be.

There is no security mailbox and no encryption key: GitHub's private reporting is the only channel. Do not file vulnerability details in public issues, pull requests or discussions.

The project has one maintainer, who also reviews its security (see [known gaps](docs/operator/known-gaps.md#security-policy)). The targets above are what that maintainer commits to; there is no on-call security team.

### If the button is not shown

GitHub shows the **Report a vulnerability** button only to signed-in users. If you are signed in and still do not see it, private reporting is off: do not post details anywhere public.

## What to include

Affected component and version (release tag and source commit from the signed manifest), the deployment shape, impact, reproduction steps and any proposed mitigation. Do not send credentials, enrollment tickets, private keys, tenant disks or memory checkpoints.

## Scope

In scope are the control plane, node agent, guest agent, `shapebox`, the release/verification tooling and the packaging in this repository, when run on a [supported version combination](docs/supported-versions.md). Please also report issues in upstream components to their maintainers.

The [signed release archive](docs/signed-release-archives.md) includes per-binary SBOMs and `THIRD_PARTY_NOTICES` for Go, linked modules and vendored browser libraries. For Firecracker, jailer, Linux kernels and PostgreSQL, include the versions actually deployed. Distinguish the host kernel from the guest kernel. The [lab version records](docs/supported-versions.md#version-pins-recorded-in-the-repository) describe the test systems only.

Tenant-visible limitations that are accepted for the beta are listed in [limitations for tenants](docs/tenant-limitations.md). Reports that one of them is worse than described are in scope.

## Supported versions and fixes

Only the latest beta release receives fixes, including security fixes. Earlier beta releases receive no backports. Planned withdrawal of support for a Linux host or Firecracker version gets 30 days’ notice. Urgent security changes get immediate notice. The [beta policy](docs/supported-versions.md) covers one tested host distribution and kernel pair. The exact kernel remains unselected, and no production-supported release has been published.

## Release trust caveat

Release signatures authenticate bytes to an independently pinned public key; see [signed release archives](docs/signed-release-archives.md). The signing key used so far is a disposable test key. The owner decided custody on 2026-12-05 (offline Ed25519 key, brief K1), but that key does not exist yet; rotation and revocation procedures are still open. Do not treat any artifact signed with the test key as a production release.
