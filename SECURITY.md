# Security policy

Status: policy decided by the owner on 2026-12-05 (decisions brief G5). The channel is live only once the repository is public and GitHub private vulnerability reporting is enabled for it (owner actions); until then, see [Before the channel is live](#before-the-channel-is-live).

## Reporting a vulnerability

Report privately through **GitHub private vulnerability reporting** for this repository: open the repository's **Security** tab and choose **Report a vulnerability** (`https://github.com/Shapehost/shapebox/security/advisories/new`). The report and the discussion stay private between you and the maintainers until an advisory is published.

- **Acknowledgement:** within **5 business days** of your report.
- **Disclosure window:** **90 days** from the report. We aim to ship a fix and publish an advisory within that window. If a fix needs longer, we agree a date with you before the 90 days end. If a fix ships sooner, we coordinate the advisory date with you.
- **Credit:** reporters are credited in the advisory unless they ask not to be.

There is no security mailbox and no encryption key: GitHub's private reporting is the only channel. Do not file vulnerability details in public issues, pull requests or discussions.

The project has one maintainer, who also reviews its security (see [known gaps](docs/operator/known-gaps.md#security-policy)). The targets above are what that maintainer commits to; there is no on-call security team.

### Before the channel is live

If the **Report a vulnerability** button is not shown, the channel is not live yet and you should not post details anywhere public. Wait for the repository to be published with private reporting enabled.

## What to include

Affected component and version (release tag and source commit from the signed manifest), the deployment shape, impact, reproduction steps and any proposed mitigation. Do not send credentials, enrollment tickets, private keys, tenant disks or memory checkpoints.

## Scope

In scope are the control plane, node agent, guest agent, `shapebox`, the release/verification tooling and the packaging in this repository, when run on a [supported version combination](docs/supported-versions.md). Issues in upstream components (Firecracker, the Linux kernel, Go, PostgreSQL, Go modules and the vendored browser libraries) should also be reported upstream; the per-binary SBOMs and `THIRD_PARTY_NOTICES` in each release archive identify the exact versions shipped.

Tenant-visible limitations that are accepted for the beta are listed in [limitations for tenants](docs/tenant-limitations.md). Reports that one of them is worse than described are in scope.

## Supported versions and fixes

See [docs/supported-versions.md](docs/supported-versions.md). The support window and backport policy are an open owner decision. No release has been published as production-supported yet.

## Release trust caveat

Release signatures authenticate bytes to an independently pinned public key; see [signed release archives](docs/signed-release-archives.md). The signing key used so far is a disposable test key. The owner decided custody on 2026-12-05 (offline Ed25519 key, brief K1), but that key does not exist yet; rotation and revocation procedures are still open. Do not treat any artifact signed with the test key as a production release.
