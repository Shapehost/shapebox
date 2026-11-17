# Security policy

Status: DRAFT. The reporting channel below is an OWNER DECISION that has not been made. Until the owner fills it in, this repository has no verified private vulnerability-reporting channel, and nothing here promises a response time or a fix.

## Reporting a vulnerability

> **OWNER DECISION REQUIRED (tracker M7-05, related to D-03/D-04):** choose and publish one private channel before any public release or preview, then replace this block. Candidates are GitHub private vulnerability reporting for the repository, a dedicated security mailbox on a domain the project controls, or both. Do not invent an address; do not point at a personal mailbox.
>
> Reporting channel: `<OWNER TO FILL IN: private channel and address>`
> Encryption key / fingerprint (optional): `<OWNER TO FILL IN or remove>`
> Acknowledgement target: `<OWNER TO FILL IN: for example N business days>`
> Disclosure coordination window: `<OWNER TO FILL IN>`

Until the channel is filled in, do not file vulnerability details in public issues or pull requests. Report only to a channel the owner has confirmed out of band.

## What to include

Affected component and version (release tag and source commit from the signed manifest), the deployment shape, impact, reproduction steps and any proposed mitigation. Do not send credentials, enrollment tickets, private keys, tenant disks or memory checkpoints.

## Scope

In scope are the control plane, node agent, guest agent, `vmctl`, the release/verification tooling and the packaging in this repository, when run on a [supported version combination](docs/supported-versions.md). Issues in upstream components (Firecracker, the Linux kernel, Go, PostgreSQL, Go modules and the vendored browser libraries) should also be reported upstream; the per-binary SBOMs and `THIRD_PARTY_NOTICES` in each release archive identify the exact versions shipped.

## Supported versions and fixes

See [docs/supported-versions.md](docs/supported-versions.md). The support window and backport policy are an open owner decision. No release has been published as production-supported yet.

## Release trust caveat

Release signatures authenticate bytes to an independently pinned public key; see [signed release archives](docs/signed-release-archives.md). The signing key used so far is a disposable test key. Production key provisioning, custody, rotation and revocation are open decisions (D-03/D-04). Do not treat any artifact signed with the test key as a production release.
