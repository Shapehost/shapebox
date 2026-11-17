# Known operator gaps

Status: DRAFT, written while preparing the M1-03 and M7-05 operator
documentation. Each entry is an operator capability that does **not** exist in
source on `codex/network-retention-integration`, with the evidence for that.
Owner decisions are marked as such. This list does not assign owners or dates.
The [implementation tracker](../implementation-tracker.md) remains the execution
record.

## Release and supply chain

| Gap | Evidence |
| --- | --- |
| Production release signing key custody, distribution, rotation and revocation (owner decision, D-03/D-04). Only a disposable test key has signed anything. | [signed release archives](../signed-release-archives.md), [SECURITY.md](../../SECURITY.md) |
| No source publication process. `release-build` produces no source archive. Where the source commit is published is undecided. That location matters for the MPL-2.0 obligation on the locally patched noVNC `core/rfb.js`. | [SBOM known limits](../signed-release-archives.md#sboms-and-third-party-notices) |
| No project licence (owner decision, D-03). The SBOM records the project licence as `NOASSERTION`. | [supported versions](../supported-versions.md) |
| `control-plane-recovery` is not in the release archive. The archive ships only `control-plane`, `guest-agent`, `node-agent` and `vmctl`. | `internal/releasebuild/build.go` (`names`) |
| No container image publication or signing. Compose is development-only, with native ARM64 evidence only. | [Compose](../control-plane-compose.md) |
| Release verification has no freshness or anti-rollback check. | [signed release archives](../signed-release-archives.md) |
| SBOMs do not cover guest images, Firecracker, kernels or PostgreSQL. There is no detached SBOM signature or attestation. | [SBOM known limits](../signed-release-archives.md#sboms-and-third-party-notices) |

## Security policy

| Gap | Evidence |
| --- | --- |
| No private vulnerability-reporting channel. The channel, acknowledgement target and disclosure window are owner placeholders. | [SECURITY.md](../../SECURITY.md) |
| Support window, backport policy and end-of-life notice period are undecided (owner decision). | [supported versions](../supported-versions.md#open-decisions-for-the-owner) |

## Install

| Gap | Evidence |
| --- | --- |
| No product command generates the control-plane execution signing key, or derives its unpadded base64url public key for a node's runtime trust document. Only the development Compose initializer generates one. | `internal/devcompose/init.go` is the only caller of `executiongrant.GenerateKey` |
| No shipped control-plane service unit. The operator writes their own service definition. | [linux-user-workflow](../runbooks/linux-user-workflow.md) |
| The `agents-cloud` account (UID/GID 61002) must be provisioned by hand. The installer only verifies it. | `internal/serviceinstall/account.go` |
| Enrollment tickets cannot be cancelled. A ticket whose issuance reply was lost stays live until it expires. | [node enrollment](../node-enrollment-setup.md) |
| Fresh persistent-install workflow qualification is pending, and native amd64 runtime is unqualified. | [linux-user-workflow](../runbooks/linux-user-workflow.md), tracker M1-03 |
| Node inventory listing fails above 1,000 nodes (no pagination). | `internal/enrollment/store.go` |

## Upgrade and maintenance

| Gap | Evidence |
| --- | --- |
| No node-service upgrade. `service-apply` refuses existing paths and any plan with a different digest. | `internal/serviceinstall/apply.go`, `replay.go` |
| The installer does not consult an upgrade preflight. The maintenance plan (`vmctl user node-maintenance-plan`) is advisory and read-only. Nothing in the installer checks it before it replaces runtime artifacts. | [upgrade](upgrade.md#maintenance-plan), [resilience drills](../runbooks/resilience-drills.md) |
| No drain-only cordon. `maintenance=true` also refuses resume, so suspended machines must be resumed and stopped before you cordon, inside a supervised window. | `internal/machines/checkpoint_resume.go` |
| RAM checkpoints cannot survive a reboot or a host stack change. Old-boot checkpoint recovery and BMC fencing are absent. | [checkpoint ownership](../checkpoint-ownership.md), [resilience drills](../runbooks/resilience-drills.md) |
| The drain, upgrade and other M7-02 resilience drills are specified but have not run on an installed node. | [resilience drills](../runbooks/resilience-drills.md) |
| No control-plane upgrade or rollback procedure. Migrations are forward-only and an older binary refuses a newer schema. Recovery means restoring into a fresh installation. | `migrations/migrate.go` |
| Node revocation is API- and dashboard-only (no `vmctl` subcommand), with no un-revoke. | `internal/httpapi`, `cmd/vmctl/user_onboarding.go` |

## Trust and keys

| Gap | Evidence |
| --- | --- |
| The helper trusts a single execution public key, so a key cut-over needs a helper restart. The control plane can keep verifying its own retained grant records after a scheduled rotation (`execution_retired_public_keys`, at most four, verification only), but no product command performs the rotation and the rotation drill has not run on an installed node. | `internal/serviceinstall/runtime_config.go`, `internal/machines/execution_key_rotation.go`, [resilience drills](../runbooks/resilience-drills.md#m7-execution-key-rotation--cp-execution-signing-key-rotation) |
| No node CA or execution-key rotation feature. After a fenced restore, both installations hold the same keys. | [disaster recovery](../runbooks/disaster-recovery.md#identity-fencing-and-nodes) |
| Development TLS certificates (30 days) are not rotated, and the initializer cannot renew them. | [Compose](../control-plane-compose.md) |

## Uninstall

| Gap | Evidence |
| --- | --- |
| No product uninstall for either installer front end. It does not remove units, configuration, releases, journals or node state. | [uninstall](uninstall.md) |
| Forwarding rollback (`network-recover`) works only within the same boot. | [managed forwarding](../architecture/managed-ipv4-forwarding.md) |
| The only teardown tools that exist are one-run lab tools pinned to specific hosts. | [d03d teardown](../runbooks/retained-d03-installation-teardown.md) |

## Snapshot publications

| Gap | Evidence |
| --- | --- |
| Remote retention, collection and multipart cleanup are not qualified on an independent provider (P0-11): delete/list consistency, versioning and object lock are untested. Evidence is local PostgreSQL and SeaweedFS only. | [publications](publications.md), [M4 report](../reports/m4-remote-retention-gc-2026-11-17.md) |
| The control plane does not record which nodes hold which destination credentials. A reassigned collector is checked only by the identity it reports when it asks for work. | `internal/machines/publication_collection_reassign.go` |
| `source_declared_lost` is an unverified administrator declaration. There is no product "node lost" state. | [publications](publications.md#collection-when-the-collector-node-is-lost) |
| Restore onto a second host with the source unavailable (M4-02) has no installed or second-host acceptance. | tracker M4-02 |
| A canceled-upload sweep stops (and keeps the debt charged) above 1,048,576 chunk keys or 2,048 manifests in one project. | `internal/snapshotpublication/sweep.go` |
| No automatic retention policy. Every deletion is an explicit request. | [publications](publications.md) |

## Observability and operations

| Gap | Evidence |
| --- | --- |
| No dashboards, alert rules or distributed tracing. Metrics listeners are unauthenticated plain HTTP. | [observability](../observability.md#remaining-work) |
| No product log retention or shipping configuration. | [diagnostics](diagnostics.md) |
| No multi-day soak has run. | [soak](../runbooks/soak.md) |
| No backup scheduling, retention or off-site copies, and no installed DR drill. Node-side state is not backed up. | [disaster recovery](../runbooks/disaster-recovery.md#remaining-gates) |
| No high availability for the control plane. | [Compose](../control-plane-compose.md) |
