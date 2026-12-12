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
| No source publication process. `release-build` produces no source archive. The owner decided on 2026-12-05 (G4) that the source is published on public GitHub, which meets the MPL-2.0 obligation on the locally patched noVNC `core/rfb.js` ([NOTICE](../../NOTICE)), and the repository is public since 2026-12-10, so the obligation is met for every release whose source commit is pushed there. | [SBOM known limits](../signed-release-archives.md#sboms-and-third-party-notices) |
| The project licence is Apache-2.0 ([LICENSE](../../LICENSE), owner decision G4, 2026-12-05). Release archives built from current source ship `LICENSE` and `NOTICE` at the archive root, each SBOM declares `Apache-2.0` for its binary and `THIRD_PARTY_NOTICES` points at both files ([#959](https://github.com/Shapehost/shapebox/pull/959)). Releases built earlier, including every M5 lab release, carry neither file and still say the project has no licence file; they stay valid. A release without the files is refused: manifest format 4, the only format `release-build` signs since the rename (slice R5), requires them, as format 3 did from 2026-12-06, and the bootstrap helper for it is `scripts/release/verify-bootstrap-v4.py`. Pre-rename releases signed as format 1 or 2 were not required to carry them. | [signed release archives](../signed-release-archives.md#sboms-and-third-party-notices) |
| No container image publication or signing. Compose is development-only, with native ARM64 evidence only. | [Compose](../control-plane-compose.md) |
| Release verification has no freshness or anti-rollback check. | [signed release archives](../signed-release-archives.md) |
| SBOMs do not cover guest images, Firecracker, kernels or PostgreSQL. There is no detached SBOM signature or attestation. | [SBOM known limits](../signed-release-archives.md#sboms-and-third-party-notices) |

## Security policy

| Gap | Evidence |
| --- | --- |
| The vulnerability-reporting policy is set (GitHub private vulnerability reporting, 5 business-day acknowledgement, 90-day disclosure; owner decision G5), and the channel is live: the repository is public and private reporting is enabled for it (since 2026-12-10). | [SECURITY.md](../../SECURITY.md) |
| Support window, backport policy and end-of-life notice period are undecided (owner decision). | [supported versions](../supported-versions.md#open-decisions-for-the-owner) |
| Request-limit defaults are untuned: only local in-process measurements exist, no lab-host, real-proxy or browser-population load test. The in-process limits and global ceilings are per process; the abuse budgets (login and password attempts per address and per account, node redeem per address, ticket issuance and expensive project mutations per user) are shared across processes and restarts in PostgreSQL, tested only with several limiter instances on one containerized database, and `project_mutation` fails open to the per-process limit when the limiter table is unavailable. During a flood of the login page itself a browser at an unknown address cannot load the login form, and during a forged preview flood new previews cannot open (known addresses and recognized preview sessions keep service). | [request limits](request-limits.md#not-covered) |
| Stream and relay fair shares (one user or project per pool) are per control-plane process and per node relay connection only: several processes each apply their pools in full, and there is no shared fairness across processes. The node agent's default `relay_project_percent` of 50 lets one project use 1 of 2 desktop, 1 of 2 file and 2 of 4 preview streams per node; single-project nodes that need more must set 100 (each proxied preview HTTP request is one stream, so a page issuing more than two concurrent requests gets `409` for the excess). A desktop or file-stream close is answered after the node released the slot, so a same-machine reattach the control plane admits is not refused by the one-slot share; only a degraded teardown can still refuse one attach (`capacity` or `node_unavailable`). The terminal relay's two-call window per node is shared per project by the control plane (one slot per project at the default `stream_shares.project_percent`; a call waits for a slot instead of closing its stream, BRW-81). Local tests only. | [request limits](request-limits.md#stream-and-relay-fair-shares) |

## Install

| Gap | Evidence |
| --- | --- |
| The shipped control-plane unit (`share/systemd/shapebox-control-plane.service`) is installed by hand: no command copies the binary, configuration or unit, and no installer journal or replay covers them. The unit has only static checks: source tests, plus `systemd-analyze verify` (no warnings) and `systemd-analyze security` (exposure 1.4) with Debian 13's systemd, not Ubuntu 24.04's. It has not been started on an installed host. | `packaging/systemd/`, [install](install.md#control-plane-service-unit) |
| The node `shapebox` account (UID/GID 61002) must be provisioned by hand. The installer only verifies it. The control-plane `shapebox-cp` account has a shipped `sysusers.d` file, but nothing applies it. | `internal/serviceinstall/account.go`, `packaging/sysusers.d/` |
| Fresh persistent-install workflow qualification is pending, and native amd64 runtime is unqualified. | [linux-user-workflow](../runbooks/linux-user-workflow.md), tracker M1-03 |

## Upgrade and maintenance

| Gap | Evidence |
| --- | --- |
| No node-service upgrade. `service-apply` refuses existing paths and any plan with a different digest. | `internal/serviceinstall/apply.go`, `replay.go` |
| The installer's upgrade preflight is node-local only. Since [PR #368](https://github.com/Shapehost/shapebox/pull/368) (`15f485d3`), `service-plan` and the fresh `service-apply` path refuse before any side effect when the runtime workspace is not drained (`ErrUpgradeRuntimeNotDrained`) or holds checkpoint history not verified as fully collected (`ErrUpgradeCheckpointDependency`), with no override. The installer still does not consult the control-plane maintenance plan, and kernel, microcode or Firecracker package changes made outside the installer are not intercepted. The preflight has not run on an installed node. | `internal/serviceinstall/upgrade_preflight.go`, [upgrade](upgrade.md#maintenance-plan), [resilience drills](../runbooks/resilience-drills.md) |
| Drain-only mode exists in source only. Since [PR #368](https://github.com/Shapehost/shapebox/pull/368) (`15f485d3`, migration `0061_node_drain_mode`), `shapebox user node-maintenance-set` moves a node between `active`, `draining` and `cordoned`; `draining` still allows same-host resume, snapshot and publication for machines already on the node. The drain drill has not run on an installed node, and leaving maintenance still goes through `node-capacity-set`. | `internal/machines/node_maintenance.go`, `internal/httpapi/node_maintenance.go`, [resilience drills](../runbooks/resilience-drills.md) |
| RAM checkpoints cannot survive a reboot or a host stack change. Old-boot checkpoint recovery and BMC fencing are absent. | [checkpoint ownership](../checkpoint-ownership.md), [resilience drills](../runbooks/resilience-drills.md) |
| The drain, upgrade and other M7-02 resilience drills are specified but have not run on an installed node. | [resilience drills](../runbooks/resilience-drills.md) |
| No control-plane upgrade or rollback procedure. Migrations are forward-only and an older binary refuses a newer schema. Recovery means restoring into a fresh installation. | `migrations/migrate.go` |
| Node revocation has no un-revoke. A revoked host must re-enroll with a new ticket and a new identity. | `internal/enrollment/store.go` (`Revoke`) |

## Trust and keys

| Gap | Evidence |
| --- | --- |
| Execution-key rotation is unqualified. Since [PR #368](https://github.com/Shapehost/shapebox/pull/368) (`15f485d3`), the helper runtime trust accepts `retired_public_keys` (at most four, verification only) and picks the key named by each grant's `key_id`, so the cut-over itself needs no helper restart. Staging the retired key still needs one helper restart before the rotation, side-effecting helper operations re-verify retained records only under the current request's key (mixed-key history fails closed), no product command performs the rotation, and the rotation drill has not run on an installed node. | `internal/serviceinstall/runtime_config.go`, `internal/machines/execution_key_rotation.go`, [resilience drills](../runbooks/resilience-drills.md#m7-execution-key-rotation--cp-execution-signing-key-rotation) |
| Authority-key rotation is incomplete ([OPS-05](../security/findings-register.md#ops-05)). A rolling node CA rotation exists for nodes that run a K3 agent (`shapebox node trust-stage`, then `shapebox user node-ca-rotation stage`, `cutover` and `retire`; [node CA rotation](nodes.md#node-ca-rotation)), but it has not been drilled on installed nodes, the installer does not record a staged trust set (INS-01 U3a), and pre-K3 nodes block the cut-over until they are upgraded, excluded or revoked. For those, and for a CA that expires before its nodes run a K3 agent, the path is the interim [node CA replacement](../runbooks/node-ca-replacement.md) (OPS-36): re-enroll every node under a new CA. No command rotates the execution signing key (row above). A fenced restore gives the target fresh keys (K1); after a takeover the restored installation still holds the source's keys. | [disaster recovery](../runbooks/disaster-recovery.md#identity-fencing-and-nodes), [nodes](nodes.md#node-ca-rotation) |
| Development TLS certificates (30 days) are not rotated, and the initializer cannot renew them. | [Compose](../control-plane-compose.md) |

## Uninstall

| Gap | Evidence |
| --- | --- |
| No product uninstall for either installer front end. It does not remove units, configuration, releases, journals or node state. | [uninstall](uninstall.md) |
| Forwarding rollback (`network-recover`) works only within the same boot. | [managed forwarding](../architecture/managed-ipv4-forwarding.md) |
| Besides the read-only [`shapebox node teardown-plan`](node-teardown-plan.md) and [`teardown-apply`](node-teardown-apply.md), which the code refuses for anything but a lab drill (human question Q4 is answered, but production use is not built), the teardown tools that exist are one-run lab tools pinned to specific hosts. | [d03d teardown](../runbooks/retained-d03-installation-teardown.md) |

## Snapshot publications

| Gap | Evidence |
| --- | --- |
| Remote retention, collection and multipart cleanup are not qualified on an independent provider (P0-11): delete/list consistency, versioning and object lock are untested. Evidence is local PostgreSQL and SeaweedFS only. | [publications](publications.md), [M4 report](../reports/m4-remote-retention-gc-2026-11-17.md) |
| Every node holding the publication credential can delete any publication object. Readers refuse overwritten or rolled-back objects, but a deletion is found only when that publication is read, and is permanent without bucket versioning. Versioning and object lock are reported (opt-in `publication_bucket_check`) but not required by default (D-05). The narrowed per-role policy is a proposal. | [bucket protection](bucket-protection.md) |
| The control plane records which nodes hold which destination credentials ([credential holders](publications.md#credential-holders), SNP-06/SNP-13 S1–S3). Enforcement is opt-in (`publication_collector_holders` `"enforce"`, [enforcement](publications.md#enforcement)); with the default `"off"` a reassigned collector is still checked only by the identity it reports when it asks for work. Revoked nodes' credentials still need rotating at the provider by hand; the administrator-only [rotation report](publications.md#credential-rotation-report) lists them and blocks nothing (Q3). | `internal/machines/publication_collection_reassign.go`, `internal/machines/publication_credential_holders.go` |
| `source_declared_lost` is an unverified administrator declaration. There is no product "node lost" state. | [publications](publications.md#collection-when-the-collector-node-is-lost) |
| Restore onto a second host with the source unavailable (M4-02) has no installed or second-host acceptance. | tracker M4-02 |
| A canceled-upload sweep keeps the debt charged above 65,536 manifests in one project, and a collection plan names at most 1,024 other publications. Chunk keys have no total bound. | `internal/snapshotpublication/sweep.go`, [publications](publications.md#large-collections) |
| No automatic retention policy. Every deletion is an explicit request. | [publications](publications.md) |

## Observability and operations

| Gap | Evidence |
| --- | --- |
| Alert rules exist ([OPS-04](../security/findings-register.md#ops-04), partial), but nothing delivers an alert to a person: routing to a pager or channel needs an operator decision, and no installed Prometheus has evaluated the rules. Grafana dashboards and log-based trace context (`traceparent`) exist but are checked only against the source; no installed Grafana has rendered the dashboards, and no span exporter or tracing backend is chosen. Metrics listeners are unauthenticated plain HTTP. | [observability](../observability.md#alerting-minimum), [alerts runbook](../runbooks/alerts.md) |
| No product log retention or shipping configuration. | [diagnostics](diagnostics.md) |
| No multi-day soak has run. | [soak](../runbooks/soak.md) |
| Scheduled control-plane backups exist in source only ([OPS-03](../security/findings-register.md#ops-03), partial): a daily timer with a scratch-database restore check, optional sealing, bounded retention and alerts, never run on an installed host. There is no off-site copy (only an optional operator hook, no destination: D-05), no product retention policy (D-06) and no installed DR drill. Node-side state is not backed up; lost nodes are re-enrolled. | [scheduled backups](../runbooks/control-plane-backup-schedule.md#remaining-gates), [DR drill](../runbooks/control-plane-dr-drill.md), [disaster recovery](../runbooks/disaster-recovery.md#remaining-gates) |
| No high availability for the control plane. | [Compose](../control-plane-compose.md) |
| Long-running guest exec jobs are source-only. No shipped image has the job-capable guest agent: every job is refused `unsupported_by_guest` until the Linux and desktop rootfs are rebuilt and qualified. Jobs are not lab-qualified, have no output streaming, and refuse suspend/checkpoint while active. | [guest exec jobs](guest-exec-jobs.md#compatibility-and-rebuilds) |
| A suspend that fails after the helper's durable suspend intent can be aborted back to running by a project writer only where the operator turned on `checkpoint_suspend_abort` (CKP-105 S4). It is off by default, and must stay off outside a lab, until the S0(a) real-Firecracker check (one API request at a time) has run in a lab window. With it off, such a machine stays held until installation teardown; residue the probe classifies as publication-traced or source-exited has no product exit yet (S6); owner-lost residue goes to the platform operator's R4 disposal (S5b) and then leaves service by delete only. An abort the helper refuses (`owner_lost`, `publication_traced`, `observation_stale`) holds the checkpoint `suspend_recovery_required` with the abortable observation it was admitted on: no probe is issued again and the R4 disposal (S5b) does not take it, so it stays held until a later slice or teardown; so does an admitted abort whose node is revoked or reboots before it settles (alert `ShapeboxCheckpointSuspendAbortStuck`). | [failed suspend abort](checkpoint-suspend-abort.md), [design](../design/checkpoint-post-pause-recovery.md) §10.6 |

## Accepted beta limitations

These are not missing features but owner decisions of 2026-12-05 that limit
what the beta can claim.

| Limitation | Evidence |
| --- | --- |
| **Security review is a self-review.** The owner reviews the threat model, the reboot contract questions and the register, and signs each milestone exit (decisions brief G3, "I review it myself"). No independent or second reviewer has looked at the system, so no document here is an independent security review, and the beta must not be described as independently reviewed. | [decisions brief G3](../decisions-brief.md#process-and-governance), [SEC-01](../security/findings-register.md#sec-01) |
| Snapshot data (local snapshots, RAM checkpoints, publications) is not encrypted at rest; the beta relies on a trust statement instead. Accepted for the beta only: client-side encryption of publications is required before GA (register blocker 5). | [snapshot storage trust statement](snapshot-storage-trust-statement.md), [SEC-03](../security/findings-register.md#sec-03) |
| Guest egress is open to `1.1.1.1:53` and TCP 80/443 under per-guest limits for a capped beta. Abuse handling is manual: no per-guest drop metric or alert, no flow log and no network quarantine. Accepted for a capped beta only: an allowlist proxy is required before an open beta (register blocker 3). | [guest egress abuse procedure](guest-egress-abuse-procedure.md), [SEC-06](../security/findings-register.md#sec-06) |
| Tenant-visible residuals accepted for the beta (payload purge is not erasure, forks copy credentials, file-transfer and terminal limits). | [limitations for tenants](../tenant-limitations.md) |

## Closed since the first draft

These entries were removed from the tables above. Each one is a source change
with unit and PostgreSQL tests, not installed-host evidence.

| Former gap | Now |
| --- | --- |
| `control-plane-recovery` was not in the release archive. | The archive ships it with its own SBOM and notices coverage ([install](install.md#1-verify-the-signed-release)). |
| No product command generated the execution signing key or derived its public key. | `shapebox execution-key-init` and `shapebox execution-key-public` ([install](install.md#execution-signing-key)). |
| No shipped control-plane service unit. | `share/systemd/shapebox-control-plane.service` and an optional `share/sysusers.d` account file ([install](install.md#control-plane-service-unit)). |
| Enrollment tickets could not be cancelled. | `shapebox user enrollment-ticket-cancel`, `POST /v1/node-enrollments/{id}/cancel` ([nodes](nodes.md#cancelling-a-ticket)). |
| Node inventory failed above 1,000 nodes. | Cursor pagination: `GET /v1/nodes?limit=N&after=ID`, and `shapebox user nodes` follows it ([nodes](nodes.md#inventory)). |
| Node revocation had no `shapebox` subcommand. | `shapebox user node-revoke --node ID --confirm ID` ([nodes](nodes.md#revocation)). |
| Expired-certificate recovery tickets could not be cancelled (register INS-08). | `shapebox user certificate-recovery-cancel`, `POST /v1/nodes/{node}/certificate-recoveries/{id}/cancel` ([nodes](nodes.md#cancelling-a-certificate-recovery-ticket)). |

## Removed commands

| Removed | What to do |
| --- | --- |
| `shapebox node install --plan-for-apply` and `--apply-plan`, the root inventory-agent installer, with no deprecation period (owner decision 2026-12-11, [INS-44](../security/findings-register.md#ins-44)). | Install with `shapebox node service-plan`/`service-apply`. An existing inventory-agent installation is not migrated and no teardown covers it: remove it by hand, then reinstall ([removed workflow](../node-installer-apply.md), [install](install.md#3-node-preflight-plan-apply)). |
