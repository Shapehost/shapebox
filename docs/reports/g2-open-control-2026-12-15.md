# G2 control plane dispositions, 15 December 2026

At `d11f934e6`, the A3 selection contains 37 [register](../security/findings-register.md)
rows requiring a disposition. This retrospective review compared source,
[owner decisions](../decisions-brief.md) and existing reports. It preserves
all statuses. Earlier runs apply to their stated revisions and environments.
No new execution, lab verification or human approval is claimed.
Source paths below start in [internal](../../internal) unless specified.

## Open findings (16)

| Finding | Evidence reviewed | Remaining work |
| --- | --- | --- |
| INS-02 | `httpapi/oidc.go` passes authentication age to the provider. The [access matrix](../design/identity-access-matrix.md) exercises synthetic MFA claims and local passwords. | No shared provider was selected. Qualify actual administrator claim values, freshness and account administration before restricting password sessions. |
| INS-05 | `auth/oidc.go` supports binding and unbinding. [Standalone login](s11-local-administrator-2026-12-14.md) covers the local administrator path. | Demonstrate organizational provisioning, membership changes and recovery on the deployment. |
| INS-13 | Local sessions in `auth/auth.go` can outlive an upstream refusal. [OIDC restart](oidc-process-restart-2026-12-15.md) checks pending flows only. | Implement and demonstrate the A1 next-provider-check revocation decision, including logout and disabled accounts. |
| OPS-03 | `cprecovery/schedule.go` plans retention. A [sealed copy](scheduled-copy-2026-12-14.md) restored locally through the operator hook. | Verify installed timers, off-site custody, retention and restore independently. A control-plane backup alone cannot restore node state. |
| OPS-04 | [Prometheus forwarding](s34-prometheus-delivery-2026-12-14.md), [dashboard rendering](s34-grafana-rendering-2026-12-14.md) and [Alertmanager delivery](s34-alertmanager-delivery-2026-12-14.md) have separate local results. | Verify the installed chain with TLS and owner receipt by email and push for critical alerts. O1 excludes a tracing exporter from beta. |
| OPS-06 | [Recovery timing](s32-recovery-timing-2026-12-14.md) measures local fixtures. The backup policy accepts configured windows. | Measure complete recovery and storage durability on target hardware, propose recovery point, recovery time and retention targets, then obtain confirmation under D-06. |
| OPS-10 | `nodeclient/vmm_exit.go` records [classified exit observations](node-exit-observations-2026-12-14.md). Multiple observations can describe a single process. | Compare helper polling, launch, relay, exit, cgroup and filesystem metrics with a running node. Validate desktop readiness and thresholds. |
| OPS-12 | `operations/outbox_retention.go` prunes only eligible superseded runtime observations. [Stream replay](s36-outbox-stream-2026-12-14.md) covers concurrent pruning. | Confirm the opt-in window, other event retention and consumer requirements. The latest revision and other event types still accumulate. |
| OPS-13 | [Journal checks](s34-journal-configuration-2026-12-14.md) inspect configuration through `tools/journal-config-summary` at the repository root. | Decide diagnostic retention and destination, then demonstrate rotation, persistence and delivery. The audit retention approval has separate scope. |
| OPS-14 | [Local operation growth](operation-step-cutoff-2026-12-14.md) includes aggregate work over 32,768 operations. Index improvements do not cap stored history. | Measure installed growth and agree a window that preserves replay and recovery dependencies. |
| OPS-17 | `machines/observability.go` bounds the transition sampler with a cursor and statement timestamp. The [cutoff test](operation-step-cutoff-2026-12-14.md) confirms the upper bound. | Decide transition retention and validate deletion against consumers. The sampler leaves the source rows intact. |
| OPS-18 | `cprecovery/artifacts.go` bounds verification concurrency. [Managed-role recovery](s32-managed-recovery-2026-12-14.md) and [sealed history](s32-sealed-history-2026-12-14.md) have local coverage. | Resolve scheduled full reread cost and verification policy against actual artifact volume and restore targets. |
| SEC-01 | The [human review packet](../plans/completion/human-review.md) lists decisions and evidence owed for the [threat model](../security/threat-model.md). | **Blocker.** Obtain the dated, signed owner review, disclose the lack of independence and record remaining conditions. |
| SEC-07 | `audit/checkpoint.go` verifies supplied checkpoints. [Offline receipts](s37-offline-receipt-2026-12-14.md) bind a saved summary to a retained digest. K8 permits pseudonymous events for 400 days from occurrence after account deletion. | Verify production signing, independent immutable anchoring, coverage, expiry and erasure against the [audit design](../design/audit-log.md#8-implementation-status). Approval of the period does not enforce it. |
| SEC-20 | The [login matrix](../design/identity-access-matrix.md) and `httpapi/throttle.go` cover response semantics and admission. | Measure response-time distributions under comparable login conditions. Matching status and body cannot establish timing equality. |
| SEC-22 | `httpapi/request_limits.go` retains session hints for ten minutes. Local rejection can clear a hint. Hints classify traffic without granting access. | Verify cross-process revocation propagation or shorten the stale charging interval. A revoked token can still consume a user's budget elsewhere. |

## Needs lab evidence (2)

| Finding | Evidence reviewed | Remaining work |
| --- | --- | --- |
| OPS-19 | [Pinned recovery](s32-pinned-recovery-2026-12-15.md) and [restore receipts](s32-restore-evidence-2026-12-15.md) document local recovery and independent custody limits. | **Blocker.** Demonstrate installed recovery on an independent target with separately held keys, artifacts, deployment database privileges, re-enrollment and a working guest. Measure end-to-end recovery against confirmed targets. |
| SEC-28 | The [three-process probe](sec28-multi-cp-rate-limits-2026-12-05.md) verified five PostgreSQL budgets behind a local proxy. `previewgateway/limits.go` implements preview admission outside that probe. | Tune installed defaults with real proxy and preview traffic. Repeat the multi-process measurement when such a layout is reviewed. The beta decision covers one control-plane process. |

## Existing accepted risks (19)

The following boundaries come from the register and the 5 December
decisions. They remain scoped to beta. The [multi-process measurements](sec28-multi-cp-rate-limits-2026-12-05.md)
explain why deployment topology matters. A wider rollout needs a fresh review.

| Finding | Source or evidence | Boundary to preserve or revisit |
| --- | --- | --- |
| OPS-22 | O4 and the [scheduled copy](scheduled-copy-2026-12-14.md) | One control plane has no automatic failover. Scheduled backup and installed recovery obligations remain. |
| OPS-23 | `localhelper/runtime.go` and `TestRuntimeTrustRetiredKeyCutOverWithoutRestart` | Stage helper trust before cutover. Verification-only predecessors allow staged rotation. Do not assume arbitrary mixed-key history will verify. |
| OPS-24 | `serviceinstall/apply.go`, `upgrade_preflight.go` and `machines/node_maintenance.go` | The fresh-install check cannot certify resumed installation, mixed-key evidence or a concurrent resume read. Keep reconciliation explicit. |
| SEC-29 | `httpapi/login_page_limits_test.go` and `request_limits.go` | Recognized clients have a reserve. New visitors can still lose access to login assets under distributed load. Revisit with SEC-28. |
| SEC-30 | `httpapi/throttle.go` and `request_limits.go` | The login and session budgets can refuse new addresses despite reserves for returning clients. Measure these populations separately. |
| SEC-31 | `metrics/http.go` constructs a plain HTTP listener and checks non-loopback opt-in. | Keep unauthenticated metrics on loopback or a protected monitoring path. Reassess exposure before enabling broader access. |
| SEC-32 | `httpapi/node_revocations.go` refreshes a local certificate snapshot every ten seconds. | Newly revoked certificates can reach relay slots during refresh lag. Measure slot occupancy separately from successful authorization. |
| SEC-33 | [Node certificate model](../security/threat-model.md) and `enrollment` | Enrollment, expiry and revocation constrain certificate use. They do not bind credentials to physical hardware. Keep the trusted-node assumption explicit. |
| SEC-34 | `httpapi/operation_events.go` reloads access and `httpapi/desktop.go` uses periodic rechecks. | Stream revocation has bounded delay. Use soak evidence before changing the intervals. |
| SEC-35 | `machines/checkpoint_transition_admission.go` checks request syntax before membership. | An invalid body can produce a distinct response. Keep syntax validation independent of private record existence. |
| SEC-36 | `httpapi/terminal.go` and `desktop.go` return 403 for denied attachments. | Preserve the common denial for invalid sessions and resource refusal. Attach clients cannot infer which check failed. |
| SEC-37 | `machines/checkpoint_transition_cleanup.go` checks administrator and project write authority. | Recovery remains unavailable to project owners lacking platform authority. The reviewed example does not recertify every route. |
| SEC-38 | `httpapi/throttle.go` recognizes account and client pairs for 30 days. | Users sharing an address or IPv6 prefix may infer recent login through reserve behavior. Review with real load. |
| SEC-39 | `httpapi/request_limits.go` and `node_revocations.go` apply relay shares after certificate checks. | A slot may be occupied before database identity verification. Per-node limits bound exposure within a process. |
| SEC-40 | `ratelimit/ratelimit.go` uses a shared overflow bucket at capacity and a 250 ms sweep interval. | Fresh keys can share exhausted capacity. The sweep interval alone cannot guarantee successful admission. |
| SEC-55 | `streamlimit/pool.go` and node relay admission allocate local shares. | Per-process and per-connection quotas cannot guarantee fairness across replicas. Recheck before scaling out. |
| SEC-87 | `httpapi/throttle.go` keeps recognized pairs in process memory. | Login reserves disappear on restart and do not follow a user to another process. Revisit with high availability. |
| SEC-88 | `sharedlimit/sharedlimit.go` applies caller-supplied rate settings to shared state. | Multiple processes with different rates can charge the same cell differently. Review configuration consistency before introducing replicas. |
| SEC-89 | `machines/publication_retention.go` exposes the collector identifier and `publication_collection_reassign.go` selects eligible holders. | Project members may see the chosen collector node and holder reasons under enforcement. Reassess disclosure if the membership boundary changes. |
