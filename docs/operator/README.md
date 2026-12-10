# Operator documentation

Status: DRAFT (tracker M1-03 and M7-05). These pages describe only behaviour that
exists in source on `codex/network-retention-integration`. Each page cites the
command, source file or runbook it relies on. A capability that an operator would
expect but that does not exist is listed as a gap, never as a procedure. Read
[known gaps](known-gaps.md) before you plan a deployment.

No milestone exit gate is closed. Nothing here declares a release
production-supported, authorizes a deployment, or replaces the scoped evidence
in the linked reports. The release signing key used so far is a disposable test
key (see [SECURITY.md](../../SECURITY.md)).

## Pages

| Page | Covers |
| --- | --- |
| [Install](install.md) | Signed release verification, trust bootstrap, control-plane setup (execution signing key, shipped service unit), node preflight/plan/apply, `NeedsReboot`, completed-plan replay |
| [Upgrade](upgrade.md) | What is and is not supported today, control-plane schema migration behaviour, suspended-checkpoint restrictions, the node maintenance plan, rollback limits, journal replay |
| [Uninstall and teardown](uninstall.md) | What the installer removes and preserves (it removes nothing), typed workload teardown first, forwarding rollback, Compose teardown |
| [Node teardown plan](node-teardown-plan.md) | Read-only `shapebox node teardown-plan` (CKP-02 T1/T2): attribution classes, running it, reading the plan, refusals |
| [Node teardown apply](node-teardown-apply.md) | **Lab only** `shapebox node teardown-apply` / `teardown-verify` (CKP-02 T3): decision record, check, archive-only apply, crash resume, receipt, verify |
| [Backup and restore](backup-restore.md) | Pointer to the M7-01 [disaster-recovery runbook](../runbooks/disaster-recovery.md) with the operator-relevant constraints |
| [Nodes](nodes.md) | Enrollment tickets and their cancellation, paged inventory, node revocation, qualification awaiting explicit recovery (and refused, unretained, or malformed challenge or acceptance, a generation change during a smoke, control-plane replies over 64 KiB, recovery status replies that cannot be retained), certificate rotation and expired-certificate recovery, cordon |
| [Failed suspend abort](checkpoint-suspend-abort.md) | The opt-in `checkpoint_suspend_abort` (CKP-105 S4, **off by default** until the S0(a) real-Firecracker check has run in a lab window): what a project writer's abort of a failed suspend does, enabling it, node capability, refusals, the held outcome, audit and rollback |
| [Snapshot publications](publications.md) | Publication delete/undo and retention status, canceled-upload debt collection, moving collection off a lost node, credential holders and the opt-in `publication_collector_holders` enforcement |
| [Publication bucket protection](bucket-protection.md) | Who can write/delete the bucket, what readers detect, the optional versioning/object-lock check (`publication_bucket_check`, `require_bucket_versioning`), proposed least-privilege policies (SEC-04) |
| [Snapshot storage trust statement](snapshot-storage-trust-statement.md) | The beta's trust statement in place of snapshot encryption (S1, SEC-03): what is stored where, who can read it, required bucket versioning, encryption before GA |
| [Request limits and reverse proxies](request-limits.md) | `request_limits` and `trusted_proxies` configuration, typed 429 refusals, per-node limits and relay shares, client-address resolution |
| [Long-running guest exec jobs](guest-exec-jobs.md) | `shapebox user exec-job-*`, job API, states, limits, stop/delete/suspend/checkpoint semantics, compatibility and the rootfs rebuilds it needs |
| [Guest network limits](guest-network-limits.md) | Per-guest bandwidth, packet-rate, new-connection and concurrent-connection limits: profile fields, defaults and bounds, mechanism, where effective limits are shown, upgrade/rollback |
| [Guest egress abuse procedure](guest-egress-abuse-procedure.md) | Capped-beta egress (N1): detection signals from the per-guest nft counters, tracing a report to a guest, containment by stop, contacts (owner to fill in) |
| [Browser stream close reasons](stream-close-reasons.md) | Typed WebSocket close codes and reasons of the desktop, terminal and file stream gateways, the HTTP refusals before the upgrade, dashboard reconnect rules, troubleshooting `attachment_busy` |
| [Checkpoint damage diagnosis](checkpoint-damage.md) | The read-only damage diagnosis of a held checkpoint (CKP-10 S1): when it runs, its log lines, the operator read `GET /v1/recovery/checkpoint-damage/{machine}`, retention, and the `checkpoint_damage` periods |
| [Audit log](audit.md) | What the SEC-07 audit chain records, `shapebox audit verify` and its receipt, `audit_head_lock_timeout_ms`, the database role split (`database_runtime_role`, `migration_database_url_file`, `shapebox db migrate`), and what the chain cannot detect yet |
| [Diagnostics and incidents](diagnostics.md) | Where logs are, metrics, redacted diagnostics bundles, first steps in an incident |
| [Supported capacity (skeleton)](supported-capacity.md) | The layout of the supported-capacity statement, what each limit means and how LW7 measures it. **Every value is pending LW7 measurement and the owner's D-06 answer** |
| [Known gaps](known-gaps.md) | Operator capabilities that are missing in source |

## Shipped binaries

A signed release archive contains exactly five Linux amd64 binaries
(`internal/releasebuild/build.go`, `names`): `control-plane`,
`control-plane-recovery`, `guest-agent`, `node-agent` and `shapebox`. It also
contains `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES`, one `sbom/<binary>.spdx.json`
per binary and four reviewed files under `share/` (`packaged`): the control-plane
unit, the scheduled-backup service and timer, and an optional `sysusers.d` account file.
Other commands in `cmd/`, such as `soak-harness` and every `lab-*`
tool, are not in the release archive. `lab-*` tools are pinned to specific lab hosts and are never a
product procedure.

## Related reference

- [Supported versions (draft)](../supported-versions.md) and [SECURITY.md](../../SECURITY.md)
- [Limitations for tenants](../tenant-limitations.md), the tenant-facing page of accepted beta residuals
- [Signed release archives](../signed-release-archives.md)
- [Persistent Linux operator setup and user workflow](../runbooks/linux-user-workflow.md), the end-to-end path these pages break down
- [Threat model (draft)](../security/threat-model.md)
- [Implementation tracker](../implementation-tracker.md) for status and evidence
