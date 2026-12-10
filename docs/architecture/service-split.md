# Inventory agent and root helper service separation

Implemented in `internal/serviceinstall` (`shapebox node service-plan` / `service-apply`) and used for the lab02 installations of M3 and M5 ([tracker](../implementation-tracker.md)); no production installation is qualified. It extends fresh installation only; migration of the earlier root inventory service is a separate workflow.

The installer targets a preprovisioned `agents-cloud` account with UID/GID 61002 and uses an owned install journal to install two units. The inventory agent runs unprivileged; the helper remains root and authenticates the exact configured peer UID. Account provisioning is a prerequisite, not implicit permission to reuse or modify an existing account. The isolated lab may create its scoped account only after checking absence and conflicts.

The data directory stays mode 0700. The agent receives only the writable `DATA/service-agent` subtree, bound at `/var/lib/agents-cloud-node`; granting traversal or write access to the whole data directory would defeat this boundary. Host state and helper runtime resources remain outside the agent's writable namespace.

Systemd delivers node credentials at the exact `/run/credentials/agents-cloud-node.service/` locations. An actual Ubuntu credential probe observed root-owned `0:0`, mode 0440 files readable by the unprivileged service. Therefore these immutable systemd credentials need a narrowly scoped loader rather than weakening generic private-file ownership rules. Path, service identity, read-only provenance and expected files must be validated; this exception must not permit arbitrary readable files, symlinks or caller-selected credential paths.

Optional helper probing reports observations separately from ordinary agent inventory. A probe result must not turn reported capabilities into qualified capabilities, promote Ready or automatically launch a smoke. The no-NIC Linux smoke remains a separately invoked operation with its own journal and receipts.

## Acceptance still required

Verify actual installed unit UID/GID, root helper identity, credential readability, bounded agent state access and inability to traverse the broader data directory. Exercise initial enrollment, repeated apply without unintended restart, service/control-plane restart with identity continuity, helper availability/failure reporting, revocation and cleanup. Preserve pre-existing paths and unrelated services; unsupported existing installations must fail closed before changes.

The live receipt must bind the package plan, units, source and binaries, distinguish installer journal replay from service health, and record exact owned resources removed during lab cleanup. A separate parent preservation comparison is required before claiming parent applications unchanged for this increment.

Remaining work includes safe upgrade/migration/uninstall, complete mandatory smoke-based readiness, runtime reconciliation, packaging/signing, broader authentication/recovery and the original M0 dedicated-host, Android checkpoint/cycle and active-I/O gates. Full M2–M7 product and release acceptance remain tracked in the implementation tracker.

The version-specific upstream reference for credential and bind-mount semantics is [systemd v255 systemd.exec](https://raw.githubusercontent.com/systemd/systemd/v255/man/systemd.exec.xml), inspected by the integration owner. That specification complements the actual Ubuntu credential probe; it does not replace the pending two-service runtime test. See the [concrete fresh-install runbook](../runbooks/service-install.md).

Actual fresh-install, exact UID socket access, credential loading, repeat apply, identity restart and revoke checks passed in the [two-service report](../reports/m1-service-split-2026-11-07.md). Full readiness, managed-service smoke and recovery/migration remain separate gates.
