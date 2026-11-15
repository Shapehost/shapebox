# Reboot retirement implementation draft

This branch implements a first retirement-only path. It is not accepted for the retained lab root and does not provide recovery, restart, deletion, disk release, or accepted registration supersession. Existing applications must remain untouched.

## Authority and state

An administrator registers the exact retained-root descriptor, complete graph, original accepted node generation, and current helper generation. The original authenticated NodeID confirms the current generation. A project operator then explicitly acknowledges process-state loss and admits an immutable retirement operation. Admission increments the node recovery epoch and fences ordinary machine writes and grants. The machine becomes `reboot_fenced`.

The helper accepts only a dedicated signed retirement grant, pins its externally configured protected registry, and re-inventories the exact retained graph while retaining root, fleet, and owner locks. It durably records intent and result outside the retained root. The receipt binds the command, current generation and exact deterministic journal intent hash. The control plane accepts only the matching receipt and releases compute; disk, checkpoints and logical-machine ownership remain held. The observed state becomes `reboot_retired`, while desired state stays fenced.

A registered root may contain multiple machines. Only a completed retirement from this same registration, with an exact matching reservation receipt and unchanged resource binding, may explain a compute-release delta when admitting the next owner. Arbitrary reservation changes remain conflicts.

## Operator path

The helper configuration must explicitly supply `reboot_recovery.state_directory` and bounded `reboot_recovery.allowed_parents`, plus existing runtime trust and profile configuration. The external state directory must be root-owned mode 0700 and outside the retained root. Ordinary runtime admissions using this configuration refuse a root with recovery registry state, including an interrupted empty registry entry.

1. Use `node-agent reboot-observe --config <original-node-config>` to obtain current helper generation. Preserve the output in a protected file.
2. Run the read-only `reboot-inventory-inspect` with its existing pinned `--request` and `--request-sha256`, adding `--registration-output`, `--current-observation`, `--current-observation-sha256`, and a stable `--registration-id`. The inspector exclusively creates the private registration artifact and reports both its byte hash and registration hash.
3. As an administrator, run `vmctl user recovery-root-register` with the normal authenticated client flags, `--request`, `--input`, and exact `--input-sha256`.
4. Run `node-agent reboot-confirm --config <original-node-config> --registration <id> --registration-sha256 <hash>`. Admission requires a confirmation within 30 seconds.
5. As a project operator, run `vmctl user reboot-retire` with authenticated client flags, stable `--request`, `--project`, `--machine`, `--registration`, and `--acknowledge-process-loss`.
6. Run `node-agent reboot-retire --config <original-node-config> --operation <immutable-operation-id>` to obtain authority, invoke the helper and submit its receipt.

These commands describe implemented interfaces, not a record of a completed lab run. Registration exports expire after ten minutes. Fresh grants last at most thirty seconds and never extend beyond registration expiry. Exact control-plane receipt replay is supported. The supersession draft permits a fresh administrator registration and original-node confirmation after expiry or an actual second boot. A new operator request binds the exact prior operation and command hash, increments the epoch, and keeps old command/journal history. The prior operation can no longer obtain grants or complete. A live same-boot registration cannot be replaced merely because helper/profile hashes changed. This path still requires actual validation; never delete registry state to work around refusal.

## Explicit refusal boundaries

Ownership validation requires all held machines on the exact original generation and exact incarnation routes and checkpoint manifests. It currently refuses multiple storage owners for one machine, cold-origin/cold-recovery history, nondeleted disk snapshots, unacknowledged exec retirement records, nonterminal file transfers, incomplete stop/delete actions, pending or unknown private exec/file commands, and active unexpired terminal/desktop/preview sessions. These are conservative refusals; the implementation does not reconcile those histories.

## Evidence and remaining work

- Parent coordinator executed actual PostgreSQL tests at exact `5550215`: `TestRebootRetirementRegistrationFenceComputeOnly` passed in 0.66 seconds and `TestExecRetirementUpgradePreservesVersion44` passed in 0.76 seconds. Persistent log: `~/.local/share/agents-cloud-tools/recovery-pg-5550215.log`.
- The earlier exact `2a3e808` run failed with missing `node_recovery_registrations` (SQLSTATE 42P01). Migration 47 existed but was absent from the canonical migration plan. The canonical registration and upgrade preservation fix is included in the passing revision; the failed log remains preserved.
- Parent coordinator executed actual PostgreSQL at `8ce4026`: all three `TestReboot(Retirement|Registration)` tests passed, including sequential shared-root release and unresolved private exec refusal; package time 3.242 seconds. Log: `~/.local/share/agents-cloud-tools/recovery-pg-8ce4026.log`.
- Parent coordinator executed actual Linux root tests at `4210681`: all seven selected suites passed, covering durable executor/fence, inventory lock, policy, nonregular journals, exclusive atomic publication, and canonical intent hash. The isolated 512 MiB container had read-only root, no network and `CAP_DAC_READ_SEARCH`; its own container was removed and existing containers preserved. Receipt: `~/.local/share/agents-cloud-reboot-atomic-4210681-rhobzr1h/result.json`. An initial runner failed before tests because its tmpfs was noexec; that failed log remains preserved.
- Supersession through `12c5f5d` has native compilation and targeted contract-test evidence only. Actual PostgreSQL and Linux execution of expiry/second-boot and predecessor-journal cases are pending. Earlier passes do not validate these later changes.

Still required before acceptance: actual expiry/second-reboot supersession validation and historical receipt retrieval, complete crash/replay fault matrix, final ordinary-authority audit, transport/CLI validation, actual retained-root timing versus grant lifetime, protected installation configuration, latest-revision review, and a real same-original-NodeID retirement with before/after resource and retained-data evidence. No recovery draft PR has been opened or merged.
