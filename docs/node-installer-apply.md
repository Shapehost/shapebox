# Inventory-agent apply workflow

This increment installs the inventory agent only. It uses existing mounted storage and pinned source files; it does not install Firecracker, format devices, change packages/firewall/routes or make a node Ready. [Actual isolated test](reports/m1-installer-apply-2026-11-06.md).

Start with the protected [installer configuration](node-installer-preflight.md). Supply `node_config_file` pointing to a protected [node enrollment configuration](node-enrollment-setup.md), a pinned `node-agent` artifact, existing data mount and workload-specific memory/disk thresholds. Set `enable_service` explicitly according to the desired boot policy; false leaves enablement unchanged and does not enable the service.

```sh
./bin/shapebox node install --plan-for-apply \
  --config /ABSOLUTE/PRIVATE/installer.json \
  --output /ABSOLUTE/PRIVATE/new-apply-plan.json
./bin/shapebox node install --apply-plan /ABSOLUTE/PRIVATE/new-apply-plan.json
```

Review the version-2 concrete plan before applying. The earlier `--plan` produces an informational version-1 plan and cannot be used as an apply plan. Apply accepts only `--apply-plan`, revalidates host/config/storage/artifact identity and refuses foreign or mismatching files/journals rather than adopting them. A plan is not a signed release or permission to mutate another host.

Owned destinations are `/opt/shapebox-node/releases/<agent-sha256>/node-agent`, `/etc/shapebox-node/` configuration/public trust/protected enrollment token, the fixed `/etc/systemd/system/shapebox-node.service`, and data-directory-owned state/journal paths. The journal is under `<data_dir>/install-journal`; runtime identity remains under `<data_dir>/node-agent`. Do not copy private identity directories between nodes.

The fixed service starts `node-agent run --ensure-enrolled` with the installed configuration. Existing persisted identity is reused across service restarts; the ticket is for initial enrollment, not silently replacing an established identity. The service has no capabilities and uses private devices, so it cannot be treated as the future KVM runtime helper. Its capabilities are untrusted inventory observations.

The unit deliberately omits `RestrictSUIDSGID=` ([INS-42](security/findings-register.md#ins-42)): systemd enforces it with a seccomp filter that fails every `openat2` with `ENOSYS`, and the agent opens its lock, journals and state records only with `openat2` beneath its state directory (SEC-86), so under that setting it cannot start. `NoNewPrivileges=yes` and the empty capability bounding set still keep the agent from gaining privileges, and `ProtectSystem=strict` leaves it only `<data_dir>/node-agent` (root, 0700), a private `/tmp` and `/var/tmp`, and `nosuid` API mounts such as `/dev/shm` to write. Because this agent runs as root, it could still leave a set-user-ID-root file in its state directory, so `<data_dir>` itself must be root-owned with mode exactly 0700: then no other account can reach anything below it. This is enforced, not advised: preflight reports `storage.data_boundary` as Blocked otherwise (so no apply plan can be written), and apply re-checks it before and again under its lock. The agent's own `<data_dir>/node-agent` is created root 0700 and a repeat apply refuses it otherwise, but the agent owns that directory and could change its mode, so the enforced boundary is `<data_dir>`, which the agent cannot write. Run `chmod 0700 <data_dir>` (root-owned) before planning.

The durable file journal records intent/completion and supports retry of the same plan. Repeat apply must preserve an already-correct running service; mismatched plan or foreign ownership fails closed. Inspect incomplete results and retain the journal for reconciliation rather than deleting it to force adoption. This is not an automatic rollback/uninstall interface. Product uninstall, runtime-helper provisioning, full smoke/Ready and signed packaging remain separate work.

The lab harness removes only its owned temporary installation after verification; that test cleanup is not an instruction to delete an operator's installation. Production deployment or changes to existing applications require their own authorized scope.

Repeat apply currently requires the original pinned source bundle, protected node configuration and enrollment-ticket file. Keep these until installation verification and the required repeat-apply check finish. Upgrade, credential-source removal and recovery from missing source bundles need separate workflows.
