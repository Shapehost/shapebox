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

The unit deliberately omits `RestrictSUIDSGID=` ([INS-42](security/findings-register.md#ins-42)): systemd enforces it with a seccomp filter that fails every `openat2` with `ENOSYS`, and the agent opens its lock, journals and state records only with `openat2` beneath its state directory (SEC-86), so under that setting it cannot start. `NoNewPrivileges=yes` and the empty capability bounding set still keep the agent from gaining privileges, and `ProtectSystem=strict` leaves it only `<data_dir>/node-agent`, a private `/tmp` and `/var/tmp`, and `/dev/shm` to write. Because this agent runs as root, it could still make a set-user-ID-root file in one of those places. Two layers keep that file from giving anyone root:

- **By path:** `<data_dir>` must be root-owned with mode exactly 0700, so no other account can open anything below it by path; the private `/tmp` and `/var/tmp` are below a root 0700 directory too. This is enforced, not advised: preflight reports `storage.data_boundary` as Blocked otherwise (so no apply plan can be written), and apply re-checks it before and again under its lock. `<data_dir>/node-agent` is created root 0700 and a repeat apply refuses it otherwise, but the agent owns that directory and could change its mode, so the enforced boundary is `<data_dir>`, which the agent cannot write. Run `chmod 0700 <data_dir>` (root-owned) before planning.
- **Through a descriptor:** the path boundary does not stop the agent from opening the file and passing the descriptor to another process over a Unix socket, which could then execute `/proc/self/fd/N`. The unit sets `NoExecPaths=` for `/` and each writable mount (`<data_dir>/node-agent`, `/tmp`, `/var/tmp`, `/dev/shm`; they are separate mounts that `/` alone does not reach) and `ExecPaths=` only for the agent's own release binary, so such an exec fails with `EACCES`. The agent's `run` command executes nothing else, and the release binary is static. Independently, systemd mounts the namespace of a `NoNewPrivileges=yes` unit `nosuid`, and the kernel ignores set-ID bits on another mount namespace's mounts; a real-systemd test checks all three on systemd 255 and 257.

What remains: the agent is root without capabilities, so it can already read every root-owned file whose owner bits allow it (most of `/etc` and root's owner-only secrets) and write what `ProtectSystem=strict` leaves it. Treat a compromised inventory agent as able to read root's files on that host.

The durable file journal records intent/completion and supports retry of the same plan. Repeat apply must preserve an already-correct running service; mismatched plan or foreign ownership fails closed. Inspect incomplete results and retain the journal for reconciliation rather than deleting it to force adoption. This is not an automatic rollback/uninstall interface. Product uninstall, runtime-helper provisioning, full smoke/Ready and signed packaging remain separate work.

The lab harness removes only its owned temporary installation after verification; that test cleanup is not an instruction to delete an operator's installation. Production deployment or changes to existing applications require their own authorized scope.

Repeat apply currently requires the original pinned source bundle, protected node configuration and enrollment-ticket file. Keep these until installation verification and the required repeat-apply check finish. Upgrade, credential-source removal and recovery from missing source bundles need separate workflows.
