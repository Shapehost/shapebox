# Inventory-agent apply workflow (removed)

`shapebox node install --plan-for-apply` and `shapebox node install --apply-plan`
are **removed**, with no deprecation period (owner decision, 2026-12-11,
[INS-44](security/findings-register.md#ins-44), design
[INS-44](design/ins-44-inventory-agent-root.md)). Both flags now fail with a fixed
error that names the replacement. `--preflight` and the informational `--plan` of
`shapebox node install` stay ([preflight and plan](node-installer-preflight.md)).

Install a node with the split services instead: `shapebox node service-plan` and
`shapebox node service-apply` ([split-service installation](runbooks/service-install.md)).
That agent runs as UID/GID 61002.

## What the removed path did

It was the first node installer front end. It installed only the node agent, without
the privileged helper, as `shapebox-node.service` with `User=root`, an empty capability
bounding set and `NoNewPrivileges=yes`. Dropping capabilities does not confine UID 0:
systemd authorises callers on its private socket and on the D-Bus system bus by UID, so
code inside a compromised agent could have systemd start a unit as root with every
capability, without executing anything. It could also read every root-owned file. That
is INS-44. No supported install flow, runbook, lab track or CI job used this path. Its
one recorded run is the M1 isolated smoke of 2026-11-06
([report](reports/m1-installer-apply-2026-11-06.md)). That record and the script it ran
(`scripts/lab/installer_apply_smoke.py`) are kept as history. The script needs a
`shapebox` from before the removal.

## Recognise an old inventory-agent installation

A host installed with `--apply-plan` has these paths (`DATA` is the installer
configuration's `data_dir`):

- `/opt/shapebox-node/releases/<agent sha256>/node-agent`;
- `/etc/shapebox-node/` (`node.json`, `server-ca.pem`, `node-ca.pem`, `enrollment-token`);
- `/etc/systemd/system/shapebox-node.service`, whose `Description=` is
  `Shapebox inventory node agent` and which runs as `User=root`;
- `DATA/install-journal/` and `DATA/node-agent/` (the agent's identity and state).

Installations from before the rename use the earlier names. The rename is a fresh
reinstall in any case.

## Move to the split services

Nothing migrates an inventory-agent installation, and no teardown command supports it.
`shapebox node service-apply` refuses a host that still has any of the paths above
(`existing installation path requires explicit reconciliation`), and
`shapebox node teardown-plan` refuses them as `legacy_installation_path`. Both front
ends install `shapebox-node.service` at the same path, so they cannot coexist.

1. Decide what happens to the node's identity. The split installation enrolls a new
   identity with a new enrollment ticket. Revoke the old node in the control plane
   (`shapebox user node-revoke`) once it is no longer needed.
2. Stop and disable the old unit: `systemctl disable --now shapebox-node.service`.
3. Remove the paths listed above by hand, then `systemctl daemon-reload`. Keep `DATA`
   itself: service-apply needs it to stay root-owned with mode 0700. Do not copy
   `DATA/node-agent` (private identity) to another node.
4. Install with `shapebox node service-plan` and `shapebox node service-apply`
   ([split-service installation](runbooks/service-install.md)).
