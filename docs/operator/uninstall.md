# Uninstall and teardown

Status: DRAFT. **The product has no uninstall command.** The installer (`shapebox node service-apply`)
removes nothing, on success or on failure, and neither did the removed inventory-agent front end
(`shapebox node install --apply-plan`, [removed](../node-installer-apply.md), INS-44). This page states what exists so an operator
can take a node out of service without stranding tenant state.
The read-only [node teardown plan](node-teardown-plan.md) lists what a teardown
of one installation acts on. [Teardown apply](node-teardown-apply.md) archives a
drained failed installation from a reviewed plan, but the code accepts **lab drills only**
(Q4 was decided 2026-12-05, but production use is not built; [apply](node-teardown-apply.md)). It is not a production uninstall.

## Order: typed workload teardown first

The control plane holds reservations and ownership for every machine, checkpoint,
snapshot and publication on a node. Removing services or files under live records
strands those holds, and a later recovery cannot reconcile them. Before you touch
an installation:

1. Stop and delete machines through the typed API (`shapebox user stop`,
   `shapebox user delete`). Delete or explicitly dispose of checkpoints
   (`shapebox user checkpoint-delete`, or the cold/ordinary disposal commands for a
   checkpoint in recovery). Delete snapshots (`shapebox user snapshot-delete`).
   Cancel pending publications (`shapebox user publication-cancel`).
2. Confirm that no runtime processes remain and that the control plane reports
   no reservations for the node. If a runtime is ambiguous, do **not** treat
   absence on the host as proof that it stopped. Use the typed recovery runbooks
   (for example [ordinary recovery delivery](../runbooks/ordinary-recovery-delivery.md),
   [retained peer cleanup](../runbooks/retained-peer-cleanup.md)).
3. Revoke the node identity if the node will not return ([nodes](nodes.md#revocation)).
   The revoke is refused (`checkpoint_holds_remain`) while the node still holds
   checkpoint storage: finish step 1 first. Pass `--accept-checkpoint-hold-leak`
   only when the node can no longer deliver receipts; those holds then stay
   charged ([checkpoint holds block the revoke](nodes.md#checkpoint-holds-block-the-revoke)).
   The agent then stops with exit status 77, writes `DATA/service-agent/revoked.json`
   and leaves the unit `inactive`. It will not start again until that state
   directory is removed. Re-using the host needs a new ticket and a new
   identity ([re-using a revoked host](nodes.md#re-using-a-revoked-host)).

## What the installer created, and what it leaves

`serviceinstall.Apply` creates the following paths. Nothing in the product
removes them:

| Path | Notes |
| --- | --- |
| `/etc/systemd/system/shapebox-{helper,node}.service` (and `shapebox-network.service` with managed forwarding) | Plus enablement links if `enable_service: true` |
| `/etc/shapebox-services/` | Generated configuration, pinned trust, ticket and optional runtime trust and publication credentials |
| `/opt/shapebox-services/releases/<sha256>/node-agent` | Pinned agent binary |
| `DATA/service-install/` | Install journal (`intent.json`, `complete.json`) |
| `DATA/service-agent/` | Node identity, sequence and command journals, owned by UID 61002 |
| `DATA/service-network/` | Forwarding journal (managed forwarding only) |
| `/var/lib/shapebox-node` | Empty bind target |

The installer never creates or deletes the `shapebox` account. It never
formats, partitions or mounts storage. A preflight `storage.filesystem` finding
says "no format or mount attempted". Data on the XFS data directory outside these
paths is not the installer's.

## Managed IPv4 forwarding

The one reversible installer change has an explicit command:

```sh
shapebox node network-recover --config /etc/shapebox-services/network.json
```

It requires the node and helper services to be inactive, and the **same boot**
and interface identities. It restores the original forwarding sysctls, writes a
rollback tombstone and prints `{"status":"rolled_back","scope":"owned_same_boot_forwarding"}`.
An interrupted rollback stays blocked for investigation. The command can
change live settings. Do not use it as a status check.

### Forwarding recovery after a reboot

A reboot ends the previous rollback window. The helper can pull in
`shapebox-network.service` again, which captures a **new** baseline for this
boot. A rollback of that transaction can only restore this boot's baseline.
It cannot restore the installation boot's network policy.

Pause teardown and keep the node out of placement while reviewing the
following evidence with the host network owner. Use a protected inventory
from the same node and observation window. Keep the original files private
and unchanged.

1. Match the current `/proc/sys/kernel/random/boot_id` with directory names
   under `DATA/service-network/`. Use the installed `network.json` value of
   `data_dir` for `DATA`. Record the installed config digest, unit activity
   and current boot logs for the network, helper and node services.
2. Inventory the journal names for each boot. For a current intent, compare
   its `before.boot_id` and `config_sha256` with the boot ID and digest of
   the installed file. Preserve interrupted transactions from earlier boots
   for separate investigation.
3. Compare the observed namespace, interfaces and IPv4 settings with the
   network owner's approved policy for this boot. Include global, default
   and per-interface forwarding and redirect settings. An unchanged
   `ip_forward` value alone cannot establish ownership or restoration.

| Observation | Operator decision |
| --- | --- |
| `no forwarding journal for current boot` | Only older boot directories were found. There is no current rollback target. Have the network owner reconcile any drift against current policy through the host's change process. |
| `forwarding intent does not belong to current boot`, missing evidence, unexpected files or conflicting identities | Stop and escalate with the preserved inventory. Never rename an old journal, copy an intent into the new boot or start preparation to create rollback evidence. |
| Current `rollback.json` without `rolled-back.json` | Treat restoration as interrupted. Do not retry or remove the marker. Escalate for a comparison of the live settings against approved policy. |
| Both rollback markers present for this boot | Preserve the tombstone. Verify current policy independently before resuming work. |
| Matching current intent, with or without a matching completion, and no rollback markers | Only this transaction is a candidate for the explicit command above. First drain workloads and confirm inactive managed services. The command checks runtime residue and recognized live state. Stop on any refusal. |

Record the boot ID, reviewed differences, owner decision and post-review
state before returning the node to service. A policy match after a reboot
does not establish that a previous rollback completed. The same-boot
restriction remains open under [INS-09](../security/findings-register.md#ins-09).
See [managed forwarding](../architecture/managed-ipv4-forwarding.md) for
the transition and journal contract.

## Removing the remaining files

No product procedure exists ([known gaps](known-gaps.md#uninstall)). The lab
teardowns that have run did not delete anything. They are one-run, host-pinned
tools that archive every path into root-only anchors with
`renameat2(RENAME_NOREPLACE)` and keep inodes and bytes. Examples are
[retained d03d installation teardown](../runbooks/retained-d03-installation-teardown.md),
[lab02 M3 installation teardown](../runbooks/m3-lab02-teardown.md) (applied 19 Nov., [report](../reports/m3-lab02-fresh-teardown-2026-11-19.md))
and [e604 archive recovery](../retained-e604-archive-recovery.md). They show the
safety checks a product uninstall would need: drained workspace, forwarding
rolled back, no owned processes, mounts or firewall rules, an exact allowlist, and
an independent absence observation. They are **not** usable on another
installation.

Never delete an install journal, `.creating` anchor or node state directory to
force a retry or adoption.

## Control plane

No product procedure removes a control plane either. Stop and disable its units
(`systemctl disable --now shapebox-control-plane-backup.timer
shapebox-control-plane.service`). What stays, for you to keep or remove by your
own change process: the unit files and drop-ins under `/etc/systemd/system`,
`/etc/shapebox`, `/opt/shapebox`, `/var/lib/shapebox-backup` (the backups),
`/var/lib/shapebox-backup-metrics`, the `shapebox-cp` account, and the database
with its roles. Keep the backups, the wrapping key and the key bundle until you
have decided that no restore is needed
([backup and restore](backup-restore.md)).

## Development Compose

`docker compose -f packaging/compose.yaml down` stops the project and keeps its
named volumes. Adding `--volumes` destroys this project's database, configuration
and secret volumes. Use it only for an explicitly disposable installation, after
you verify the project name ([Compose](../control-plane-compose.md)).
