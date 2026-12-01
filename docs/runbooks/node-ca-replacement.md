# Node CA replacement: re-enroll every node under a new CA (interim, OPS-36)

> **NOT DRILLED.** This procedure is written from the source tree and the
> existing runbooks. No part of it has run on an installed control plane or
> node as one procedure. The lab drill that would credit it is a separate
> lab window ([drill checklist](#lab-drill-checklist)). Until that drill
> passes, treat every step as a reviewed plan, and stop at the first result
> that differs from what this page says.

The node CA that `vmctl node-ca-init` creates is valid for one year, and
nothing renews it ([OPS-36](../security/findings-register.md#ops-36)). A
rotation that keeps nodes enrolled is designed but only partly built
([OPS-05](../security/findings-register.md#ops-05),
[design](../design/authority-key-rotation.md) §2). K2b, the control plane's
rotation state and `vmctl user node-ca-rotation status|stage|retire`
([nodes](../operator/nodes.md#node-ca-rotation)), is built. **K2b alone does
not make the rotation rolling.** Nodes still pin one CA, and `cutover` is
refused until K3 (the node trust set) is built, so nothing on this page
changes. K3–K8 are not built. Until they reach every
node, the only way to move an installation to a new CA is the one on this
page: **create a new CA, then take every node out of service, revoke it,
tear its host down, and enroll the host again with a new node ID under the
new CA.**

What it costs, in short:

- **The whole fleet is out of service for the window.** No rolling path
  exists. A node pins exactly one CA (`internal/nodeclient/rotation.go:109-113`,
  `internal/nodeclient/client.go:710-713`), and only the active CA issues
  (`cmd/control-plane/main.go:141`), and enrollment, rotation and recovery all
  return that one CA as `ca_pem` (`internal/enrollment/store.go:55-77`). So no
  node can work under the old CA and the new CA at the same time. A host cannot
  be enrolled under the new CA before the switch: the old CA's `ca_pem` fails
  the new pin. A node on the old CA cannot rotate after it. Every workload must
  leave every node before the switch, so capacity reaches zero at the switch.
  The least disruptive order with the current code is the one on this page:
  take nodes out one by one as late as the deadline allows, switch once, and
  bring hosts back one by one. Capacity only comes back as hosts are
  re-enrolled.
- **RAM state is lost everywhere.** RAM checkpoints never move
  ([cordon](../operator/nodes.md#cordon)). Disks survive only if you publish
  them first ([§3.2](#32-evacuate-or-accept-the-loss)).
- **Every node gets a new node ID.** There is no un-revoke.

Base: `codex/network-retention-integration` at `2d6de15a`. Every `path:line`
citation is against that commit.

## Contents

1. [When to start](#1-when-to-start)
2. [Preparation](#2-preparation)
3. [Per node, before the switch](#3-per-node-before-the-switch)
4. [The switch](#4-the-switch)
5. [Per host, after the switch](#5-per-host-after-the-switch)
6. [After the last host](#6-after-the-last-host)
7. [Restored installations](#7-restored-installations)
8. [Abort and rollback points; what is irreversible](#8-abort-and-rollback-points-what-is-irreversible)
9. [REV_S3 control planes and nodes](#9-rev_s3-control-planes-and-nodes)
10. [Lab drill checklist](#lab-drill-checklist)

Placeholders: `CONFIG` is the control-plane configuration
(`/etc/agents-cloud/control-plane.json` with the reviewed unit,
[install](../operator/install.md#control-plane-service-unit)). `OLD_CA` is its
current `node_ca_cert_file`. `NEW_DIR` is the new issuer directory. `DATA` is
a node's installer `data_dir`. `ORIGIN`, `CA` and `PROFILE` are the
administrator CLI connection flags (`--origin`, `--ca-file`, `--state-dir`,
[nodes](../operator/nodes.md)). Not covered: development Compose
installations (`internal/devcompose/init.go:169` creates their CA).

## 1. When to start

The thresholds are K0's, unchanged here. The CA lifetime and the alert
thresholds are open human decisions (design §8 Q3). This page does not
choose new numbers.

| Signal | Source | What to do |
|---|---|---|
| `AgentsCloudNodeCAExpiring`: `agents_cloud_node_ca_remaining_seconds < 60 * 86400` for 10 min (warning) | `packaging/prometheus/control-plane-alerts.yml:110-112`; startup line `Warning: node CA … expires in N days` (`cmd/control-plane/authority.go:25`, `:137`) | Start [§2](#2-preparation) and book the maintenance window ([alert](alerts.md#agentscloudnodecaexpiring)) |
| `AgentsCloudNodeCAExpiryCritical`: under 14 days (critical) | `packaging/prometheus/control-plane-alerts.yml:121-122` | The window must already be booked. Do not wait for this alert |
| `AgentsCloudNodeCACannotIssue`: `agents_cloud_node_ca_can_issue_node_certificate == 0` (page) | `packaging/prometheus/control-plane-alerts.yml:134-135` | Too late for this procedure as written. See [cannot issue](alerts.md#agentscloudnodecacannotissue) |

**The hard deadline is earlier than the CA's expiry.** The issuer refuses as
soon as the CA cannot cover a one-hour certificate (`Issuer.CanCover`,
`internal/nodepki/pki.go:209-210`; refusal at `:191`). From then on, each node
drops off as its certificate expires, within the hour. The typed teardown in
[§3](#3-per-node-before-the-switch) needs nodes that still reach the control
plane. So every node's teardown and revocation must finish, and the switch
must happen, **before `NotAfter` − 1 h of the old CA**. Leave margin: a
teardown that is refused needs time to resolve.

Check the date on the control-plane host whatever the alerts say. A `REV_S3`
control plane exports no CA gauge and has no CA alert
([§9](#9-rev_s3-control-planes-and-nodes)):

```sh
openssl x509 -noout -enddate -in OLD_CA
```

## 2. Preparation

### 2.1 Decide, and record in the change record

- **Per node: evacuate or accept the loss**
  ([§3.2](#32-evacuate-or-accept-the-loss)). Agree it with each project
  owner. Evacuation needs a configured publication destination on the node.
- **Which hosts come back.** Each host is re-installed from a fresh service
  plan ([§5](#5-per-host-after-the-switch)), so you need each host's
  installer inputs (service configuration, node configuration, runtime
  trust, preflight, smoke profile, publication backend) as for a first
  install.
- **Who holds the new CA key and the new key bundle** (D-04, design §8 Q1).
  This procedure creates a new CA key and needs a new wrapped key bundle.
- **The maintenance window.** No duration is measured yet; the drill will
  measure one. It covers [§3](#3-per-node-before-the-switch) for every node,
  the switch, and [§5](#5-per-host-after-the-switch) for every host.
- **Restored installation?** If `CONFIG` has `recovery_receipt_file`, read
  [§7](#7-restored-installations) now. It changes the switch.
- **Control-plane release.** The switch with a verify-only CA needs a control
  plane from after `REV_S3` ([§9](#9-rev_s3-control-planes-and-nodes)).

### 2.2 Freeze enrollment

From now until the switch, enroll no host and redeem no ticket. A host
enrolled now pins the old CA and has to go through this procedure too. Cancel
any unredeemed ticket
([cancelling a ticket](../operator/nodes.md#cancelling-a-ticket)).

### 2.3 Back up before anything changes (B0)

Take a verified metadata backup, the rollback point for the database
([scheduled backups](control-plane-backup-schedule.md#run-once-and-check)):

```sh
systemctl start agents-cloud-control-plane-backup.service
sudo -u agents-cloud-cp cat /var/lib/agents-cloud-backup/status.json   # "success": true
```

Or take a manual `control-plane-recovery backup --config CONFIG --output … --postgres-bin …`
([disaster recovery](disaster-recovery.md)). Copy B0 out of the scheduled job's
root: retention may delete it once newer entries exist
([retention](control-plane-backup-schedule.md#retention)). Confirm, in
custody, that the existing key bundle opens and matches B0
(`control-plane-recovery verify-key-bundle --backup B0 --keys BUNDLE --wrapping-key WRAP`).
B0's manifest names the old CA (`keys.node_ca_cert_sha256`,
`internal/cprecovery/keys.go:42-44`).

Keep a copy of the current configuration for rollback
([§8](#8-abort-and-rollback-points-what-is-irreversible)):

```sh
cp -p CONFIG CONFIG.pre-ops36
```

### 2.4 Create the new CA

```sh
vmctl node-ca-init --directory NEW_DIR
chown -R agents-cloud-cp:agents-cloud-cp NEW_DIR
```

`node-ca-init` takes only `--directory`, an absolute path that must not exist.
It writes `ca.pem` and `ca-key.pem` (mode `0600`) into a new `0700` directory
(`cmd/vmctl/nodeca.go:16-30`). The control plane reads the key with
`config.ReadSecret`, which requires the file to be owned by its effective user
(`internal/config/config.go:230-233`), hence the `chown`. The new CA is valid
one year **from now** (`internal/nodepki/pki.go:108`), so creating it days
early costs those days.

Record both identities. They are two different hashes, and both are used
below:

```sh
sha256sum OLD_CA NEW_DIR/ca.pem                    # PEM file hash: what a node pins (identity.json node_ca_sha256)
openssl x509 -in NEW_DIR/ca.pem -outform DER | sha256sum   # DER hash: node_certificates.issuer_sha256, receipt/manifest node_ca_cert_sha256
openssl x509 -noout -enddate -in NEW_DIR/ca.pem
```

The control plane's `agents_cloud_authority_key_info{authority="node_ca"}`
labels the loaded CA with the first 12 hex characters of the PEM file hash
(`cmd/control-plane/authority.go:102`).

Distribute **only** `NEW_DIR/ca.pem` to the node hosts, through the same
trusted channel as the first install. The node never fetches it
([trust bootstrap](../operator/install.md#trust-bootstrap-for-a-node)).

### 2.5 Prepare the new configuration (do not load it yet)

Write the post-switch configuration next to the current one, for example
`CONFIG.ops36`. It differs in three fields only:

```json
{
  "node_ca_cert_file": "NEW_DIR/ca.pem",
  "node_ca_key_file": "NEW_DIR/ca-key.pem",
  "node_ca_verify_cert_files": ["OLD_CA"]
}
```

`node_ca_verify_cert_files` (OPS-05 K2a) holds at most one CA certificate,
as a clean absolute path, separate from every other configured file, and needs
a configured issuer (`internal/config/config.go:62`, `:159-176`). Startup
refuses a verify-only CA that is the active CA or has its key, or has the
execution key, and a non-CA certificate (`internal/nodepki/trust.go:57-58`,
`cmd/control-plane/node_ca_trust.go:42-51`, `cmd/control-plane/main.go:150-151`).
Its validity is not checked; an expired one verifies nothing
(`internal/nodepki/trust.go:31-33`). Only the active CA signs. TLS
`ClientCAs` holds both (`internal/nodepki/trust.go:94-101`,
`cmd/control-plane/main.go:141-142`).

Why keep the old CA as verify-only, when [§3](#3-per-node-before-the-switch)
revokes every node before the switch anyway: it keeps any node that is still
enrolled at the switch authenticating for a bounded time
([§4](#4-the-switch)). A revocation, a teardown or a publication still in
flight can then finish, and the node can still receive its revocation.
Without it, every still-enrolled node fails mutual TLS at its next request.
On a restored installation the old CA is also **required** in the list
([§7](#7-restored-installations)).

## 3. Per node, before the switch

Run this for **every** node, while the old CA still issues. Nothing here
needs the new CA. One node at a time keeps each step observable. Several in
parallel is fine once the first has passed every check.

### 3.1 Stop new placements

```sh
vmctl user node-maintenance-set --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --node NODE --from active --to draining
```

It takes only `--node`, `--from`, `--to` and connection flags
(`cmd/vmctl/user_onboarding.go:60-66`). While `draining`, machines on the
node can still resume on the same host, snapshot and publish
([cordon](../operator/nodes.md#cordon)). Do not cordon yet: a full cordon
refuses snapshot capture (`internal/machines/snapshot.go:197-201`).

Read the plan, and keep it in the change record:

```sh
vmctl user node-maintenance-plan --origin ORIGIN --ca-file CA --state-dir PROFILE --node NODE
```

It lists each machine, its checkpoint or transition, its choices and its
refusals ([maintenance plan](../operator/upgrade.md#maintenance-plan)).

### 3.2 Evacuate or accept the loss

Choose per machine. Both choices end in the same typed teardown
([uninstall](../operator/uninstall.md#order-typed-workload-teardown-first)).

| Choice | What survives | What it costs |
|---|---|---|
| **Evacuate**: stop, snapshot, publish to the remote destination, delete; after [§5](#5-per-host-after-the-switch), restore from the publication | The machine's **disks**, as a verified remote publication | Running processes and RAM. A **new** machine ID, OS identity and SSH identity on restore ([managed restore](../publication-managed-restore.md)). Publication time and remote storage for every disk. Needs a publication destination on the node and on the target, and a Ready node: capture requires the machine `stopped` and the node at its qualified generation (`internal/machines/snapshot.go:206-222`) |
| **Accept the loss**: stop, delete, delete its checkpoints and snapshots | Nothing | All of the machine's data on that node. Fastest |

Evacuate, per machine (`cmd/vmctl/user.go:84` lists the commands; each
mutation takes a stable `--request`):

```sh
# A suspended machine: its RAM checkpoint cannot move. Resume it on this host
# (allowed while draining), then stop it. Its RAM state is lost.
vmctl user resume   … --project P --machine M --request R1
vmctl user stop     … --project P --machine M --request R2
vmctl user snapshot-create  … --project P --machine M --request R3    # prints the snapshot ID
vmctl user snapshot-publish … --project P --snapshot S --request R4   # prints the publication ID
vmctl user publication      … --project P --publication PUB           # wait for an accepted completion
```

Go on only when the publication has an accepted completion and no
cancellation or cleanup debt: that is what a later restore requires
([managed restore](../publication-managed-restore.md)). Then do the typed
deletes below.

Accept the loss, or finish an evacuation:

```sh
vmctl user stop              … --project P --machine M --request R5
vmctl user checkpoint-delete … --project P --machine M --request R6
vmctl user snapshot-delete   … --project P --snapshot S --request R7
vmctl user publication-cancel … --project P --publication PUB --request R8   # only for a publication still pending
vmctl user delete            … --project P --machine M --request R9
```

Do **not** cancel or delete the publications you evacuated to. A
checkpoint in an explicit recovery state, a transition checkpoint, or an
ambiguous runtime needs the typed route the plan names, never a host-side
cleanup ([uninstall](../operator/uninstall.md#order-typed-workload-teardown-first)
step 2, [maintenance plan](../operator/upgrade.md#maintenance-plan)).

Deleted publications whose remote collection this node was assigned to must
move to a surviving node after the revocation, with
`publication-collection-reassign --source-disposition source_revoked`
([collector lost](../operator/publications.md#collection-when-the-collector-node-is-lost)).
No surviving node exists until [§5](#5-per-host-after-the-switch), so do it there.

### 3.3 Cordon and verify the node is empty

```sh
vmctl user node-maintenance-set … --node NODE --from draining --to cordoned
vmctl user node-maintenance-plan … --node NODE
```

**Check before you revoke:** `machines` is empty, `runtime_drained` is
`true`, and `retained_disks` is `0` (`internal/machines/node_maintenance.go:232-253`).
For every project that used the node, `vmctl user snapshots --project P` lists
no snapshot on it whose `state` is not `deleted`. The list returns every row of
the project, whatever its state (`internal/machines/snapshot.go:89`), and a
typed snapshot delete keeps the row with `state='deleted'` and its node ID
(`internal/machines/snapshot_delivery.go:337`). So the snapshots you deleted in
[§3.2](#32-evacuate-or-accept-the-loss) stay listed; only a non-deleted one
blocks the revocation. The plan reads the database only. It is not evidence that a
runtime stopped ([maintenance plan](../operator/upgrade.md#maintenance-plan)).
If anything remains, resolve it now. After the revocation it can no longer be
released ([AgentsCloudRevokedNodeHoldsCharged](alerts.md#agentscloudrevokednodeholdscharged)).

### 3.4 Revoke

```sh
vmctl user node-revoke --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --node NODE --confirm NODE
```

`--confirm` must repeat the node ID (`cmd/vmctl/user_node_admin.go:41-42`).
**There is no un-revoke** ([revocation](../operator/nodes.md#revocation)).

**Check on the host:** the journal shows `node revoked by control plane; stopping`,
`DATA/service-agent/revoked.json` exists, and `NRestarts=0`. Do not use
`ExecMainStatus=77` as evidence
([what the agent does](../operator/nodes.md#what-the-node-agent-does-after-revocation)).
`AgentsCloudFleetNodeRevoked` fires, and `AgentsCloudNodeAgentDown` fires
until you remove the node's scrape target
([alert](alerts.md#agentscloudfleetnoderevoked)). Both are expected.

## 4. The switch

Precondition: every node has passed [§3.4](#34-revoke), or you have
recorded, for each one that has not, that you accept what happens to it below.

1. Load the prepared configuration and restart the control plane:

   ```sh
   cp -p CONFIG.ops36 CONFIG
   systemctl restart agents-cloud-control-plane.service
   journalctl -u agents-cloud-control-plane.service -n 50
   ```

   A refused verify-only CA stops startup with `invalid verify-only node CA
   certificate` or a configuration error (`cmd/control-plane/node_ca_trust.go:19`,
   `internal/config/config.go:161-173`). A restored installation that fails
   its key check stops with `restored installation keys are missing, …`
   (`cmd/control-plane/main.go:436-437`). In either case, put
   `CONFIG.pre-ops36` back and restart ([§8](#8-abort-and-rollback-points-what-is-irreversible)).

2. **Check the switch:**
   - `agents_cloud_authority_key_info{authority="node_ca"}` carries the new
     CA's 12-character PEM hash prefix.
   - `agents_cloud_node_ca_remaining_seconds` is about one year, and
     `agents_cloud_node_ca_can_issue_node_certificate` is `1`. The CA alerts
     clear, because they read the CA the control plane loaded.
   - The startup log has no `Warning: node CA` line.

3. **The window for a node that is still enrolled.** The control plane now
   issues under the new CA only. A node still on the old CA authenticates with
   its current certificate until its next rotation, which is due 15 minutes
   before that certificate expires (`internal/nodeclient/rotation.go:287`).
   That rotation returns the new CA, which the node refuses with
   `issuer pin mismatch` (`internal/nodeclient/rotation.go:109-113`). The
   rotation has already put the old certificate into its five-minute overlap
   (`internal/enrollment/rotation.go:194`), so the node drops off about five
   minutes later. Each such node works for between about 5 and about 50
   minutes after the switch, depending on its certificate's age. That is a
   margin for work already in flight. Do not plan work in it. A node that
   drops off before its teardown leaves its holds stranded
   ([AgentsCloudRevokedNodeHoldsCharged](alerts.md#agentscloudrevokednodeholdscharged)).
   Do not run `node-agent rotate` on such a node: it starts that end at once.

   To list the nodes that can still authenticate under the old CA (read-only,
   on the control-plane database; `issuer_sha256` is set at every insert
   since migration 0076 and is `NULL` on older rows,
   `migrations/0076_node_certificate_issuer.sql:19`):

   ```sql
   SELECT c.node_id, c.status, c.not_after, c.overlap_until
   FROM node_certificates c JOIN nodes n ON n.id = c.node_id
   WHERE n.revoked_at IS NULL
     AND c.issuer_sha256 IS DISTINCT FROM decode('NEW_CA_DER_SHA256', 'hex')
     AND c.not_after > now()
     AND (c.status = 'active' OR (c.status = 'overlap' AND c.overlap_until > now()));
   ```

   After the last host's [§3](#3-per-node-before-the-switch), this lists
   nothing. A revoked node is excluded because it cannot authenticate anyway.

4. **Back up after the switch (B1).** The key custodian exports a new key
   bundle. It now wraps the new CA key and the unchanged execution key
   (`control-plane-recovery export-keys --config CONFIG --wrapping-key WRAP --output NEW_BUNDLE`,
   [disaster recovery](disaster-recovery.md)). Then take a backup and check
   the bundle against it:

   ```sh
   systemctl start agents-cloud-control-plane-backup.service
   control-plane-recovery verify-key-bundle --backup B1 --keys NEW_BUNDLE --wrapping-key WRAP   # in custody
   ```

   B1's `manifest.json` `keys.node_ca_cert_sha256` must be the new CA's DER
   hash. The bundle and manifest record only the active CA. Verify-only
   identities are part of K6, which is not built
   ([OPS-05](../security/findings-register.md#ops-05)).

## 5. Per host, after the switch

Run this for each host you bring back. None of it is a product command: the
product has no uninstall ([uninstall](../operator/uninstall.md)). It is the
[re-using a revoked host](../operator/nodes.md#re-using-a-revoked-host)
procedure, made concrete.

### 5.1 Tear the old installation down

As root on the host:

```sh
systemctl stop agents-cloud-node.service agents-cloud-helper.service
systemctl disable agents-cloud-node.service agents-cloud-helper.service   # if the plan enabled them
```

With managed IPv4 forwarding, roll it back while the services are inactive and
**on the same boot** as the install
([managed forwarding](../operator/uninstall.md#managed-ipv4-forwarding)):

```sh
vmctl node network-recover --config /etc/agents-cloud-services/network.json
# {"status":"rolled_back","scope":"owned_same_boot_forwarding"}
systemctl stop agents-cloud-network.service
systemctl is-active agents-cloud-network.service    # must print: inactive
```

`network-recover` takes only `--config` (`cmd/vmctl/services.go:28-35`). After a
reboot, the rollback is outside its contract. Stop and escalate. This page does
not cover that case.

Stop the network unit **after** the rollback and before you archive it. It is a
`Type=oneshot` unit with `RemainAfterExit=yes` and no `ExecStop`
(`internal/serviceinstall/forwarding.go:110`), so it stays `active (exited)`
after `network-recover` has rolled the sysctls back. Moving its file does not
deactivate it. If it stays active, the new helper's dependency on it is
already met, the new `network-prepare` never runs, and forwarding stays rolled
back. Stopping it runs nothing, because the unit has no `ExecStop`. The retained
d03d teardown does the same (`network-unit-stop`,
[retained d03d teardown](retained-d03-installation-teardown.md)).

Move the old installation aside. Do not delete it: keep it until the new node
is verified. A rename inside one filesystem keeps inodes. `service-apply`
refuses any of these paths ([what apply does](../operator/install.md#what-apply-does);
`internal/serviceinstall/apply.go:151-152`, `:168-172`, `:181-185`; constants
`internal/serviceinstall/plan.go:26-29`):

```sh
OLD=OLD_NODE_ID
install -d -m 0700 /root/ops36-$OLD DATA/ops36-$OLD
mv /etc/systemd/system/agents-cloud-node.service /etc/systemd/system/agents-cloud-helper.service /root/ops36-$OLD/
mv /etc/systemd/system/agents-cloud-network.service /root/ops36-$OLD/    # managed forwarding only
mv /etc/agents-cloud-services /root/ops36-$OLD/etc-agents-cloud-services
mv /opt/agents-cloud-services /root/ops36-$OLD/opt-agents-cloud-services
mv DATA/service-install DATA/service-agent DATA/ops36-$OLD/
mv DATA/service-network DATA/ops36-$OLD/                                 # managed forwarding only
rmdir /var/lib/agents-cloud-node        # the empty bind target; rmdir refuses if it is not empty
systemctl daemon-reload
```

Move the **whole** `DATA/service-agent`. A kept `revoked.json` stops the new
agent (`revocation marker names node …`,
[re-using a revoked host](../operator/nodes.md#re-using-a-revoked-host)).
`DATA/service-install` must go too: while it exists, apply replays the old
plan instead of installing (`internal/serviceinstall/apply.go:151-152`).
`/run/agents-cloud-helper` must be absent after the helper stopped. If it is
still there, inspect it before you go on. The archive holds the revoked
node's private key. Destroy it by your custody rules once [§5.4](#54-verify-the-host)
has passed. **Check:** `systemctl show -p LoadState,ActiveState` for
`agents-cloud-node.service`, `agents-cloud-helper.service` and, with managed
forwarding, `agents-cloud-network.service` prints `LoadState=not-found` and
`ActiveState=inactive` for each. `service-apply` refuses a unit that is still
loaded (`internal/serviceinstall/apply.go:173-178`, `:186-193`); it does not
check that a not-found unit is inactive, which is why the network unit must be
stopped first.

The runtime workspace (the smoke profile's workspace) is not an installer
path, and this step leaves it alone. With a smoke profile, `service-apply`
refuses a workspace that is not drained, or that still has a suspended RAM
checkpoint (`internal/serviceinstall/upgrade_preflight.go:20-25`,
`internal/serviceinstall/apply.go:197`). That refusal means [§3](#3-per-node-before-the-switch)
missed something on this host. Do not work around it.

What the new helper does with the old identity's records in a drained
workspace. This is read from the source and not yet observed on a host (the
[drill](#lab-drill-checklist) checks it):

- Nothing in the installer, the teardown above or enrollment binds the
  workspace to a node ID. `service-apply` checks only that it is drained
  (`internal/serviceinstall/upgrade_preflight_linux.go:15-28`).
- The helper opens the workspace without a node ID
  (`internal/hostruntime/fleet.go:80-144`). It binds the workspace to the
  exact smoke profile in `runtime-base-profile.json`
  (`internal/hostruntime/workspace_profile.go:23-28`). So **re-install with the
  same smoke profile**. A changed profile is refused at helper start with
  `smoke profile conflict`. To change the profile, archive the drained
  workspace as well; this page does not cover that.
- The node ID check is per request, against the new runtime trust's `node_id`
  (for example `internal/localhelper/publication_restore_server.go:34`). The
  old identity's terminal records are keyed by operation IDs that only the old
  node's commands name, so no command to the new node selects them.
- They still count toward the fleet directory's bound of 2,048 entries, above
  which the helper refuses to open the fleet with `smoke recovery required`
  (`internal/hostruntime/fleet.go:152-156`, `internal/hostruntime/journal.go:17`).

### 5.2 New ticket, new inputs with the new `ca.pem`

```sh
vmctl user enrollment-ticket --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --pool POOL --request NAME --ttl-seconds 600 --output /ABSOLUTE/PRIVATE/node.ticket
```

The output carries `reserved_node_id` ([enrollment](../operator/nodes.md#enrollment);
flags at `cmd/vmctl/user_onboarding.go:36-38`). Then, in the host's installer
inputs:

- copy the **new** `ca.pem` to the file the node configuration names as
  `node_ca_file` (`internal/nodeclient/client.go:55`);
- set `expected_node_id` to the new `reserved_node_id`;
- write a new runtime trust document whose `node_id` is the same reservation.
  Its `public_key` is unchanged: the execution key does not change here
  ([runtime installation](../runtime-installation.md));
- point `ticket_file` at the new ticket.

Leave `server_ca_file` as it is. The node authenticates the control plane with
it, not with the node CA ([design](../design/authority-key-rotation.md) §1.2).

### 5.3 Plan, check the plan, apply

```sh
vmctl node service-plan --config /etc/agents-cloud-input/services.json --output /etc/agents-cloud-input/service-plan-ops36.json
jq -r .node_ca.sha256 /etc/agents-cloud-input/service-plan-ops36.json   # must equal: sha256sum NEW_DIR/ca.pem
vmctl node service-apply --plan /etc/agents-cloud-input/service-plan-ops36.json
```

`service-plan` takes `--config` and a new `--output`, and `service-apply`
takes only `--plan` (`cmd/vmctl/services.go:38-61`). The plan pins the node CA
file by the SHA-256 of its bytes (`internal/serviceinstall/plan.go:74`,
`internal/installer/applyplan.go:74`). **Check that hash before you apply.** A
plan that still carries the old CA enrolls a node that pins the old CA. Its
enrollment fails with `node issuer pin mismatch`
(`internal/nodeclient/client.go:710-713`) after the ticket has been redeemed,
and then needs another revoke, teardown and ticket.

Review the rest of the plan as for a first install
([service install](service-install.md)).

### 5.4 Verify the host

- `vmctl user nodes …` lists the new node ID with a current heartbeat. The old
  ID is `Revoked`.
- On the host, the node's pin is the new CA. `identity.json` also holds the
  node's private key, so print only this field:
  `jq -r .node_ca_sha256 DATA/service-agent/identity.json` must equal
  `sha256sum NEW_DIR/ca.pem` (`internal/nodeclient/client.go:96`, `:372`).
- On the control-plane database, the new node's certificates name the new CA:
  `SELECT encode(issuer_sha256,'hex'), status, not_after FROM node_certificates WHERE node_id = 'NEW_NODE_ID';`
  shows the new CA's DER hash.
- After at least one hour, the node has rotated under the new CA with no
  `issuer pin mismatch` in its journal, and
  `agents_cloud_nodes_certificate_min_remaining_seconds` is healthy.
- Qualification and the artifact policy are separate gates, as for any fresh
  node ([enrollment](../operator/nodes.md#enrollment) step 3). Settings keyed
  by node ID, such as the capacity spec (`node-capacity-set`) and the
  maintenance mode, belong to the old ID. Set them again for the new ID.
- Add the node's scrape target back ([alerts setup](alerts.md#setup)).

### 5.5 Restore evacuated machines

Once a qualified node with the original pinned artifacts and a publication
destination is Ready, restore each evacuated publication:

```sh
vmctl user publication-restore … --project P --publication PUB --request NAME
```

Admission picks a qualified target and creates a fresh machine
([managed restore](../publication-managed-restore.md)). Move the remote
collection of tombstones that a revoked node was assigned to, now that a
surviving node exists:

```sh
vmctl user publication-collection-reassign … --project P --publication PUB \
  --to-node NEW_NODE_ID --source-disposition source_revoked --request NAME
```

([collector lost](../operator/publications.md#collection-when-the-collector-node-is-lost);
flags at `cmd/vmctl/user.go:105-106`.)

## 6. After the last host

1. The query in [§4](#4-the-switch) step 3 lists nothing, and every
   non-revoked node's usable certificate names the new CA.
2. Take backup B2 and check it against the new bundle, as in [§4](#4-the-switch) step 4.
3. **Non-restored installation:** you may drop `node_ca_verify_cert_files` at a
   later planned restart, once no node certificate under the old CA is usable
   (about 65 minutes after the last old-CA node's rotation). Keeping it is
   harmless: it verifies nothing once it has expired. **Restored
   installation:** keep it ([§7](#7-restored-installations)).
4. **Non-restored installation, optional:** once the old CA is no longer in
   `node_ca_verify_cert_files` and the control plane has restarted, record
   it as retired, so that no later configuration can load it again, as
   active or verify-only, even re-signed
   ([nodes](../operator/nodes.md#node-ca-rotation)):

   ```sh
   vmctl user node-ca-rotation retire --origin ORIGIN --ca-file CA --state-dir PROFILE \
     --ca-cert OLD_CA.pem --confirm OLD_CA_DER_SHA256
   ```

   It refuses with `ca_not_drained` while a non-revoked node still has a
   usable certificate under the old CA, and with `ca_still_loaded` while it is
   loaded. There is no un-retire. A rollback to the old CA
   ([§8](#8-abort-and-rollback-points-what-is-irreversible)) is impossible
   after it, so retire only once you no longer need that rollback.
5. The old CA key (the old `node_ca_key_file`) and every bundle that wraps it are
   custody items (D-04). Keep them until you no longer need the rollback in
   [§8](#8-abort-and-rollback-points-what-is-irreversible), then destroy them by
   your custody rules.
6. Record the new CA's `NotAfter` in the installation record. This procedure
   comes back one year after [§2.4](#24-create-the-new-ca) unless the rotation
   (OPS-05 K2b and K3) has reached every node by then.

## 7. Restored installations

A control plane that `CONFIG` names a `recovery_receipt_file` for was created by
`control-plane-recovery restore`. Never remove that field
([backup and restore](../operator/backup-restore.md)). Read the receipt's
`mode`, `keys.node_ca_cert_sha256` and whether `source_keys` is present (a v2
receipt from a fenced restore, OPS-05 K1) (`internal/cprecovery/receipt.go:47`).

- **Which date applies.** A fenced restore made a new one-year CA on the target
  (K1). A takeover kept the source's CA, and with it the source's date. Check
  with `openssl` either way.
- **The receipt's CA must stay loaded.** With a verify-only CA configured, the
  receipt's CA must be exactly one of the two loaded CAs, and startup refuses
  otherwise (`internal/cprecovery/receipt_ca_set.go:25-50`,
  `cmd/control-plane/main.go:436-437`). After the switch, the receipt's CA is
  normally the old one, so `node_ca_verify_cert_files` must name it. A
  configuration that drops the receipt's CA is refused
  (`internal/cprecovery/receipt_ca_set.go:21-24`). K2b does not change that:
  its rotation state does not release the receipt's pin, and `retire` refuses
  a CA that is still loaded. **Do not**
  [drop it in §6](#6-after-the-last-host), and do not retire it.
- **A second replacement has no window.** The single verify-only slot then stays
  held by the receipt's CA. On a later replacement, the CA that is active then
  cannot also be verify-only, so its nodes fail mutual TLS at the switch.
  [§3](#3-per-node-before-the-switch) must then be complete for every node
  before the switch. No margin is left.
- **After a fenced restore, never load the source installation's CA**, active
  or verify-only, nor any CA with its key, when the receipt records
  `node_ca_spki_sha256`. Startup refuses it (`internal/cprecovery/receipt.go:211-217`,
  `internal/cprecovery/receipt_ca_set.go:39-41`). A CA made by `node-ca-init`
  has a fresh key.
- **The execution key does not change.** It must stay the receipt's
  (`internal/cprecovery/receipt.go:208`).
- **A restored `REV_S3` control plane cannot replace its CA at all.** It
  requires the loaded CA to equal the receipt's ([§9](#9-rev_s3-control-planes-and-nodes)).
  Upgrade the control plane first.

## 8. Abort and rollback points; what is irreversible

| Point | How to abort | What stays changed |
|---|---|---|
| During [§2](#2-preparation) | Stop. Destroy `NEW_DIR` by your custody rules | Nothing. The enrollment freeze ends |
| During [§3](#3-per-node-before-the-switch), before a node's revocation | Return the node to service (`node-capacity-set` without `"maintenance": true`, [cordon](../operator/nodes.md#cordon)) | Machines, checkpoints and snapshots you deleted are gone. RAM is lost for every machine you stopped. Evacuation publications stay, and can be restored on any qualified node |
| After a node's revocation, before the switch | None for that node. Its host can still be re-enrolled under the **old** CA, while the old CA issues, with [§5](#5-per-host-after-the-switch) and the old `ca.pem`. That restores capacity until the old CA's cliff, and then this procedure is needed again | The revocation and the node ID |
| During [§5](#5-per-host-after-the-switch), for one host | Stop at the failed step and keep the archive. The host stays out of service; the archived identity is revoked and cannot come back. A refusal before apply changes anything needs only its cause fixed. After apply has written its journal, never delete the journal to retry: run the same plan again, which replays it ([uninstall](../operator/uninstall.md)). A redeemed ticket under the wrong CA pin needs revocation, teardown and a new ticket ([§5.3](#53-plan-check-the-plan-apply)) | Nothing beyond that host. The other hosts and the switch are unaffected |
| After the switch | `cp -p CONFIG.pre-ops36 CONFIG` and restart, **only while the old CA still issues** | Every node enrolled under the new CA refuses the old CA at its next rotation, and drops off the same way as in [§4](#4-the-switch) step 3. It then needs re-enrollment. A restored installation's rollback configuration must still load the receipt's CA, which `CONFIG.pre-ops36` does |
| After `node-ca-rotation retire` of the old CA ([§6](#6-after-the-last-host) step 4) | None. Startup refuses a configuration that loads the old CA's key | The retired record (no un-retire). Only forward |
| After `NotAfter` − 1 h of the old CA | None | The old CA can no longer issue. Only forward |

**Irreversible:** revocation (no un-revoke); typed deletion of machines,
checkpoints and snapshots; RAM state; old node IDs (new IDs are issued);
destroying the old CA key; retiring the old CA (`node-ca-rotation retire`);
the old CA's expiry date. A takeover restore of B0
would bring the old CA and the revoked nodes back, not the running fleet. Use
B0 only to roll the database back, and only before any new node has enrolled.

## 9. REV_S3 control planes and nodes

- **Nodes.** A `REV_S3` agent pins one CA and refuses any other `ca_pem`, like
  every agent in this tree (`git show 3cadf7d1:internal/nodeclient/rotation.go`,
  line 109). So it goes through [§3](#3-per-node-before-the-switch) and
  [§5](#5-per-host-after-the-switch) unchanged. The host can be re-installed
  with a `REV_S3` agent or a later one. A fresh enrollment pins whatever
  `ca.pem` the plan carries, and since K2a a `REV_S3` node sees the same
  single-certificate `ca_pem` ([OPS-05](../security/findings-register.md#ops-05)).
  A `REV_S3` node can never join the K3 rotation. It must be upgraded through
  INS-01, or re-enrolled again at the next expiry
  ([design](../design/authority-key-rotation.md) §7.3).
- **Control plane.** The CA gauges and alerts (K0, #696) and
  `node_ca_verify_cert_files` (K2a, #700) exist only from the release after
  `REV_S3`. A `REV_S3` control plane decodes its configuration strictly
  (`internal/config/config.go:87`; line 72 at `3cadf7d1`), so it refuses to start with that field.
  On a `REV_S3` control plane, either upgrade it first
  ([upgrade](../operator/upgrade.md#control-plane); migrations 0069 to 0076 apply at its first start) or
  switch without a verify-only CA. In the second case, every node still
  enrolled at the switch fails mutual TLS at once, with no window, so
  [§3](#3-per-node-before-the-switch) must be complete. Watch the date with
  `openssl` ([§1](#1-when-to-start)): no alert fires.
- **Restored `REV_S3` control plane.** It refuses any CA but the receipt's
  (`git show 3cadf7d1:cmd/control-plane/main.go`, line 148), so it must be
  upgraded first.

## Lab drill checklist

The drill is lab work. It is not done, and nothing on this page is credited
until a drill report exists. Run it in its own lab window, under the lab
gate and run order, on hosts and an installation built for it. Never run it
on a production installation.

**Environment**

- [ ] A control plane from this tree (K0, K2a), installed with the reviewed
      unit, with the scheduled backup configured.
- [ ] At least two installed nodes, one of them with managed IPv4 forwarding.
      Before the drill, give them: a running machine to evacuate (publication
      destination configured), a suspended RAM checkpoint, a stopped machine
      with a local snapshot, and a machine to delete.
- [ ] A spare scratch PostgreSQL for the backup restore check.
- [ ] A second variant on a fenced-restored target (receipt v2), with its own
      nodes.

**Record for every step**: UTC start and end, command, exit status, output
digest, journal ranges, and the metrics named on this page.

- [ ] [§1](#1-when-to-start): the alert path, by a CA made with a short lifetime
      in a fixture, or by `promtool` against recorded series. Record the
      `openssl` date.
- [ ] [§2.2](#22-freeze-enrollment): an unredeemed ticket cancelled, and no
      enrollment until the switch.
- [ ] [§2.3](#23-back-up-before-anything-changes-b0): B0 verified, copied out of
      the retention root, and `verify-key-bundle` passes.
- [ ] [§2.4](#24-create-the-new-ca): both hashes recorded. The control plane
      reads the new key after the `chown`.
- [ ] [§3](#3-per-node-before-the-switch) for each node: the plan before and
      after, every typed command, the publication's accepted completion, an
      empty plan before revocation, the snapshot list with the deleted rows
      still listed as `deleted`, and the revocation evidence on the host.
      `agents_cloud_storage_holds_revoked_node_disk_mib` stays 0.
- [ ] Measure the time [§3](#3-per-node-before-the-switch) takes per node, and
      per machine for evacuation.
- [ ] [§4](#4-the-switch): startup output, the authority metric, the CA gauges.
- [ ] **The window**: keep one node enrolled and not revoked through the
      switch. Record its certificate age at the switch, when it rotates,
      the `issuer pin mismatch` line, when it is refused, and the
      §4 query's output over time. Then show that its revocation is delivered
      inside the window. Compare with the 5–50 min this page states.
- [ ] A refused configuration: a verify-only CA equal to the active CA, and
      two entries. Show the documented startup errors and the rollback to
      `CONFIG.pre-ops36`.
- [ ] B1: new bundle exported, `verify-key-bundle` passes, and the manifest
      names the new CA.
- [ ] [§5.1](#51-tear-the-old-installation-down): forwarding rollback output
      on the same boot, `agents-cloud-network.service` inactive before the
      archive, the archive listing, and the units not found. After the new
      helper starts, `agents-cloud-network.service` is `active (exited)` from
      the **new** unit and forwarding is prepared again.
- [ ] The old identity's records: confirm what §5.1 reads from the source.
      With the same smoke profile, the new helper opens the drained workspace
      and serves the new node ID; the old records stay as inert history.
      Record the fleet directory's entry count, what the new agent reports
      about the old records, and how the control plane treats that report.
      Also a **negative** run with a changed smoke profile: record the
      `smoke profile conflict` refusal.
- [ ] [§5.3](#53-plan-check-the-plan-apply): the plan hash check. Also a
      **negative** run, with a plan that carries the old CA after the switch.
      Record the `node issuer pin mismatch` and the state that the redeemed
      ticket leaves behind.
- [ ] [§5.4](#54-verify-the-host): the pin, `issuer_sha256`, a rotation one hour
      later, qualification Ready, and the capacity spec and maintenance mode
      set again for the new ID.
- [ ] [§5.5](#55-restore-evacuated-machines): restore of the evacuated
      publication on a new node, and a tombstone reassigned from a revoked
      collector.
- [ ] [§8](#8-abort-and-rollback-points-what-is-irreversible): a rollback after
      the switch, with one new-CA node enrolled. Record that node's drop-off.
- [ ] [§7](#7-restored-installations) on the restored variant: startup with the
      receipt's CA as verify-only, refusal with it removed, and refusal with the
      source CA listed.
- [ ] B2, and the whole window's duration.

**Pass**: every node re-enrolled under the new CA, and no hold charged to a
revoked node. Every refusal matches this page, with every difference
written into the report and this page corrected. The report is the evidence
for the drill part of [OPS-36](../security/findings-register.md#ops-36).
