# Node CA replacement: re-enroll every node under a new CA (interim, OPS-36)

> **Drilled in a container only, not on installed hosts.** The control-plane
> and node-identity half of this procedure ran end to end in one disposable
> container: a real control plane over TLS, its own PostgreSQL 16, and real
> `node-agent` processes with no helper, runtime, systemd or VMs
> ([container drill report](../reports/ops36-node-ca-replacement-container-drill-2026-12-04.md),
> `scripts/lab/ops36_node_ca_drill.sh`). It covered §1, §2.2–§2.5, §3 on empty
> nodes, §4 and its window, §5.1–§5.4 for the node identity, §6, §7 and §8.
> Every difference it found is corrected below. The host half has not run:
> evacuation and restore of machines, the installer (`service-plan`,
> `service-apply`), the units, managed forwarding, the helper's workspace and
> the scheduled backup service. That is the remaining lab window
> ([drill checklist](#lab-drill-checklist)). Until it passes, treat those steps
> as a reviewed plan, and stop at the first result that differs from what this
> page says.

The node CA that `shapebox node-ca-init` creates is valid for three years by
default (one year for a CA created before the OPS-05 K3 lifetime decision of
2026-12-05; an existing CA keeps its own date), and nothing renews it ([OPS-36](../security/findings-register.md#ops-36)). A
rotation that keeps nodes enrolled is built for nodes that run a K3 node agent
([OPS-05](../security/findings-register.md#ops-05),
[design](../design/authority-key-rotation.md) §2): the node-local
`shapebox node trust-stage` gives each node a second CA, and
`shapebox user node-ca-rotation cutover` waits until every node reports it
([nodes](../operator/nodes.md#node-ca-rotation)). Use that rotation when every
node runs a K3 agent. **This page stays the path** for `REV_S3` and other
pre-K3 nodes, which pin exactly one CA and report nothing, and for an
installation whose CA expires before its nodes run a K3 agent: **create a new
CA, then take every node out of service, revoke it, tear its host down, and
enroll the host again with a new node ID under the new CA.**

What it costs, in short:

- **The whole fleet is out of service for the window.** No rolling path
  exists for pre-K3 nodes. Such a node pins exactly one CA (`internal/nodeclient/rotation.go:106-110` at `3cadf7d1`,
  `internal/nodeclient/client.go:611-614` at `3cadf7d1`), and only the active CA issues
  (`cmd/control-plane/main.go:158`), and enrollment, rotation and recovery all
  return that one CA as `ca_pem` (`internal/enrollment/store.go:64-85`). So no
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

Base: `codex/network-retention-integration` at `2d6de15a`; the container drill
(2026-12-04, each addition next to an "observed in the container drill" or "the
drill" note) used `fadaabd2`. Unpinned `path:line` citations name current lines;
one followed by "at `<commit>`" keeps that commit.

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
(`/etc/shapebox/control-plane.json` with the reviewed unit,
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
| `ShapeboxNodeCAExpiring`: `shapebox_node_ca_remaining_seconds < 60 * 86400` for 10 min (warning) | `packaging/prometheus/control-plane-alerts.yml:110-112`; startup line `Warning: node CA … expires in N days` (`cmd/control-plane/authority.go:26`, `:157`) | Start [§2](#2-preparation) and book the maintenance window ([alert](alerts.md#shapeboxnodecaexpiring)) |
| `ShapeboxNodeCAExpiryCritical`: under 14 days (critical) | `packaging/prometheus/control-plane-alerts.yml:121-122` | The window must already be booked. Do not wait for this alert |
| `ShapeboxNodeCACannotIssue`: `shapebox_node_ca_can_issue_node_certificate == 0` (page) | `packaging/prometheus/control-plane-alerts.yml:134-135` | Too late for this procedure as written. See [cannot issue](alerts.md#shapeboxnodecacannotissue) |

**The hard deadline is earlier than the CA's expiry.** The issuer refuses as
soon as the CA cannot cover a one-hour certificate (`Issuer.CanCover`,
`internal/nodepki/pki.go:230-231`; refusal at `:212`). From then on, each node
drops off as its certificate expires, within the hour. The typed teardown in
[§3](#3-per-node-before-the-switch) needs nodes that still reach the control
plane. So every node's teardown and revocation must finish, and the switch
must happen, **before `NotAfter` − 1 h of the old CA**. Leave margin: a
teardown that is refused needs time to resolve.

The container drill checked the cliff with a CA 62 minutes from expiry.
`shapebox_node_ca_can_issue_node_certificate` went from 1 to 0 when
`shapebox_node_ca_remaining_seconds` reached 3600. From then on enrollment
failed, and the node printed only `node agent failed: control-plane request
failed`. The control plane still restarted, with the startup line
`Warning: node CA … cannot cover a node certificate …`.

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
systemctl start shapebox-control-plane-backup.service
sudo -u shapebox-cp cat /var/lib/shapebox-backup/status.json   # "success": true
```

Or take a manual `control-plane-recovery backup --config CONFIG --output … --postgres-bin …`
([disaster recovery](disaster-recovery.md)). Copy B0 out of the scheduled job's
root: retention may delete it once newer entries exist
([retention](control-plane-backup-schedule.md#retention)). Confirm, in
custody, that the existing key bundle opens and matches B0
(`control-plane-recovery verify-key-bundle --backup B0 --keys BUNDLE --wrapping-key WRAP`).
B0's manifest names the old CA (`keys.node_ca_cert_sha256`,
`internal/cprecovery/keys.go:43-45`).

Keep a copy of the current configuration for rollback
([§8](#8-abort-and-rollback-points-what-is-irreversible)):

```sh
cp -p CONFIG CONFIG.pre-ops36
```

### 2.4 Create the new CA

```sh
shapebox node-ca-init --directory NEW_DIR
chown -R shapebox-cp:shapebox-cp NEW_DIR
```

`node-ca-init` takes `--directory`, an absolute path that must not exist, and
optionally `--validity-years 1|2|3` (default 3; any other value refuses before
the directory is created). It writes `ca.pem` and `ca-key.pem` (mode `0600`)
into a new `0700` directory (`cmd/shapebox/nodeca.go:17-35`). The control plane reads the key with
`config.ReadSecret`, which requires the file to be owned by its effective user
(`internal/config/config.go:368-371`), hence the `chown`. The new CA is valid
three years (or `--validity-years`) **from now** (`internal/nodepki/pki.go:129`),
so creating it days early costs those days.

Record both identities. They are two different hashes, and both are used
below:

```sh
sha256sum OLD_CA NEW_DIR/ca.pem                    # PEM file hash: what a node pins (identity.json node_ca_sha256)
openssl x509 -in NEW_DIR/ca.pem -outform DER | sha256sum   # DER hash: node_certificates.issuer_sha256, receipt/manifest node_ca_cert_sha256
openssl x509 -noout -enddate -in NEW_DIR/ca.pem
```

The control plane's `shapebox_authority_key_info{authority="node_ca"}`
labels the loaded CA with the first 12 hex characters of the PEM file hash
(`cmd/control-plane/authority.go:105`).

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
a configured issuer (`internal/config/config.go:112`, `:233-247`). Startup
refuses a verify-only CA that is the active CA or has its key, or has the
execution key, and a non-CA certificate (`internal/nodepki/trust.go:57-58`,
`cmd/control-plane/node_ca_trust.go:42-51`, `cmd/control-plane/main.go:175-176`).
Its validity is not checked; an expired one verifies nothing
(`internal/nodepki/trust.go:31-33`). Only the active CA signs. TLS
`ClientCAs` holds both (`internal/nodepki/trust.go:94-101`,
`cmd/control-plane/main.go:159`).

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

Read the node's current mode first. `--from` must be exactly that mode:

```sh
shapebox user node-maintenance-plan --origin ORIGIN --ca-file CA --state-dir PROFILE --node NODE   # "maintenance_mode"
shapebox user node-maintenance-set --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --node NODE --from active --to draining
```

It takes only `--node`, `--from`, `--to` and connection flags
(`cmd/shapebox/user_onboarding.go:60-66`). Any other current mode answers
`API request rejected: conflict`. So does a node with **no capacity
specification** (it never had `node-capacity-set`, for example because it
never qualified). Such a node cannot receive work, and the plan already reports
it as `"maintenance_mode":"cordoned"` (`internal/machines/node_maintenance.go:299-304`,
`internal/machines/node_maintenance_mode.go:115-118`). For such a node, skip the
two `node-maintenance-set` commands of this section and of
[§3.3](#33-cordon-and-verify-the-node-is-empty), and go on with the plan's
checks. The container drill met exactly this case: its nodes never qualified. While `draining`, machines on the
node can still resume on the same host, snapshot and publish
([cordon](../operator/nodes.md#cordon)). Do not cordon yet: a full cordon
refuses snapshot capture (`internal/machines/snapshot.go:198-202`).

Read the plan, and keep it in the change record:

```sh
shapebox user node-maintenance-plan --origin ORIGIN --ca-file CA --state-dir PROFILE --node NODE
```

It lists each machine, its checkpoint or transition, its choices and its
refusals ([maintenance plan](../operator/upgrade.md#maintenance-plan)).

### 3.2 Evacuate or accept the loss

Choose per machine. Both choices end in the same typed teardown
([uninstall](../operator/uninstall.md#order-typed-workload-teardown-first)).

| Choice | What survives | What it costs |
|---|---|---|
| **Evacuate**: stop, snapshot, publish to the remote destination, delete; after [§5](#5-per-host-after-the-switch), restore from the publication | The machine's **disks**, as a verified remote publication | Running processes and RAM. A **new** machine ID, OS identity and SSH identity on restore ([managed restore](../publication-managed-restore.md)). Publication time and remote storage for every disk. Needs a publication destination on the node and on the target, and a Ready node: capture requires the machine `stopped` and the node at its qualified generation (`internal/machines/snapshot.go:207-223`) |
| **Accept the loss**: stop, delete, delete its checkpoints and snapshots | Nothing | All of the machine's data on that node. Fastest |

Evacuate, per machine (`cmd/shapebox/user.go:93` lists the commands; each
mutation takes a stable `--request`):

```sh
# A suspended machine: its RAM checkpoint cannot move. Resume it on this host
# (allowed while draining), then stop it. Its RAM state is lost.
shapebox user resume   … --project P --machine M --request R1
shapebox user stop     … --project P --machine M --request R2
shapebox user snapshot-create  … --project P --machine M --request R3    # prints the snapshot ID
shapebox user snapshot-publish … --project P --snapshot S --request R4   # prints the publication ID
shapebox user publication      … --project P --publication PUB           # wait for an accepted completion
```

Go on only when the publication has an accepted completion and no
cancellation or cleanup debt: that is what a later restore requires
([managed restore](../publication-managed-restore.md)). Then do the typed
deletes below.

Accept the loss, or finish an evacuation:

```sh
shapebox user stop              … --project P --machine M --request R5
shapebox user checkpoint-delete … --project P --machine M --request R6
shapebox user snapshot-delete   … --project P --snapshot S --request R7
shapebox user publication-cancel … --project P --publication PUB --request R8   # only for a publication still pending
shapebox user delete            … --project P --machine M --request R9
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
shapebox user node-maintenance-set … --node NODE --from draining --to cordoned
shapebox user node-maintenance-plan … --node NODE
```

**Check before you revoke:** `machines` is empty, `runtime_drained` is
`true`, and `retained_disks` is `0` (`internal/machines/node_maintenance.go:232-253`).
For every project that used the node, `shapebox user snapshots --project P` lists
no snapshot on it whose `state` is not `deleted`. The list returns every row of
the project, whatever its state (`internal/machines/snapshot.go:90`), and a
typed snapshot delete keeps the row with `state='deleted'` and its node ID
(`internal/machines/snapshot_delivery.go:483`). So the snapshots you deleted in
[§3.2](#32-evacuate-or-accept-the-loss) stay listed; only a non-deleted one
blocks the revocation. The plan reads the database only. It is not evidence that a
runtime stopped ([maintenance plan](../operator/upgrade.md#maintenance-plan)).
If anything remains, resolve it now. After the revocation it can no longer be
released ([ShapeboxRevokedNodeHoldsCharged](alerts.md#shapeboxrevokednodeholdscharged)).

### 3.4 Revoke

```sh
shapebox user node-revoke --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --node NODE --confirm NODE
```

`--confirm` must repeat the node ID (`cmd/shapebox/user_node_admin.go:48-49`).
**There is no un-revoke** ([revocation](../operator/nodes.md#revocation)).

If the revoke answers `checkpoint_holds_remain (N checkpoint holds, M MiB)`,
the node is **not** revoked: a checkpoint hold survived §3.3. Go back and settle
it while the node still delivers receipts. Do not pass
`--accept-checkpoint-hold-leak` in this procedure: the node is alive, so the
leak is avoidable ([checkpoint holds block the revoke](../operator/nodes.md#checkpoint-holds-block-the-revoke)).

**Check on the host:** the journal shows `node revoked by control plane; stopping`,
`DATA/service-agent/revoked.json` exists, and `NRestarts=0`. Do not use
`ExecMainStatus=77` as evidence
([what the agent does](../operator/nodes.md#what-the-node-agent-does-after-revocation)).
`ShapeboxFleetNodeRevoked` fires, and `ShapeboxNodeAgentDown` fires
until you remove the node's scrape target
([alert](alerts.md#shapeboxfleetnoderevoked)). Both are expected.

## 4. The switch

Precondition: every node has passed [§3.4](#34-revoke), or you have
recorded, for each one that has not, that you accept what happens to it below.

1. Load the prepared configuration and restart the control plane:

   ```sh
   cp -p CONFIG.ops36 CONFIG
   systemctl restart shapebox-control-plane.service
   journalctl -u shapebox-control-plane.service -n 50
   ```

   A refused verify-only CA stops startup. A field-level problem (two entries,
   or the same file as `node_ca_cert_file`) prints only
   `control plane failed: invalid configuration`, with no detail
   (`internal/config/config.go:233-245`, `cmd/control-plane/main.go:69-71`).
   A certificate-level problem prints `control plane failed: invalid
   verify-only node CA certificate` (`cmd/control-plane/node_ca_trust.go:19`).
   The drill saw the first message for both of its field-level cases. A restored installation that fails
   its key check stops with `restored installation keys are missing, …`
   (`cmd/control-plane/main.go:491-492`). In either case, put
   `CONFIG.pre-ops36` back and restart ([§8](#8-abort-and-rollback-points-what-is-irreversible)).

2. **Check the switch:**
   - `shapebox_authority_key_info{authority="node_ca"}` carries the new
     CA's 12-character PEM hash prefix.
   - `shapebox_node_ca_remaining_seconds` is about the new CA's lifetime
     (three years by default), and
     `shapebox_node_ca_can_issue_node_certificate` is `1`. The CA alerts
     clear, because they read the CA the control plane loaded.
   - The startup log has no `Warning: node CA` line.

3. **The window for a node that is still enrolled.** The control plane now
   issues under the new CA only. A node still on the old CA authenticates with
   its current certificate until its next rotation, which is due 15 minutes
   before that certificate expires (`internal/nodeclient/rotation.go:285`).
   That rotation returns the new CA, which the node refuses with
   `issuer pin mismatch` (`internal/nodeclient/rotation.go:110-113`). The
   rotation has already put the old certificate into its five-minute overlap
   (`internal/enrollment/rotation.go:197`), so the node drops off about five
   minutes later. Each such node works for between about 5 and about 50
   minutes after the switch, depending on its certificate's age. That is a
   margin for work already in flight. Do not plan work in it. A node that
   drops off before its teardown leaves its holds stranded
   ([ShapeboxRevokedNodeHoldsCharged](alerts.md#shapeboxrevokednodeholdscharged)).
   Do not run `node-agent rotate` on such a node: it starts that end at once.

   Observed in the container drill: the forced rotation printed
   `node agent failed: issuer pin mismatch`. The old certificate's
   `overlap_until` was the rotation time plus 5 minutes, and the node kept
   authenticating until then. After it, the node's requests failed with only
   `node agent failed: control-plane request failed`. The node's journal names
   neither the CA nor mutual TLS, so watch the §4 query and the control plane,
   not the node, for this end. A revocation sent **inside** the overlap reached
   the node (`node revoked by control plane`, `revoked.json` written). One sent
   **after** the overlap also reached it, as long as the old CA stayed
   verify-only: the control plane still matched the retired certificate to the
   revoked node and answered with the typed revocation. Teardown commands do
   not reach a node after its overlap, so this does not help with stranded
   holds.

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

   **A node that refused its rotation still has a new-CA certificate in the
   database.** The control plane stores the certificate it issued before the
   node refuses its `ca_pem`. In the drill, that row stayed `active` under the
   new CA until its own expiry, an hour later, while the node held only the old
   certificate. So this query, `node-ca-rotation status` and its `by_issuer`
   counts show such a node as moved to the new CA when it has in fact dropped
   off. Before you trust them, check each listed node's `last_heartbeat` in
   `shapebox user nodes`.

4. **Back up after the switch (B1).** The key custodian exports a new key
   bundle. It now wraps the new CA key and the unchanged execution key
   (`control-plane-recovery export-keys --config CONFIG --wrapping-key WRAP --output NEW_BUNDLE`,
   [disaster recovery](disaster-recovery.md)). Then take a backup and check
   the bundle against it:

   ```sh
   systemctl start shapebox-control-plane-backup.service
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
systemctl stop shapebox-node.service shapebox-helper.service
systemctl disable shapebox-node.service shapebox-helper.service   # if the plan enabled them
```

With managed IPv4 forwarding, roll it back while the services are inactive and
**on the same boot** as the install
([managed forwarding](../operator/uninstall.md#managed-ipv4-forwarding)):

```sh
shapebox node network-recover --config /etc/shapebox-services/network.json
# {"status":"rolled_back","scope":"owned_same_boot_forwarding"}
systemctl stop shapebox-network.service
systemctl is-active shapebox-network.service    # must print: inactive
```

`network-recover` takes only `--config` (`cmd/shapebox/services.go:28-35`). After a
reboot, the rollback is outside its contract. Stop and escalate. This page does
not cover that case.

Stop the network unit **after** the rollback and before you archive it. It is a
`Type=oneshot` unit with `RemainAfterExit=yes` and no `ExecStop`
(`internal/serviceinstall/forwarding.go:111`), so it stays `active (exited)`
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
mv /etc/systemd/system/shapebox-node.service /etc/systemd/system/shapebox-helper.service /root/ops36-$OLD/
mv /etc/systemd/system/shapebox-network.service /root/ops36-$OLD/    # managed forwarding only
mv /etc/shapebox-services /root/ops36-$OLD/etc-shapebox-services
mv /opt/shapebox-services /root/ops36-$OLD/opt-shapebox-services
mv DATA/service-install DATA/service-agent DATA/ops36-$OLD/
mv DATA/service-network DATA/ops36-$OLD/                                 # managed forwarding only
rmdir /var/lib/shapebox-node        # the empty bind target; rmdir refuses if it is not empty
systemctl daemon-reload
```

Move the **whole** `DATA/service-agent`. A kept `revoked.json` stops the new
agent (`revocation marker names node …`,
[re-using a revoked host](../operator/nodes.md#re-using-a-revoked-host)).
A kept `identity.json` stops it earlier, with `node state trust mismatch`,
because the identity binds the old CA file's hash
(`internal/nodeclient/client.go:468-471`). The container drill saw both
refusals before it moved the directory.
`DATA/service-install` must go too: while it exists, apply replays the old
plan instead of installing (`internal/serviceinstall/apply.go:151-152`).
`/run/shapebox-helper` must be absent after the helper stopped. If it is
still there, inspect it before you go on. The archive holds the revoked
node's private key. Destroy it by your custody rules once [§5.4](#54-verify-the-host)
has passed. **Check:** `systemctl show -p LoadState,ActiveState` for
`shapebox-node.service`, `shapebox-helper.service` and, with managed
forwarding, `shapebox-network.service` prints `LoadState=not-found` and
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
  workspace to a node ID. For fleet installs, the fresh install
  [preflight](../../internal/serviceinstall/upgrade_preflight.go)
  checks drain, profile binding and retained top-level fleet routes.
  Keep runtime UID and GID allocations compatible with those routes.
- The helper opens the workspace without a node ID
  (`internal/hostruntime/fleet.go:82-194`). It binds the workspace to the
  exact smoke profile in `runtime-base-profile.json` for explicit shapes.
  **Re-install with the same smoke profile.** The helper repeats the
  [binding check](../../internal/hostruntime/workspace_profile.go)
  at startup. A different profile requires a separately reviewed
  workspace transition outside this procedure. Preserve all prior records.
- The node ID check is per request, against the new runtime trust's `node_id`
  (for example `internal/localhelper/publication_restore_server.go:34`). The
  old identity's terminal records are keyed by operation IDs that only the old
  node's commands name, so no command to the new node selects them.
- They still count toward the fleet directory's bound of 2,048 entries, above
  which the helper refuses to open the fleet with `smoke recovery required`
  (`internal/hostruntime/fleet_journal.go:124-134`, `internal/hostruntime/journal.go:17`).

### 5.2 New ticket, new inputs with the new `ca.pem`

```sh
shapebox user enrollment-ticket --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --pool POOL --request NAME --ttl-seconds 600 --output /ABSOLUTE/PRIVATE/node.ticket
```

The output carries `reserved_node_id` ([enrollment](../operator/nodes.md#enrollment);
flags at `cmd/shapebox/user_onboarding.go:36-38`). Then, in the host's installer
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
shapebox node service-plan --config /etc/shapebox-input/services.json --output /etc/shapebox-input/service-plan-ops36.json
jq -r .node_ca.sha256 /etc/shapebox-input/service-plan-ops36.json   # must equal: sha256sum NEW_DIR/ca.pem
shapebox node service-apply --plan /etc/shapebox-input/service-plan-ops36.json
```

`service-plan` takes `--config` and a new `--output`, and `service-apply`
takes only `--plan` (`cmd/shapebox/services.go:37-62`). The plan pins the node CA
file by the SHA-256 of its bytes (`internal/serviceinstall/plan.go:75`,
`internal/installer/nodeinputs.go:92`). **Check that hash before you apply.** A
plan that still carries the old CA enrolls a node that pins the old CA. Its
enrollment fails with `node issuer pin mismatch`
(`internal/nodeclient/client.go:792-795`) after the ticket has been redeemed,
and then needs another revoke, teardown and ticket. In the container drill the
refused enrollment left the reserved node in the inventory, not revoked, with
one certificate under the new CA. A second `enroll` from the same state
directory failed the same way, and fixing only the configuration's CA file is
refused too (`node state trust mismatch`), because the state is bound to the
old pin. Revoke that node ID, then go through [§5.1](#51-tear-the-old-installation-down)
again.

Review the rest of the plan as for a first install
([service install](service-install.md)).

### 5.4 Verify the host

- `shapebox user nodes …` lists the new node ID with a current heartbeat. The old
  ID is `Revoked`.
- On the host, the node's pin is the new CA. `identity.json` also holds the
  node's private key, so print only this field:
  `jq -r .node_ca_sha256 DATA/service-agent/identity.json` must equal
  `sha256sum NEW_DIR/ca.pem` (`internal/nodeclient/client.go:96`, `:413`).
- On the control-plane database, the new node's certificates name the new CA:
  `SELECT encode(issuer_sha256,'hex'), status, not_after FROM node_certificates WHERE node_id = 'NEW_NODE_ID';`
  shows the new CA's DER hash.
- After at least one hour, the node has rotated under the new CA with no
  `issuer pin mismatch` in its journal, and
  `shapebox_nodes_certificate_min_remaining_seconds` is healthy.
- Qualification and the artifact policy are separate gates, as for any fresh
  node ([enrollment](../operator/nodes.md#enrollment) step 3). Settings keyed
  by node ID, such as the capacity spec (`node-capacity-set`) and the
  maintenance mode, belong to the old ID. Set them again for the new ID.
- Add the node's scrape target back ([alerts setup](alerts.md#setup)).

### 5.5 Restore evacuated machines

Once a qualified node with the original pinned artifacts and a publication
destination is Ready, restore each evacuated publication:

```sh
shapebox user publication-restore … --project P --publication PUB --request NAME
```

Admission picks a qualified target and creates a fresh machine
([managed restore](../publication-managed-restore.md)). Move the remote
collection of tombstones that a revoked node was assigned to, now that a
surviving node exists:

```sh
shapebox user publication-collection-reassign … --project P --publication PUB \
  --to-node NEW_NODE_ID --source-disposition source_revoked --request NAME
```

([collector lost](../operator/publications.md#collection-when-the-collector-node-is-lost);
flags at `cmd/shapebox/user.go:141-142`.)

## 6. After the last host

1. The query in [§4](#4-the-switch) step 3 lists nothing, every
   non-revoked node's usable certificate names the new CA, **and** every
   non-revoked node has a current heartbeat. Without the heartbeat check, a
   node that refused its rotation and dropped off still looks moved
   ([§4](#4-the-switch) step 3). Revoke any such node; it needs
   [§5](#5-per-host-after-the-switch).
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
   shapebox user node-ca-rotation retire --origin ORIGIN --ca-file CA --state-dir PROFILE \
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
   comes back when that CA expires (three years after [§2.4](#24-create-the-new-ca)
   by default) unless the rotation
   (OPS-05 K2b and K3) has reached every node by then.

## 7. Restored installations

A control plane that `CONFIG` names a `recovery_receipt_file` for was created by
`control-plane-recovery restore`. Never remove that field
([backup and restore](../operator/backup-restore.md)). Read the receipt's
`mode`, `keys.node_ca_cert_sha256` and whether `source_keys` is present (a v2
receipt from a fenced restore, OPS-05 K1) (`internal/cprecovery/receipt.go:51-65`).

- **Takeover during overlap.** If `keys.node_ca_verify_cert_sha256` is
  present, preserve both recorded CA certificates. They may exchange
  roles. Neither can leave the trust set under that receipt.
- **Which date applies.** A fenced restore made a new CA on the target (K1):
  three years from the restore, or one year if the restore ran a release from
  before the K3 lifetime change. A takeover kept the source's CA, and with it the source's date. Check
  with `openssl` either way.
- **The receipt's CA must stay loaded.** With a verify-only CA configured, the
  receipt's CA must be exactly one of the two loaded CAs, and startup refuses
  otherwise (`internal/cprecovery/receipt_ca_set.go:25-50`,
  `cmd/control-plane/main.go:491-492`). After the switch, the receipt's CA is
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
  `node_ca_spki_sha256`. Startup refuses it (`internal/cprecovery/receipt.go:314-322`,
  `internal/cprecovery/receipt_ca_set.go:42-47`). A CA made by `node-ca-init`
  has a fresh key.
- **The execution key does not change.** It must stay the receipt's
  (`internal/cprecovery/receipt.go:310`).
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
| After the switch | `cp -p CONFIG.pre-ops36 CONFIG` and restart, **only while the old CA still issues** | Every node enrolled under the new CA **fails at once**: `CONFIG.pre-ops36` does not trust the new CA, so mutual TLS refuses its certificate at its first request after the restart (the container drill: `node agent failed: control-plane request failed`, with no rotation involved). It then needs re-enrollment under the old CA. Going forward again (`CONFIG.ops36`) before such a node's certificate expires brought it back unchanged in the drill. Listing the new CA as verify-only in the rollback configuration would keep those nodes for the 5–50 minute window of [§4](#4-the-switch) step 3 instead; that variant has not been drilled. A restored installation's rollback configuration must still load the receipt's CA, which `CONFIG.pre-ops36` does |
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
  (`internal/config/config.go:143`; line 72 at `3cadf7d1`), so it refuses to start with that field.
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

The drill is lab work. Run it in its own lab window, under the lab gate and
run order, on hosts and an installation built for it. Never run it on a
production installation.

**Already covered by the container drill**
([report](../reports/ops36-node-ca-replacement-container-drill-2026-12-04.md)),
in one disposable container with no helper, runtime, units or VMs. Its nodes
never qualified, so they had no capacity specification and no machines:

- §1: the gauges and the startup warnings on a short-lived CA, the cliff at
  `NotAfter` − 1 h, enrollment refused after it, and a restart past it. Not
  the Prometheus alert path: that is `promtool`'s, in the repository's tests.
- §2.2: a cancelled ticket cannot enroll.
- §2.3 and §4 step 4: B0, B1 and B2 by a manual `control-plane-recovery backup`,
  the bundles, `verify-key-bundle`, and the manifest's CA. The old bundle is
  refused against B1. Not the scheduled backup service.
- §2.4: `node-ca-init`, the modes, and both hashes by `sha256sum` and `openssl`.
- §3 on empty nodes: the plan, `--confirm`, revocation, exit 77, the journal
  line and `revoked.json`. Drain and cordon were refused (`conflict`), because
  a node without a capacity specification has no mode to move from (§3.1).
- §4: the switch, the authority metric, the gauges, no warning line, the §4
  query, the window (a forced rotation, `issuer pin mismatch`, the five-minute
  overlap, revocation inside and after it, and the drop-off), the refused
  configurations, and the §9 switch without a verify-only CA (the old-CA node
  failed at once).
- §5.1–§5.4 for the node identity: the kept `identity.json` and the kept
  `revoked.json` refusals, the new pin, `issuer_sha256`, a rotation under the
  new CA, the inventory, and the negative run with the old CA.
- §6: the query empty, `retire` refused while loaded (`ca_still_loaded`), then
  done and repeated, and both configurations that load the old CA refused
  after it.
- §7: a fenced restore of B2, startup with the receipt's CA verify-only, and
  both refusals.
- §8: a rollback before and after a new-CA node enrolled.

**Still needed from the lab window** (the items below that the list above
does not cover): the installed control plane and its unit and scheduled
backup; real Ready nodes with a capacity specification, so drain and cordon
move; every machine-level step of §3.2 and §5.5 (evacuation, publication,
restore, tombstone reassignment, holds); §5.1's unit, forwarding and archive
steps; §5.3's `service-plan` and `service-apply`; §5.4's qualification and a
rotation by the running agent one hour later; the helper's workspace and its
old records; the window measured with the running agent's own rotation
instead of a forced one; and the time per node and for the whole window.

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
      `shapebox_storage_holds_revoked_node_disk_mib` stays 0.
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
      on the same boot, `shapebox-network.service` inactive before the
      archive, the archive listing, and the units not found. After the new
      helper starts, `shapebox-network.service` is `active (exited)` from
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
