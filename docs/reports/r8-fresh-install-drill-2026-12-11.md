# R8 fresh install drill, second run (11 December 2026)

The [rename plan](../design/rename-shapebox.md) (§6 row R8) asks for one real fresh install and
teardown on a lab host. The [first drill](r8-fresh-install-drill-2026-12-10.md) failed on three
product bugs (P1-P3). This is the second drill. It ran the
[runbook](../runbooks/r8-fresh-install-drill.md) as merged in #1041, on a release that contains
the fixes (#1034, #1037, #1038, #1040).

## Verdict

**PASS. Every runbook step gave its expected result on the product as shipped, once step 1's
release paths were made absolute (RB12). There were no
operator drop-ins and no hand repairs, and there is no old-name finding.** Two caveats:

- **The enrolled-node teardown in the runbook order ends at `inventory_request_required`.** The
  runbook expects this. The coordinator asked for it to be recorded as a **product finding**
  ([P4](#p4-an-enrolled-node-that-ever-ran-a-machine-cannot-be-torn-down-or-reinstalled)): no
  product command builds the inventory request. So an enrolled node that has run a machine cannot
  be torn down by the tool, and a reinstall on that host is refused.
- To exercise apply, verify, the anchors and the receipt on an **enrolled** node, the coordinator
  approved a short extra pass on a second fresh VM: pass E, an enrolled minimal install with no
  machine. It passed. One deviation: the cordon was refused (`conflict`, the node had no capacity
  row; [D6](#doc-and-runbook-findings)), and the scripted pass went on to the teardown without
  stopping. The teardown result stands; the missing cordon is recorded, not hidden.

All three fixes of the first drill's product findings work on a real host:

| First drill finding | This drill |
|---|---|
| P1: node agent cannot start under its unit (`openat2` `ENOSYS`) | **Fixed.** `service-apply` succeeded with no drop-in on both VMs. The unit had `RestrictSUIDSGID=no` and `NRestarts=0`, and no drop-in directory existed. |
| P2: never-enrolled install with a qualification lane cannot be torn down | **Not exercised**: no install failed, so the never-enrolled teardown path was not needed (see [not exercised](#not-exercised)). |
| P3: `teardown-plan` refuses `host_changed` after a reboot | **Fixed.** After the reboot of step 8 (new boot ID), the plan was made and was not refused. The mount ID happened to stay `48` across this reboot, so the drill shows the boot-ID path, not a changed mount ID. |

## What was tested

- **Commit under test:** `3729716753414154b9781b45585d2c6e38692e15` (`codex/network-retention-integration`;
  merge of #1038). In the build clone it has these merge commits as ancestors: #1034 `0669a1ae`,
  #1037 `b743de7b`, #1040 `8621f9c4`, #1038 `37297167`
  ([`release-build.sh`](evidence/r8-fresh-install-drill-2026-12-11/release-build.sh)).
- **Release:** `v0.0.0-drill.1`, format 4, product `shapebox`. It was built with `cmd/release-build`
  in a `golang:1.27.3` container on the lab host, from a clean clone of the public repository at
  that commit. It was signed with a disposable Ed25519 test key that has since been deleted. Key ID
  `e9cf9ec22ea00e259d85d565f5e75aaa1e54a5d0167466dadcbca7456f9d5ee4`, archive SHA-256
  `cb60bcc5917095c1e8398e35007ef7449dbaeb32eed981f22c29a4db48c11c48`.

  | Binary | SHA-256 |
  |---|---|
  | `bin/control-plane` | `73604ff668591e0aa3a28677b76b01e1c6d622338b8ad11d5fd772a1d250bc78` |
  | `bin/control-plane-recovery` | `0e4b91d5e71abf7e3aefd6f34b313702985b6e61cd2a2f2e5cd0aa1c8227fa47` |
  | `bin/guest-agent` | `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff` |
  | `bin/node-agent` | `620cbacc587757f28566de78da21b521023fa2c5b0fa5957bc3a9dd55ed6d5ef` |
  | `bin/shapebox` | `33a9158ec7c862567062d28cce2aea271da35e922430f09edf9111ca1b5f8ca9` |

- **Runbook:** `docs/runbooks/r8-fresh-install-drill.md` at the commit under test. Deviations are
  listed under [doc and runbook findings](#doc-and-runbook-findings) and are fixed in this PR.

## The VMs

| | `shapebox-drill-02` (main drill) | `shapebox-drill-03` (pass E) |
|---|---|---|
| Created by | [`provision.sh`](evidence/r8-fresh-install-drill-2026-12-11/provision.sh) | [`provision-drill-03.sh`](evidence/r8-fresh-install-drill-2026-12-11/provision-drill-03.sh) (same, other name) |
| OS | Ubuntu 24.04.5, kernel `6.8.0-155-generic` after updates, systemd `255.4-1ubuntu8.19` | same |
| Size | 8 vCPU `host-passthrough`, 12 GiB, 40 GiB qcow2 OS disk, separate 40 GiB raw data disk | same |
| Data disk | XFS `reflink=1`, mounted `prjquota` at `/var/lib/shapebox`, `root:root 0700`, reflink copy checked | same |
| Hostname | `shapebox-drill-02` (neutral; the runbook allows any neutral name) | `shapebox-drill-03` |

Each VM got updates, PostgreSQL 16.16 and the drill tools, then had unattended upgrades disabled
and was rebooted before step 2. `reboot-required` was absent before steps 2, 5 and 8. Nothing else
on the lab host was used or changed.

### Inputs that are not part of the release

| Input | Source | Location |
|---|---|---|
| Firecracker and jailer 1.16.0 | upstream release archive, SHA-256 `bd04e269…2e92d6`, file digests checked against the pins | `/var/lib/shapebox/drill-inputs/firecracker`, `jailer` |
| Guest kernel `vmlinux-6.1.155` | `scripts/lab/artifacts.json`, digest `e20e46d0…3d4f2` | `/var/lib/shapebox/drill-inputs/vmlinux` |
| Guest root and data images | built on the VM from the release's `bin/guest-agent` with the first drill's [`guest-image-build.sh`](evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh). The build tree was in a private tmpfs, so it never touched a host disk ([script](evidence/r8-fresh-install-drill-2026-12-11/scripts/s-inputs-build.sh)) | `/var/lib/shapebox/drill-inputs/linux-root.ext4` (`081867b3…c0c725`), `linux-data.ext4` (`93016547…ef17`) |
| Runtime shape | 1 vCPU, 512 MiB, the M5 minimal shape, digest `0881026e…c44c1` | |

The root and data images are on the data filesystem because the helper reflinks them into each
jail (`internal/hostruntime/runner_linux.go`). The runbook did not say so; that is now added (RB14).

## Results per step

Full outputs are in [`evidence/r8-fresh-install-drill-2026-12-11/`](evidence/r8-fresh-install-drill-2026-12-11/):
`drill02-*.log` for the main drill, `drill03-*.log` for pass E, and `scripts/` for the exact
command files that produced them.

| Step | Result | Notes |
|---|---|---|
| 1. Release | **pass**, 1 runbook finding | The relative paths as written were refused; absolute paths pass (RB12) |
| 2. Clean-host baseline | **pass** | Only `var-lib-shapebox.mount` and `/var/lib/shapebox`; sweep 0 |
| 3. Control plane | **pass** | `Shapebox control plane is serving`; 238 `shapebox_` metrics, 0 old |
| 4. Scheduled backup | **pass** | `success: true`; the hook saw exactly the four `SHAPEBOX_BACKUP_*` names |
| 5. Node install and qualification | **pass** | Apply succeeded with no drop-in; Ready with smoke and policy 10 s after the policy |
| 6. Workload | **pass** | Machine created and running; veth alias, locks, namespace and cgroup as expected |
| 7. Running sweep, stop, delete | **pass** | Sweep 0; stop watched to `succeeded`, then delete to `succeeded`; host objects gone |
| 8. Node reboot | **pass** | All four units active with no manual start; node Ready; sweep 0 |
| 9. Diagnostics and console tail | **pass** | Both formats `shapebox-diagnostics/v1`; the console has only the R9 guest names |
| 10. Teardown | **pass as designed**, 1 runbook finding, 1 product finding | Plan `planned_not_applicable`, `decision_record`, `inventory_request_required`. The object is the workspace itself (RB13). Apply cannot run (P4) |
| 11. Sweep after teardown | **pass** | Sweep 0; no anchors (step 10 ended at the plan) |
| 12. Compose surface | **not run** | Outside the Linux window; unchanged since the first drill's pass |
| 13. Record and cleanup | **pass** | Both VMs and all drill artefacts deleted; free space 145 GiB before and after |
| Pass E: enrolled teardown | **pass**, 1 doc finding | Plan `planned`, applicable; check, apply and verify passed; anchors and receipt correct. The cordon answered `conflict` (D6) |

### 1. Release

```text
$ python3 verify-bootstrap-v4.py … --manifest shapebox-…manifest.json …   (relative, as the runbook wrote)
Release bootstrap verification failed; no artifact executed.          rc=1
$ ./shapebox-….shapebox release verify …   (relative)  → release verify failed: invalid release artifact
$ (the same three commands with absolute paths)
{"companion": "/root/release-in/shapebox-v0.0.0-drill.1-linux-amd64.shapebox", "executed": false, "format": 4, "sha256": "33a9158e…8ca9", "verified": true, …}
release verify → "operation":"verify","format":4,"product":"shapebox","source_commit":"3729716753414154b9781b45585d2c6e38692e15"   rc=0
release extract → "operation":"extract"   rc=0
$ grep -o '"share/[^"]*"' …manifest.json | sort
"share/systemd/shapebox-control-plane-backup.service"
"share/systemd/shapebox-control-plane-backup.timer"
"share/systemd/shapebox-control-plane.service"
"share/sysusers.d/shapebox-control-plane.conf"
old-name count in manifest: 0;  find in tree: (nothing);  grep share/LICENSE/NOTICE: (nothing)
```

Both verifiers require absolute input paths (`read_input` in `verify-bootstrap-v4.py`,
`openAbsolute` in `internal/release/files.go`). [Signed release archives](../signed-release-archives.md)
documents this. The runbook's `cd` plus relative names was wrong (RB12).

### 2. Clean-host baseline

```text
$ hostname                                        → shapebox-drill-02
$ systemctl list-unit-files … | grep …            → var-lib-shapebox.mount  generated  -
$ getent passwd / group | grep …                  → (nothing)
$ ls -d /etc/*shapebox* … /run/*shapebox*         → /var/lib/shapebox
$ sweep baseline                                  → every count 0, find errors 0, mounts 4
```

### 3. Control plane

```text
$ systemd-sysusers /root/release/share/sysusers.d/shapebox-control-plane.conf
Creating group 'shapebox-cp' with GID 61003.
Creating user 'shapebox-cp' (Shapebox control plane) with UID 61003 and GID 61003.
$ getent passwd shapebox-cp           → shapebox-cp:x:61003:61003:Shapebox control plane:/nonexistent:/usr/sbin/nologin
roles shapebox_cp, shapebox_owner; database shapebox owned by shapebox_owner (role split as in audit.md)
$ shapebox node-ca-init … (as shapebox-cp)        → subject=CN = Shapebox node CA
$ shapebox db migrate --config /etc/shapebox/control-plane.json
{"migrated_version":98,"runtime_role":"shapebox_cp","security_floor":0,"security_floor_raised":false}
$ systemd-analyze verify …                        → rc=0
$ systemctl show -p Description -p User -p ActiveState …
Description=Shapebox control plane  User=shapebox-cp  ActiveState=active  NRestarts=0
journal: Shapebox control plane is serving
$ curl …/metrics | grep -c '^shapebox_'           → 238
$ curl …/metrics | grep -ciE 'agents[-_ ]?cloud'  → 0
$ shapebox bootstrap … (as shapebox-cp)           → Bootstrap issued
POST /v1/bootstrap from the VM (no browser)       → 200, admin, platform admin; CLI login through the same origin
```

The administrator was created with one `POST /v1/bootstrap` from the VM, the same call the setup
form makes; there is no browser on the VM. The redeemed token file was then removed.

### 4. Scheduled backup

```text
$ systemctl start shapebox-control-plane-backup.service     → rc=0
status.json: {"format": "agents-cloud-control-plane-backup-status-v1", "success": true, "encrypted": true,
              "offsite": {"configured": true, "result": "succeeded", …}}
$ ls /var/lib/shapebox-backup-metrics/              → offsite-env-names.txt  shapebox_backup.prom
offsite env names: LANG LC_ALL PATH PWD SHAPEBOX_BACKUP_ENTRY SHAPEBOX_BACKUP_NAME SHAPEBOX_BACKUP_RECORD SHAPEBOX_BACKUP_SEALED
$ grep -rIihE 'agents[-_ ]?cloud' /var/lib/shapebox-backup /var/lib/shapebox-backup-metrics | old_names   → (nothing)
raw strings: agents-cloud-control-plane-backup-status-v1 (1), agents-cloud-control-plane-backup-verification-v1 (1)   (frozen)
```

### 5. Node install and qualification

The full configuration: `enable_service: true`, `auto_qualification: true`, a restricted-network
smoke profile, runtime trust, explicit capacity and qualification reserve, a resource policy and
managed IPv4 forwarding ([`s05a-prepare.sh`](evidence/r8-fresh-install-drill-2026-12-11/scripts/s05a-prepare.sh)).

```text
$ getent passwd shapebox                                    → shapebox:x:61002:61002::/nonexistent:/usr/sbin/nologin
$ findmnt …                                                 → /dev/vdb xfs /var/lib/shapebox
observers: nft monitor tables and bpftrace both running; nft-exec.log starts "Attaching 1 probe..."
$ shapebox node install --preflight …                       → PreflightPassed
$ shapebox node service-plan … --output /root/service-plan.json   → rc=0, plan_sha256 614a0b09…2254
$ grep -ciE 'agents[-_ ]?cloud' /root/service-plan.json     → 0
$ python3 … boot_id, filesystem_uuid                        → True True
$ shapebox node service-apply --plan /root/service-plan.json
{"status": "SplitServicesRunning", …, "node": {"active_state": "active", "drop_in_paths": "", "unit_file_state": "enabled"},
 "helper": {"active_state": "active", …}, "replayed": false}                       rc=0
$ systemctl show … (three units)       → all active; network static, helper and node enabled; "Shapebox …" descriptions
ControlGroup=/system.slice/shapebox-helper.service   (persistent smoke supervisor)
srw-rw---- root shapebox /run/shapebox-helper/helper.sock
/run/credentials/shapebox-node.service/: node-ca.pem node.json server-ca.pem ticket
drwx------ root root /var/lib/shapebox-node (empty)
User=61002  RestrictSUIDSGID=no  NRestarts=0  BindPaths=/var/lib/shapebox/service-agent:/var/lib/shapebox-node:rbind
ps → shapebox shapebox
/etc/systemd/system/shapebox-node.service.d → No such file or directory
journal "function not implemented" count → 0
$ shapebox user nodes …                → 4de2da15… lab Validating
$ shapebox user artifact-policy-register … --request drill-policy-v1 --spec-stdin   → rc=0
09:58:14 Validating False False
09:58:24 Ready True True
$ old_names < nft-monitor-host.log ; old_names < nft-exec.log   → (nothing)
$ grep -c shapebox_probe nft-exec.log  → 17
```

The rendered node unit carries the INS-42 comment in place of `RestrictSUIDSGID=` and sets
`NoExecPaths=`/`ExecPaths=` as `service-install.md` describes. Through step 7 the host-namespace
monitor saw only `add/delete table inet acpn_<id>` and `add table inet acpn_<id>`. The execve trace
saw `nft -j list table inet shapebox_probe` (32 times by step 7) and `nft delete table inet
shapebox_probe` (twice), never an old-named table.

### 6. Workload

```text
$ shapebox user node-capacity-set … / project-quota-set …           → {"applied":true} twice
$ shapebox user template-register … --request drill-template-v1     → template drill-linux-minimal, restricted_ipv4_egress
$ shapebox user create … --request first-machine                    → desired running, op 6d287336…
$ shapebox user watch … --operation <create op>                     → "Status": "succeeded"
$ shapebox user machines …                                          → desired running, observed running, generation 1
$ ip -d link show | grep -B4 'alias shapebox:'
6: acpo6d287336b9@if5: … link-netns ac-persistent-6d287336…   alias shapebox:6d287336…
$ ls -l /run/shapebox-helper-network.lock /run/shapebox-fleet-identity.lock   → both root:shapebox 0600
$ ip netns list                                                     → ac-persistent-6d287336… (id: 0)
$ find …/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d   → one runtime cgroup
firecracker: uid 200000, cgroup /system.slice/shapebox-helper.service/persistent/<op>
```

### 7. Sweep with the machine running, stop and delete

```text
$ sweep running                         → every count 0 (journal unfiltered 1: the backup status line, frozen tag)
$ grep -rIiHE … /etc/systemd/system … /etc/shapebox-input | old_names   → (nothing)
$ systemctl cat (six units) | grep -iE 'agents[-_ ]?cloud'               → (nothing)
$ find /var/lib/shapebox … -exec grep -IilE 'agents[-_ ]?cloud' {} +     → (nothing)
inside the namespace: lo, tap0, acpi6d287336b9; tables inet acpn_6d287336b98a, arp acpn_6d287336b98a
observers stopped; old_names on both logs → (nothing)
$ shapebox user stop …            → {"replayed", "stop"}; stop.operation_id fb0272d9…
$ shapebox user watch … stop op   → "Status": "succeeded"      (watched before the delete was requested)
$ shapebox user delete …          → {"deletion", "replayed"}; deletion.operation_id b8a759a2…
$ shapebox user watch … delete op → "Status": "succeeded"
$ shapebox user machines …        → desired deleted, observed deleted
$ ip netns list ; grep -c 'alias shapebox:' ; find …/persistent …   → (nothing), 0, (nothing)
```

### 8. Node reboot

```text
before: boot 2b0fe33b-…, findmnt -no ID,UUID → 48 b4f81450-2baf-4969-94f8-775752f5dae7
$ systemctl reboot     # checks 20 s after boot, no manual start:
control plane, network, helper, node → ActiveState=active ×4
helper cgroup: persistent smoke supervisor; helper.sock root:shapebox; credentials node-ca.pem node.json server-ca.pem ticket
/run: shapebox-fleet-identity.lock shapebox-helper shapebox-helper-network.lock
$ shapebox user nodes …        → Ready, smoke True, policy True (last_heartbeat 10:00:33 after the boot, seen by the step 9 query)
$ sweep rebooted               → every count 0
$ findmnt -no ID,UUID          → 48 b4f81450-2baf-4969-94f8-775752f5dae7
install plan snapshot          → 48 b4f81450-2baf-4969-94f8-775752f5dae7
new boot: dea3d609-…
```

The UUIDs are equal. This time the mount ID did not change. The first drill saw it change from
`59` to `48`.

### 9. Diagnostics and the console tail

```text
$ shapebox diagnostics --config /etc/shapebox/control-plane.json             → rc=0, "format": "shapebox-diagnostics/v1"; old_names (nothing)
$ /opt/shapebox-services/releases/*/node-agent diagnostics --config /etc/shapebox-services/node.json
                                                                              → rc=0, "format": "shapebox-diagnostics/v1"; old_names (nothing)
$ find /var/lib/shapebox-helper/console -type f   → <owner>/<runtime>.log and .log.1
$ find /var/lib/shapebox-helper -xdev -iname '*agents[-_]cloud*'             → (nothing)
$ cat …/console/*/*.log* | old_names                                          → (nothing)
raw guest-side strings in the console: "<agents-cloud-linux" (1), "agents-cloud-linux login" (1), "agents-cloud-linux ttyS0" (1),
  "Agents Cloud Linux guest control" (3), "Agents Cloud guest file streaming" (2)              (R9, frozen table)
```

Both diagnostics files were read before this report was written. They redact paths, URLs and IDs
(`[redacted]`).

### 10. Teardown (enrolled node that ran a machine)

```text
$ NODE_ID=… (one node)                                 → 4de2da158e39e0d3ee324690521cd6fa
$ shapebox user node-maintenance-set … --from active --to cordoned
{"node_id":"4de2da15…","mode":"cordoned","sequence":2,…,"replayed":false}
$ systemctl stop shapebox-node.service shapebox-helper.service   → inactive, inactive
$ shapebox node teardown-plan --install-plan /root/service-plan.json --output /root/teardown-plan-0.json
{"status": "planned_not_applicable", "applicable": false, "shape": "complete", "enrollment": "enrolled",
 "objects": 44, "actions": 20, "unattributed": 1, "cp_binding": "unbound", …}
shapebox-node-teardown-plan shapebox-drill-02 <machine_id_hash> 614a0b09…2254 enrolled 4de2da158e39e0d3ee324690521cd6fa
$ (decision record, kind shapebox-node-teardown-decision, root 0600)
$ shapebox node teardown-plan … --decision /root/teardown-decision.json --output /root/teardown-plan.json
{"status": "planned_not_applicable", "plan_sha256": "7903a045…f426", "applicable": false, "shape": "complete",
 "enrollment": "enrolled", "objects": 44, "actions": 20, "unattributed": 1, "cp_binding": "decision_record", …}
shapebox-node-teardown-plan False decision_record
/var/lib/shapebox/workspace inventory_request_required
retained: ['account:shapebox:61002']
```

**After the reboot the plan was made, not refused: P3 is fixed.** The result is the designed one,
except for the path. The unattributed object is the workspace itself, not owner paths under
`fleet/` (RB13). The workspace held `fleet/<owner>/persistent-deletions` among others. It was
listed by name only, and nothing in it was changed.

Two extra read-only checks, beyond the runbook:

```text
$ shapebox node teardown-apply --check --plan /root/teardown-plan.json --plan-sha256 7903a045…f426 --confirm shapebox-drill-02 …
{"status": "refused", "reason": "plan_not_applicable", "cp": "cp_unverified", "use": "lab_drill", …}      rc=1
$ shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan-reinstall.json   → rc=0
$ shapebox node service-apply --plan /root/service-plan-reinstall.json
split service installation requires explicit recovery                                                     rc=1
$ shapebox node service-apply --plan /root/service-plan.json        (replay of the original plan, units stopped)
service not verified active under owned unit                                                              rc=1
```

Neither apply changed the host. The units stayed inactive and no teardown journal or anchor
appeared. The control plane was then stopped and disabled as the runbook says.

### 11. Sweep after the teardown

```text
$ sweep torn-down              → every count 0 (network unit still active; helper and node inactive; control plane disabled)
anchors: 0  (step 10 ended at the plan, as the runbook says)
left on the host, all under new names: /etc/shapebox, /etc/shapebox-input, /etc/shapebox-services, the six units and the
control-plane drop-in, /opt/shapebox, /opt/shapebox-input, /opt/shapebox-services, the two /run locks, /var/lib/shapebox
(drill-inputs, service-agent, service-install, service-network, workspace), /var/lib/shapebox-backup, -backup-metrics,
-helper, -node; accounts shapebox (61002) and shapebox-cp (61003); roles shapebox_backup_verify, shapebox_cp, shapebox_owner
```

### Pass E: teardown of an enrolled node (approved extra pass, `shapebox-drill-03`)

The minimal configuration of `service-install.md`: the installer block with `enable_service: true`
and `helper_preflight_file`. There was no smoke profile, no runtime and no forwarding, and no
machine. Steps 1-3 were repeated on the new VM; step 4 was skipped.

```text
$ sweep baseline                         → every count 0
$ shapebox node service-plan …           → rc=0, old-name count 0, True True, plan_sha256 2459b892…2119
$ shapebox node service-apply …          → SplitServicesRunning; node active, no drop-ins; helper active; replayed False   rc=0
RestrictSUIDSGID=no, NRestarts=0 on both units; shapebox-network.service not-found; /var/lib/shapebox/workspace absent
$ shapebox user nodes …                  → 46646f6f… Validating, heartbeat 10:05:34   (enrolled)
$ sweep installed-e                      → every count 0
$ shapebox user node-maintenance-set … --from active --to cordoned
API request rejected: conflict                                                       rc=1   (D6; the script did not stop here)
$ systemctl stop shapebox-node.service shapebox-helper.service   → inactive, inactive
$ shapebox node teardown-plan … --output /root/teardown-plan-0.json
{"status": "planned", "applicable": true, "shape": "complete", "enrollment": "enrolled", "objects": 20, "actions": 15,
 "unattributed": 0, "cp_binding": "unbound", …}
$ shapebox node teardown-plan … --decision /root/teardown-decision.json --output /root/teardown-plan.json
{"status": "planned", "plan_sha256": "2b5d2c9e…b2e7", "applicable": true, "enrollment": "enrolled", "objects": 20,
 "actions": 15, "unattributed": 0, "cp_binding": "decision_record", …}
$ shapebox node teardown-apply --check …   → {"status": "checked", "cp": "cp_unverified", "use": "lab_drill", …}
$ shapebox node teardown-apply …           → {"status": "applied", "archived": 9, "steps": 15, "forwarding": "not_planned", …}
$ shapebox node teardown-verify --receipt /var/lib/shapebox/service-teardown/2b5d2c9e…/receipt.json
{"status": "verified", "checked": 16, "problems": []}
anchors (one per root, each .shapebox-node-teardown-2b5d2c9e…b2e7):
  /etc:              .owner.json 006-shapebox-services 007-shapebox-helper.service 008-shapebox-node.service 009-shapebox-helper.service 010-shapebox-node.service
  /opt:              .owner.json 011-shapebox-services
  /var/lib:          .owner.json 012-shapebox-node
  /var/lib/shapebox: .owner.json 013-service-agent 014-service-install
owner record: {"version":1,"kind":"shapebox-node-teardown-anchor","plan_sha256":"2b5d2c9e…","root":"/etc"}
receipt kind: shapebox-node-teardown-receipt  (steps unit_stop ×2, reset_failed ×2, verify_stopped, archive ×9, daemon_reload)
$ systemctl list-unit-files | grep -E 'shapebox-(node|helper|network)'   → (nothing)
$ ls -d /etc/shapebox-services /opt/shapebox-services /var/lib/shapebox-node /run/shapebox-helper   → all four absent
$ getent passwd shapebox     → retained
$ sweep torn-down-e          → every count 0; no archived object and no teardown file carries an old name
```

On an enrolled node the teardown tool archives the installation, writes the anchors and a
verifiable receipt under the new kinds, and leaves the account. The node record in the control
plane stays `Validating`: teardown does not touch the control plane (`cp_unverified`), and this
pass did not revoke it.

## Old-name sweeps

Every sweep is the runbook's `sweep` ([`lib.sh`](evidence/r8-fresh-install-drill-2026-12-11/lib.sh),
the runbook blocks verbatim). Counts are in [`sweeps.txt`](evidence/r8-fresh-install-drill-2026-12-11/sweeps.txt).
Every `mounts.txt` lists `/`, `/run`, `/sys/fs/cgroup` and `/var/lib/shapebox`.

| Sweep | VM | State | names | units | kernel objects | environment | journal (filtered) | netns objects | journal (unfiltered) | find errors |
|---|---|---|---|---|---|---|---|---|---|---|
| `baseline` | 02 | clean host | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `running` | 02 | one machine running | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `rebooted` | 02 | after the node reboot | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `torn-down` | 02 | plan only, node and helper stopped, control plane disabled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `baseline` | 03 | clean host | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `installed-e` | 03 | minimal install, enrolled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `torn-down-e` | 03 | after teardown apply and verify | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The one unfiltered journal line is the backup job's status line with the frozen tag
`agents-cloud-control-plane-backup-status-v1`.

### Classified residue

| String | Where | Class |
|---|---|---|
| `agents-cloud-control-plane-backup-status-v1`, `agents-cloud-control-plane-backup-verification-v1` | `status.json` and the backup record; one journal line | **frozen** (backup format tags) |
| `agents-cloud-linux`, `Agents Cloud Linux guest control`, `Agents Cloud guest file streaming` | guest console text under `/var/lib/shapebox-helper/console` | **guest side, R9** (frozen table) |
| `agents-cloud/<name>/vN` and the other hashed separators | inside the binaries only (not swept as content) | **frozen** |

Not seen: any `agents-cloud-*` document kind (teardown plan, decision, anchor and receipt, and the
diagnostics format are all `shapebox-*`), any old unit, path, account, lock, alias, nft table,
namespace, cgroup, variable or database name, and the lab cgroup root `agents-cloud-m0`. The
neutral `ac` prefix appears as the rename plan keeps it: `ac-persistent-<id>`, `acpo…`/`acpi…`,
`acpn_…` and the backup scratch database `ac_backup_verify_<hex>`.

**No name finding.**

## Findings

### Product findings

#### P4. An enrolled node that ever ran a machine cannot be torn down or reinstalled

Recorded as a product finding at the coordinator's request. The runbook calls the plan result
"by design".

- **Seen (step 10):** after a machine was created, stopped and deleted with the typed commands,
  the teardown plan of the enrolled node is `planned_not_applicable` with one unattributed object,
  `/var/lib/shapebox/workspace` → `inventory_request_required`. `teardown-apply --check` then
  refuses with `plan_not_applicable`. A fresh `service-plan` + `service-apply` on the same host is
  refused with `split service installation requires explicit recovery`. Exact outputs are in
  step 10 above and in [`drill02-step10d-reinstall-refused.log`](evidence/r8-fresh-install-drill-2026-12-11/drill02-step10d-reinstall-refused.log)
  (trimmed: it starts inside the plan output).
- **Code path:** `internal/nodeteardown/workspace_linux.go`. After the drain verifier passes,
  `workspaceFamilies` returns the fleet owners. With at least one owner (a completed delete keeps
  `fleet/<owner>/persistent-deletions`) and no `--inventory-request`, the planner calls
  `p.refuse(ws, ReasonInventoryRequired, "")`, which names the whole workspace. Without owners it
  accepts only `runtime-base-profile.json`, `fleet` and `persistent-network` at the top level. A
  `qualification` child is accepted only for `never_enrolled` (#1037). On an enrolled node with no
  owners such a child is refused with reason `inventory_request_required`, but that branch
  (`workspace_linux.go:94-104`) never reads `--inventory-request`: a node that qualified but never
  ran a machine stays not applicable even with a request, and the reason name is misleading. The reinstall refusal
  comes from `serviceinstall.Apply`: `DATA/service-install` exists with another plan digest
  ([install, replay](../operator/install.md#replay-and-interruption)).
- **The request:** [`docs/reboot-inventory-diagnostic.md`](../reboot-inventory-diagnostic.md) describes
  a `RecoveryInventoryRequest` (`NodeID`, `Root`, `FleetProfile`, `FleetLimits`, `OldGeneration`,
  `Owners`) that a controller must build by hand. The inputs come from read-only control-plane
  queries: machines, incarnations, accepted qualifications and checkpoints. `OldGeneration` must
  be the exact accepted qualification receipt's `host_generation`, and `Owners` comes from each
  machine's original operation, project and ID. `Root` is a captured descriptor tree. The page
  says it is for "the retained lab root" and that "No unsigned input should ever be reused as a
  retirement grant". **No product command builds or signs this request**, and the R8 runbook
  forbids writing one by hand.
- **Effect:** in practice, the teardown tool works only for an install that never enrolled, or
  for an enrolled node with no qualification lane and no fleet owner, such as pass E. Any real
  node, which qualifies and runs machines, can be neither archived by the tool nor reinstalled in
  place. The operator is left with the forbidden choice of cleaning by hand or rebuilding the
  host.
- **Not a rename defect.** The first drill never reached this point because of P3.

No other product finding. P1 and P3 are fixed as shown above. P2 was not exercised.

### Doc and runbook findings

| ID | Where | What was wrong | In this PR |
|---|---|---|---|
| RB12 | runbook step 1 | `cd` plus relative `--manifest/--signature/--companion/--archive` names. Both verifiers refuse relative paths (`noncanonical path` → `Release bootstrap verification failed`; `openAbsolute` → `invalid release artifact`) | commands rewritten with absolute paths |
| RB13 | runbook step 10 | expected "owner paths under `/var/lib/shapebox/workspace/fleet/`". The planner names `/var/lib/shapebox/workspace` itself | expected line corrected, with the code reason |
| RB14 | runbook inputs table | did not say where the root and data images must be. The helper reflinks them, so they must be on the data filesystem | note added |
| RB15 | runbook step 10 | did not say what happens to the install after `inventory_request_required`. A reinstall is refused (P4) | paragraph added |
| RB16 | runbook status and PR table | #1038 and #1040 still said "open"; the status said "not drilled" | updated |
| D6 | `docs/operator/nodes.md` (cordon), runbook step 10 | `node-maintenance-set --from active --to cordoned` answers `API request rejected: conflict` on a node with no capacity row. `SetNodeMaintenanceMode` returns `ErrConflict` when `node_capacities` has no row (`internal/machines/node_maintenance_mode.go`). That is any node never given `node-capacity-set`. The CLI does not say why | sentence added to both pages |

Every other command and expected output in the runbook matched. The hostname differs from the
runbook's example (`shapebox-drill-02`, `-03`), as the runbook allows. Small observations that
need no change:

- `shapebox user enrollment-ticket --output DIR/ticket` leaves a `.lock` file in `DIR`.
- `shapebox user watch` prints a stream of JSON documents, so read its last `Status`.
- `node service-plan` prints the full plan to standard output.

## Not exercised

- **P2's fix (#1037):** no install failed, so the runbook's never-enrolled teardown path did not run.
- **Teardown apply, verify, anchors and receipt on a node that qualified or ran a machine.** P4
  blocks them; they ran only on pass E's enrolled minimal install.
- **A teardown across a reboot with a different mount ID.** The mount ID stayed `48`; only the
  boot ID changed.
- **Step 12 (Compose):** not rerun. It is outside the Linux window, and the first drill passed it
  on `packaging/compose.yaml`, which no PR since has changed.
- **`service-apply` replay of a completed install after a reboot.** Not tried with the units
  running. The one replay attempt was made with the units stopped for teardown and correctly
  answered `service not verified active under owned unit`.
- **Revoking the node in the control plane after teardown,** and removing the control-plane
  database, accounts and files (`uninstall.md` keeps them).
- The runbook's own "does not cover" list: upgrade from a pre-rename install, R9 guest names, the
  privileged transition guard, Android, publications, checkpoints, a second node.

## Host state after the drill

- `shapebox-drill-02` and `shapebox-drill-03` were shut down and **deleted** with their disks,
  seed images, drill SSH keys and the storage pools libvirt had defined for their directories. The
  lab-host work directory, which held the source clone, release output, disposable signing key and
  known-hosts file, was removed. The build container was `--rm`. No domain, volume, pool, network or
  container of the drill is left. No labci run or labci network was used.
- Lab host free space on `/`: **145 GiB before** (09:49 UTC), 138 GiB with both VMs, **145 GiB
  after** (10:06 UTC).
- Linux time used: 09:49-10:06 UTC, about 17 minutes of the approved 4-hour window.
- lab01, lab02, the `agents-cloud-lab-1` VM, other projects' VMs and containers, and other agents'
  labci networks were not touched.

## Evidence

[`evidence/r8-fresh-install-drill-2026-12-11/`](evidence/r8-fresh-install-drill-2026-12-11/) holds:
the provision and build scripts, `lib.sh`, `sweeps.txt`, one log per step for each VM, and
`scripts/` with the exact command files. The machine-ID hash and the ticket ID are masked. The
logs hold no ticket, key, password, database URL, bootstrap token, MAC or lab address. Passwords
were generated on the VM and never printed.
