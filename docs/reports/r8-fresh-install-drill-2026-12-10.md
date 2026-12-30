# R8 fresh install drill (10 and 11 December 2026)

The [rename plan](../design/rename-shapebox.md) (§6 row R8, §7 "a missed on-host name splits the
install") asks for one real fresh install and teardown on a lab host. This is the record of that
drill.

## Verdict

**FAIL (blocked by a product bug), with a clean old-name result.**

- **Names: no finding.** Every sweep is empty: no file, directory, unit, account, cgroup,
  interface, namespace, nft table, lock, socket, environment variable or journal line on the host
  carried a pre-rename name. That holds on a clean host, with a failed install, after a teardown,
  with a machine running, after a reboot and in the final state. The only old names seen are the
  ones the task listed as expected: the five document kinds, the frozen backup format tags, and
  guest-side text in the console tail.
- **The install does not work as shipped at this commit.** The node agent cannot start under the
  unit the installer writes ([P1](#p1-the-node-agent-cannot-start-under-its-own-unit)). No node
  enrolls, so nothing after `service-apply` can run on the product as built. This is not a rename
  defect. It was in the base before R8.
- **Pass B** repeated the node steps with one operator drop-in that the coordinator approved. It
  is **not product state** and is reported separately. The drop-in sets what the fix in PR #1038
  sets. In pass B the node enrolled, qualified, ran
  one machine, survived a reboot and gave clean sweeps.
- Two more product findings concern the teardown tool
  ([P2](#p2-teardown-plan-refuses-an-install-whose-helper-has-started-with-a-qualification-reserve),
  [P3](#p3-teardown-plan-can-refuse-an-install-after-a-reboot)). The teardown path (plan, apply,
  verify, anchors, receipt) was proven once, on a failed install with the minimal configuration
  (pass A2).

| Pass | What ran | State | Result |
|---|---|---|---|
| Common | Release build and verify, clean baseline, control plane, scheduled backup | product | pass, 1 doc finding |
| A | Node install, full configuration | product | **FAIL**: node agent cannot start (P1); teardown refused (P2) |
| A2 | Node install, minimal configuration; teardown plan, apply, verify | product | install fails the same way (P1); **teardown passes** |
| B | Reinstall, full configuration, plus one drop-in; qualification, machine, sweeps, reboot, diagnostics | **operator drop-in, non-product state** | pass; final teardown plan refused (P3) |
| Compose | Development Compose bundle | product | pass |

## What was tested

- **Commit under test:** `1ca5ee0e842c122c6f8e4ec37a3606f59a84641c`
  (`codex/network-retention-integration` and `main` on 10 December; the merge of R8, PR #1033).
- **Release:** `v0.0.0-drill.1`, manifest format 4, product `shapebox`, built with
  `cmd/release-build` and Go 1.27.3 from a clean clone of the public repository at that commit, in
  a `golang:1.27.3` container on the lab host (not through labci). The signing key is a disposable
  Ed25519 test key made for this drill. Key ID
  `7fe444bb5f93f98a11f3a21066c7f8a257388c96e44b133bec89e67f12c321e0`, archive SHA-256
  `8251312d7b7bfd522f2346c96937dfc2c470570b83dd4fd9b7146870e7f8c917`.

  | Binary | SHA-256 |
  |---|---|
  | `bin/control-plane` | `597502625a5a716c0c45d678926d5030ef1a61bf608207c9ad5f10c0f9164235` |
  | `bin/control-plane-recovery` | `2a99405eefa9dbb1b348890907b7d5ada7c6847364fd6b55128676bde9b34a71` |
  | `bin/guest-agent` | `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff` |
  | `bin/node-agent` | `097be551e0a721fcd1290611d842c792e0617d7ad7d5d4d5f165255e67e25a9c` |
  | `bin/shapebox` | `2230eedf0b6dd3da65ab8e1da0dc55f8502172f2be460593c21318edf0bd95ec` |

- **Checklist:** the drill steps in PR #1033 and the corrected runbook
  `docs/runbooks/r8-fresh-install-drill.md` from PR #1034 (head `08f35920a`), with the reviewer's
  notes on it. Deviations are listed under [runbook findings](#runbook-findings-pr-1034).
- **Operator pages followed:** `docs/operator/install.md`, `nodes.md`, `uninstall.md`,
  `node-teardown-plan.md` and `node-teardown-apply.md` at the commit under test.

## The VM

A disposable libvirt VM on the lab host, created for this drill and deleted at the end.

| | |
|---|---|
| Domain and hostname | `shapebox-drill-01` (a neutral name: no old name in it) |
| OS | Ubuntu 24.04 amd64 cloud image (the image lab02 was built from, checked against its recorded SHA-256), kernel `6.8.0-155-generic` after updates, systemd `255.4-1ubuntu8.18` |
| Size | 8 vCPU (`host-passthrough`, so nested KVM), 12 GiB RAM |
| Disks | 40 GiB qcow2 OS disk; a separate 40 GiB raw data disk, XFS with `reflink=1`, mounted at `/var/lib/shapebox` (`prjquota`), mode `0700` |
| Checks | `/dev/kvm` present, `cgroup2fs`, `cp --reflink=always` works on the data mount |
| Network | the libvirt `default` NAT network, unchanged |
| Created on the host | the domain, a directory under the libvirt images directory holding `os.qcow2`, `data.raw`, `seed.iso`, the cloud-init sources and a drill SSH key, and the storage pool libvirt defines for that directory. No network was created |

The VM was built **twice**. The first one (created 10 December) ran the common steps, and after
the resume it ran pass A on 11 December (07:05-07:09 UTC). That
left an install that the product can neither replay nor tear down (P1, P2), and the drill rules
forbid cleaning it by hand. So the first VM was deleted and an identical one was created on
11 December with fresh disks. The common steps were repeated on it (07:13-07:14 UTC), then passes A2 and B ran.
Outputs below are from the second VM unless marked "first VM".

The run was interrupted for about 13 hours after the control plane was installed on the first VM
(an accidental session stop). Nothing was half-done: the control plane was serving and the guest
image build had finished. The drill resumed with the bootstrap step.

Other lab VMs were not used or changed. `scripts/lab/**` was not run on the drill VM.

### Inputs that are not part of the release

| Input | Source | Note |
|---|---|---|
| Firecracker and jailer 1.16.0 | the upstream release archive, SHA-256 `bd04e269…2e92d6` | file digests equal the pins in `scripts/lab/m5_lab02_install.py` |
| Guest kernel `vmlinux-6.1.155` | `scripts/lab/artifacts.json` | digest `e20e46d0…3d4f2` |
| Guest root and data images | built on the first VM from the release's `bin/guest-agent` with [`guest-image-build.sh`](evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh) | a reduction of `scripts/lab/build-linux-rootfs.sh --network-rebind` (same pinned base, snapshot, packages, units and geometry) without its lab02 identity checks and old-named host paths. Unqualified. Files are named `linux-root.ext4` and `linux-data.ext4` |
| Runtime shape | 1 vCPU, 512 MiB, the M5 minimal shape, digest `0881026e…c44c1` | |

The first image build failed once: `snapshot.ubuntu.com` answered `503` for one package. The
script got a retry loop and the second build passed.

## Steps and results

Commands are the ones run on the VM as root. Outputs are trimmed. Full logs are in
[`evidence/r8-fresh-install-drill-2026-12-10/`](evidence/r8-fresh-install-drill-2026-12-10/).

### 1. Release: pass

```text
$ python3 verify-bootstrap-v4.py --openssl /usr/bin/openssl --trusted-key publisher.pem --manifest … --signature … --companion … --version v0.0.0-drill.1
{"companion": "…/shapebox-v0.0.0-drill.1-linux-amd64.shapebox", "executed": false, "format": 4, "sha256": "2230eedf…95ec", "size": 25295882, "verified": true, "version": "v0.0.0-drill.1"}
$ ./shapebox-…​.shapebox release verify … --os linux --arch amd64        → "operation":"verify", "format":4, "product":"shapebox", "source_commit":"1ca5ee0e…"
$ ./shapebox-…​.shapebox release extract … --destination /root/release   → "operation":"extract"
$ grep -o '"share/[^"]*"' …manifest.json | sort
"share/systemd/shapebox-control-plane-backup.service"
"share/systemd/shapebox-control-plane-backup.timer"
"share/systemd/shapebox-control-plane.service"
"share/sysusers.d/shapebox-control-plane.conf"
$ grep -ciE 'agents[-_ ]?cloud' …manifest.json        → 0
$ find /root/release -iname '*agents[-_]cloud*'       → (nothing)
$ grep -rIiE 'agents[-_ ]?cloud' /root/release/share /root/release/LICENSE /root/release/NOTICE   → (nothing)
```

### 2. Clean-host baseline: pass

```text
$ hostname                                             → shapebox-drill-01
$ systemctl list-unit-files … | grep -iE 'agents[-_ ]?cloud|shapebox'
var-lib-shapebox.mount                       generated       -
$ getent passwd / getent group | grep …                → (nothing)
$ ls -d /etc/*shapebox* /opt/*shapebox* /var/lib/*shapebox* /run/*shapebox*
/var/lib/shapebox
$ sweep baseline                                       → every count 0
```

The mount unit and `/var/lib/shapebox` are the data filesystem the operator must provide before
the install. `mounts.txt` includes `/`, `/run`, `/sys/fs/cgroup` and `/var/lib/shapebox`.

### 3. Control plane: pass, one doc finding

PostgreSQL 16.16 from Ubuntu; roles `shapebox_owner` and `shapebox_cp`, database `shapebox`, as
`docs/operator/audit.md` shows.

```text
$ systemd-sysusers ./share/sysusers.d/shapebox-control-plane.conf
Failed to open './share/sysusers.d/shapebox-control-plane.conf', ignoring: No such file or directory     (exit 1, no account)
$ systemd-sysusers /root/release/share/sysusers.d/shapebox-control-plane.conf
Creating group 'shapebox-cp' with GID 61003.
Creating user 'shapebox-cp' (Shapebox control plane) with UID 61003 and GID 61003.
$ getent passwd shapebox-cp
shapebox-cp:x:61003:61003:Shapebox control plane:/nonexistent:/usr/sbin/nologin
$ shapebox node-ca-init --directory /etc/shapebox/private/node-ca      (as shapebox-cp)   → subject CN = Shapebox node CA
$ shapebox execution-key-init --key-file /etc/shapebox/private/execution.key (as shapebox-cp)
$ shapebox db migrate --config /etc/shapebox/control-plane.json
{"migrated_version":98,"runtime_role":"shapebox_cp","security_floor":0,"security_floor_raised":false}
$ systemd-analyze verify /etc/systemd/system/shapebox-control-plane.service    → exit 0
$ systemctl enable --now shapebox-control-plane.service
$ systemctl show -p Description -p User -p ActiveState …
Description=Shapebox control plane / User=shapebox-cp / ActiveState=active
$ journalctl -u shapebox-control-plane.service …      → Shapebox control plane is serving
$ curl -s http://127.0.0.1:9464/metrics | grep -c '^shapebox_'             → 238
$ curl -s http://127.0.0.1:9464/metrics | grep -ciE 'agents[-_ ]?cloud'    → 0
$ shapebox bootstrap --config … --token-file … --ttl 15m  (as shapebox-cp) → Bootstrap issued
```

The relative path is finding [D1](#doc-findings). The administrator was created with one
`POST /v1/bootstrap` from the VM instead of the browser form (no browser on the VM); the CLI then
logged in through the same origin. The drop-in `SHAPEBOX_LOG_FORMAT=json` was in effect
(`Environment=SHAPEBOX_LOG_FORMAT=json`); the serving banner itself is a plain line by design
(`cmd/control-plane/main.go:380`).

### 4. Scheduled backup: pass

```text
$ systemctl start shapebox-control-plane-backup.service                     → exit 0
$ cat /var/lib/shapebox-backup/status.json (as shapebox-cp)
  "format": "agents-cloud-control-plane-backup-status-v1", "success": true, "encrypted": true,
  "offsite": {"configured": true, "result": "succeeded", …}
$ ls /var/lib/shapebox-backup-metrics/                                      → offsite-env-names.txt  shapebox_backup.prom
$ cat /var/lib/shapebox-backup-metrics/offsite-env-names.txt
LANG LC_ALL PATH PWD SHAPEBOX_BACKUP_ENTRY SHAPEBOX_BACKUP_NAME SHAPEBOX_BACKUP_RECORD SHAPEBOX_BACKUP_SEALED
$ grep -rIihE 'agents[-_ ]?cloud' /var/lib/shapebox-backup /var/lib/shapebox-backup-metrics | old_names   → (nothing)
```

The hook saw exactly the four `SHAPEBOX_BACKUP_*` names. The only old names in the backup files
are two frozen format tags (`…-backup-status-v1`, `…-backup-verification-v1`).

### 5. Node install, pass A (first VM, product state): FAIL

Full configuration: `enable_service: true`, `auto_qualification: true`, a restricted-network
smoke profile, runtime trust, a resource policy and managed forwarding.

The first preflight answered `NeedsReboot` (`kernel.reboot_required`: the package installs had
left `/var/run/reboot-required`) and `service-plan` refused, as `install.md` says it will. The VM
was rebooted and the plan was made again.

```text
$ shapebox node install --preflight --config /etc/shapebox-input/preflight.json     → "status": "PreflightPassed"
$ shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan.json   → exit 0
$ grep -ciE 'agents[-_ ]?cloud' /root/service-plan.json                             → 0
$ shapebox node service-apply --plan /root/service-plan.json
service not verified active under owned unit                                          (exit 1)
$ journalctl -u shapebox-node.service …
node agent failed: openat2 /var/lib/shapebox-node/lock: function not implemented
shapebox-node.service: Main process exited, code=exited, status=1/FAILURE
$ systemctl show … shapebox-network / shapebox-helper / shapebox-node
Description=Shapebox owned IPv4 forwarding preparation  ActiveState=active  (static)
Description=Shapebox privileged local helper            ActiveState=active  (enabled)
Description=Shapebox unprivileged inventory agent       ActiveState=failed  (enabled, 5 restarts)
$ shapebox user nodes …                                                             → {"nodes":[]}
```

What the installer had created by then, all under the new names: the three units with their
`Shapebox …` descriptions, `/etc/shapebox-services`, `/opt/shapebox-services/releases/<sha>`,
`/var/lib/shapebox-node` (empty, root, `0700`), `/var/lib/shapebox/service-{install,agent,network}`,
`ControlGroup=/system.slice/shapebox-helper.service` with `supervisor`, `smoke` and `persistent`,
`/run/shapebox-helper/helper.sock` (`root:shapebox`), `/run/shapebox-helper-network.lock` and
`/run/shapebox-fleet-identity.lock`. The sweep of this state is empty.

The node agent's failure is [P1](#p1-the-node-agent-cannot-start-under-its-own-unit). The drill
stopped the node steps here and did not work around it.

**Teardown of that failed install: refused.** The ticket was cancelled
(`enrollment-ticket-cancel --reason withdrawn`), a `never_enrolled` decision record was written,
and:

```text
$ shapebox node teardown-plan --install-plan /root/service-plan.json --decision /root/teardown-decision.json --output /root/teardown-plan.json
{"status": "planned_not_applicable", "plan_sha256": "e46faaa8…c9796", "applicable": false, "shape": "intent_only",
 "enrollment": "never_enrolled", "objects": 28, "actions": 20, "unattributed": 1,
 "cp_binding": "ticket_cancellation_record", "scope": "drained_archive_t3_lab_only"}
plan kind:      agents-cloud-node-teardown-plan
decision kind:  agents-cloud-node-teardown-decision
unattributed:   [{"object": "/var/lib/shapebox/workspace/qualification", "reason": "inventory_request_required"}]
retained:       account:shapebox:61002
$ shapebox node teardown-apply --check --plan … --plan-sha256 e46faaa8… --confirm shapebox-drill-01 …
{"status": "refused", "reason": "plan_not_applicable", "cp": "cp_unverified", "use": "lab_drill", …}
```

This is [P2](#p2-teardown-plan-refuses-an-install-whose-helper-has-started-with-a-qualification-reserve).
Nothing in the workspace was read, moved or deleted. The first VM was then deleted.

### 5a. Pass A2 (second VM, product state): install fails the same way, teardown passes

The minimal configuration of `docs/runbooks/service-install.md` (the installer block and
`helper_preflight_file`, no smoke profile, no runtime), `enable_service: true`.

```text
$ shapebox node service-apply --plan /root/service-plan-a2.json
service not verified active under owned unit                                          (exit 1)
node agent failed: openat2 /var/lib/shapebox-node/lock: function not implemented
```

So P1 does not depend on the configuration. The teardown then ran exactly as the operator pages
are written: the node unit had reached `failed` by itself, the helper was still `active`, and
neither was stopped by hand.

```text
$ shapebox user enrollment-ticket-cancel … --ticket <id> --reason withdrawn       → "reason":"withdrawn","replayed":false
$ shapebox node teardown-plan --install-plan /root/service-plan-a2.json --decision /root/a2-teardown-decision.json --output /root/a2-teardown-plan.json
{"status":"planned","plan_sha256":"a123a5a7…56c1d","applicable":true,"shape":"intent_only","enrollment":"never_enrolled",
 "objects":19,"actions":15,"unattributed":0,"cp_binding":"ticket_cancellation_record",…}
$ shapebox node teardown-apply --check …      → {"status":"checked", …}
$ shapebox node teardown-apply …              → {"status":"applied","archived":9,"steps":15,"forwarding":"not_planned","cp":"cp_unverified","use":"lab_drill",…}
$ shapebox node teardown-verify --receipt /var/lib/shapebox/service-teardown/a123a5a7…/receipt.json
{"status":"verified","checked":16,"problems":[]}
$ ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-*
/etc/.shapebox-node-teardown-a123a5a7…          (006-shapebox-services, 007/009-shapebox-helper.service, 008/010-shapebox-node.service)
/opt/.shapebox-node-teardown-a123a5a7…          (011-shapebox-services)
/var/lib/.shapebox-node-teardown-a123a5a7…      (012-shapebox-node)
/var/lib/shapebox/.shapebox-node-teardown-a123a5a7…   (013-service-agent, 014-service-install)
$ cat /etc/.shapebox-node-teardown-*/.owner.json
{"version":1,"kind":"agents-cloud-node-teardown-anchor","plan_sha256":"a123a5a7…","root":"/etc"}
$ systemctl list-unit-files … | grep -E 'shapebox-(node|helper|network)'          → (nothing)
$ ls -d /etc/shapebox-services /opt/shapebox-services /var/lib/shapebox-node /run/shapebox-helper   → all four: No such file or directory
$ getent passwd shapebox                                                           → shapebox:x:61002:61002::/nonexistent:/usr/sbin/nologin
$ sweep torn-down-a2                                                               → every count 0
```

- One anchor per root, each named `.shapebox-node-teardown-<plan sha256>`.
- No archived object carries an old name.
- The plan, anchor and receipt **kinds** are still `agents-cloud-node-teardown-{plan,anchor,receipt}`,
  and the decision record must say `agents-cloud-node-teardown-decision`. These are the expected
  residue that PR #1034 renames.
- The `shapebox` account is retained, as designed.
- No `plan_changed` refusal occurred with the helper still running. The runbook's order (stop the
  units before the plan) was used in pass B.

### 5b. Pass B: operator drop-in, non-product state

**Everything in this section and the next four ran with a hand-made drop-in. It is not the
product as shipped.** The coordinator approved exactly this drop-in after P1 was reported.

The node was installed again on the same host from the same release, with the full
configuration and a new ticket. That also shows that a fresh `service-apply` is not blocked
after a teardown (`node-teardown-apply.md`: "After a completed teardown … a fresh `service-apply`
is not blocked").

```text
$ shapebox node service-plan … --output /root/service-plan.json                   → exit 0, old-name count 0
$ shapebox node service-apply --plan /root/service-plan.json
service not verified active under owned unit                                          (exit 1; the refusal that led to the drop-in)
node agent failed: openat2 /var/lib/shapebox-node/lock: function not implemented     (7 times)

# 2026-12-11T07:16:05Z, after the failed apply:
$ cat /etc/systemd/system/shapebox-node.service.d/drill-openat2.conf
[Service]
RestrictSUIDSGID=no
$ systemctl daemon-reload; systemctl reset-failed shapebox-node.service; systemctl restart shapebox-node.service
$ systemctl show -p ActiveState -p RestrictSUIDSGID shapebox-node.service          → ActiveState=active  RestrictSUIDSGID=no
```

The drop-in could not be there before the apply: `service-apply` refuses a unit that has any
drop-in. The install journal stayed intent-only (no `complete.json`), because the apply had
already failed. No other hand repair was made.

```text
$ systemctl show … (three units)     → all active; descriptions "Shapebox …"; network static, helper and node enabled
$ systemctl show -p ControlGroup shapebox-helper.service                           → ControlGroup=/system.slice/shapebox-helper.service
$ ls /sys/fs/cgroup/system.slice/shapebox-helper.service/                          → … persistent  smoke  supervisor
$ ls -l /run/shapebox-helper/helper.sock                                           → srw-rw---- root shapebox
$ ls /run/credentials/shapebox-node.service/                                       → node-ca.pem node.json server-ca.pem ticket
$ ls -ld /var/lib/shapebox-node                                                    → drwx------ root root
$ systemctl show -p BindPaths -p User shapebox-node.service
User=61002   BindPaths=/var/lib/shapebox/service-agent:/var/lib/shapebox-node:rbind
$ ps -o user= -o group= -p <node MainPID>                                          → shapebox shapebox
$ shapebox user nodes …      → one node, the reserved ID, pool lab, state Validating
$ shapebox user artifact-policy-register … --request drill-policy-v1 --spec-stdin < artifact-policy.json
$ shapebox user nodes …      → state Ready, linux_smoke_current true, artifact_policy_approved true   (about 25 s after the restart)
```

**The deny probe's table.** The two observers ran under `nohup setsid` from before the plan
until the running sweep.

```text
$ cat /root/drill/nft-monitor-host.log            (nft monitor tables, host namespace)
add table inet acpn_<id>
delete table inet acpn_<id>
$ grep -c 'shapebox_probe' /root/drill/nft-exec.log        → 17
helper nft command lines seen by the execve trace (IDs masked):
  20  /usr/sbin/nft -j list table inet acpn_<id>
  16  /usr/sbin/nft -j list table inet shapebox_probe
   9  /usr/sbin/nft -j list tables
   6  /usr/sbin/nft -j list ruleset
   4  /usr/sbin/nft -f -
   2  /usr/sbin/nft -j list table arp acpn_<id>
   1  /usr/sbin/nft delete table inet shapebox_probe
   1  /usr/sbin/nft delete table inet acpn_<id>
$ old_names < nft-monitor-host.log; old_names < nft-exec.log                       → (nothing)
```

This confirms the runbook author and the reviewer: `inet shapebox_probe` never appears in the
host's namespace. The helper lists and deletes it inside the VM's network namespace, and the
creation is `nft -f -` on standard input. No `agents_cloud_probe` was ever named.

### 6. Workload (pass B, non-product state): pass

```text
$ shapebox user node-capacity-set … / project-quota-set …                          → {"applied":true} twice
$ shapebox user template-register … --request drill-template-v1 …                  → template drill-linux-minimal, restricted_ipv4_egress
$ shapebox user create … --template <id> --request first-machine                   → machine, desired_state running
$ shapebox user watch … --operation <create operation>                             → succeeded
$ shapebox user machines …                                                         → desired running, observed running, generation 1
$ ip -d link show | grep -B4 'alias shapebox:'
6: acpo<10 hex>@if5: … link-netns ac-persistent-<operation id> …
    alias shapebox:<operation id>
$ ls -l /run/shapebox-helper-network.lock /run/shapebox-fleet-identity.lock        → both exist, root:shapebox 0600
$ ip netns list                                                                    → ac-persistent-<operation id>
$ find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
/sys/fs/cgroup/system.slice/shapebox-helper.service/persistent/<operation id>
$ ps … firecracker        → uid 200000, cgroup /system.slice/shapebox-helper.service/persistent/<operation id>
```

### 7. Old-name sweep with the machine running (pass B): pass

```text
$ sweep running
0 names.txt   0 units.txt   0 kernel-objects.txt   0 environment.txt   0 journal.txt   0 netns-objects.txt
$ grep -rIiHE 'agents[-_ ]?cloud' /etc/systemd/system /etc/sysusers.d /usr/lib/sysusers.d /etc/shapebox /etc/shapebox-services /etc/shapebox-input | old_names   → (nothing)
$ systemctl cat (six units) | grep -iE 'agents[-_ ]?cloud'                         → (nothing)
```

Inside the machine's namespace the links are `lo`, `tap0` and `acpi<10 hex>`, and the tables are
`inet acpn_<12 hex>` and `arp acpn_<12 hex>`.

The stop and the delete then succeeded. One operator slip: the delete was requested before the
stop operation was watched to its end. Both operations ended `succeeded`, the machine was
observed `deleted`, and the namespace, the veth alias and the runtime cgroup were gone.

### 8. Node reboot (pass B): pass

```text
$ systemctl reboot       # then, 49 s after boot, with no manual start:
$ systemctl show -p ActiveState (control plane, network, helper, node)             → active ×4
$ ls /sys/fs/cgroup/system.slice/shapebox-helper.service/                          → persistent smoke supervisor
$ ls /run | grep -i shapebox                    → shapebox-fleet-identity.lock  shapebox-helper  shapebox-helper-network.lock
$ ls /run/credentials/shapebox-node.service/                                       → node-ca.pem node.json server-ca.pem ticket
$ shapebox user nodes …                         → Ready, smoke current, heartbeat after the reboot
$ sweep rebooted                                → every count 0
```

### 9. Diagnostics and the console tail (pass B)

```text
$ shapebox diagnostics --config /etc/shapebox/control-plane.json                   → exit 0, "format": "agents-cloud-diagnostics/v1"
$ node-agent diagnostics --config /etc/shapebox-services/node.json                 → exit 0, "format": "agents-cloud-diagnostics/v1"
old-name strings in both files: agents-cloud-diagnostics/v1 (2), nothing else
$ find /var/lib/shapebox-helper/console -type f        → <owner>/<runtime>.log and <runtime>.log.1
$ find /var/lib/shapebox-helper -xdev -iname '*agents[-_]cloud*'                   → (nothing)
```

The format string is the fifth expected kind. The console tail is guest text. It holds three
guest-side names, all written by the guest image (rename slice R9):

- the guest hostname `agents-cloud-linux` (login prompt, `Hostname set to <agents-cloud-linux>`);
- the guest unit descriptions `Agents Cloud Linux guest control` and `Agents Cloud guest file
  streaming`.

They are not in the runbook's frozen table ([RB4](#runbook-findings-pr-1034)).

### 10. Final teardown plan (pass B): refused, `host_changed`

The node ID was read from `shapebox user nodes`. The node was cordoned
(`node-maintenance-set --from active --to cordoned` → `"mode":"cordoned"`), and the node and
helper units were stopped (both `inactive`) before the plan, as the runbook orders it.

```text
$ shapebox node teardown-plan --install-plan /root/service-plan.json --output /root/b-teardown-plan-0.json
teardown plan refused: host_changed
{"status":"refused","reason":"host_changed","applicable":false,"unattributed":0,"scope":"drained_archive_t3_lab_only"}
```

No plan file was written. The designed result was `inventory_request_required` (a machine had
been created and deleted, so `fleet/<owner>/persistent-deletions` exists). The planner never got
that far: see [P3](#p3-teardown-plan-can-refuse-an-install-after-a-reboot). So for pass B:

- **teardown apply, verify, anchors and receipt were not exercised on an enrolled node.** They
  were exercised only in pass A2;
- the tool never looked at the drop-in, so whether it archives or refuses a foreign drop-in is
  not known from this drill;
- the workspace was not touched.

The control plane was then stopped and disabled
(`systemctl disable --now shapebox-control-plane-backup.timer shapebox-control-plane.service`).
`uninstall.md` has no procedure for it ([D4](#doc-findings)).

### 11. Old-name sweep in the final state: pass

```text
$ sweep final                                    → every count 0
```

Left on the host, all under new names: the three node units and both drop-in directories, the
control-plane units, `/etc/shapebox`, `/etc/shapebox-services`, `/etc/shapebox-input`,
`/opt/shapebox`, `/opt/shapebox-services`, `/opt/shapebox-input`, `/var/lib/shapebox` (with the
workspace, the journals and pass A2's teardown journal), `/var/lib/shapebox-backup`,
`/var/lib/shapebox-backup-metrics`, `/var/lib/shapebox-helper`, `/var/lib/shapebox-node`, the two
`/run` locks, pass A2's three anchors outside `DATA`, the accounts `shapebox` and `shapebox-cp`,
and the database `shapebox` with roles `shapebox_owner`, `shapebox_cp` and
`shapebox_backup_verify`. The VM was deleted with all of it.

### Compose surface

The runbook's step 12, run on the drill VM after the on-host steps (Docker 29.1.3, Compose
2.40.3), with the image built from the commit under test by the command of
`docs/control-plane-compose.md` and a digest-pinned `postgres:16.16-trixie`. **Pass.**

```text
$ env | grep -i '^agents_'                                                         → (nothing)
$ docker compose -f packaging/compose.yaml config --quiet                          → exit 0 with only SHAPEBOX_* variables
$ docker compose -f packaging/compose.yaml config | grep -ciE 'agents[-_ ]?cloud'  → 0
$ docker compose … --profile tools run --rm --no-deps initialize                   → exit 0
$ docker compose … up -d postgres control-plane                                    → exit 0
$ docker compose … ps --format '{{.Name}} {{.State}}'
shapebox-dev-control-plane-1 running
shapebox-dev-postgres-1 running
$ docker volume ls … | grep '^shapebox-dev_'
shapebox-dev_config  shapebox-dev_database  shapebox-dev_database-secret       (networks: shapebox-dev_backend, shapebox-dev_frontend)
$ docker compose … exec postgres psql -U shapebox -d shapebox -Atc 'select current_database(), current_user'   → shapebox|shapebox
$ docker compose … cp control-plane:/run/shapebox/tls.crt /root/compose-tls.crt    → copied
$ curl --cacert /root/compose-tls.crt https://localhost:8443/healthz               → 200
$ docker compose … logs --no-color | grep -ciE 'agents[-_ ]?cloud'                 → 0
$ docker compose … down --volumes                                                  → exit 0, no shapebox-dev_ volume left
```

No container environment variable, label or mount carries an old name. The runbook's
`exec control-plane ls /run/shapebox` cannot work: the image is built `FROM scratch` and has no
`ls` (RB11). The `cp` of `/run/shapebox/tls.crt` shows the same mount path.

## Old-name sweeps

The sweep is the runbook's block ([`lib.sh`](evidence/r8-fresh-install-drill-2026-12-10/lib.sh))
with two additions: the unfiltered journal count, and links and nft tables inside every network
namespace. It walks every mounted filesystem except the kernel's pseudo-filesystems; each
`mounts.txt` includes `/`, `/run`, `/sys/fs/cgroup` and `/var/lib/shapebox` (the trailing `4` in
each sweep log counts those four).

| Sweep | VM | State | names | units | kernel objects | environment | journal (filtered) | netns objects | journal (unfiltered) |
|---|---|---|---|---|---|---|---|---|---|
| `baseline` | 1 and 2 | clean host | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `failed-install` | 1 | pass A: helper and network active, node failed | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `failed-a2` | 2 | pass A2: helper active, node failed | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `torn-down-a2` | 2 | pass A2 after teardown apply and verify | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `running` | 2 | pass B: one machine running | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `rebooted` | 2 | pass B: after the node reboot | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `final` | 2 | pass B: node cordoned, all units stopped | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The one unfiltered journal line is the backup job printing its status, with the frozen tag
`agents-cloud-control-plane-backup-status-v1`.

### Classified residue

Every old-name string seen anywhere on the host, in file content, command output or the journal:

| String | Where | Class |
|---|---|---|
| `agents-cloud-node-teardown-plan`, `-receipt`, `-anchor`, `-decision` | the `kind` of the teardown plan, receipt, anchor owner records and the decision record the operator writes | **expected**: document kinds, renamed by PR #1034 |
| `agents-cloud-diagnostics/v1` | the `format` of `shapebox diagnostics` and `node-agent diagnostics` | **expected**: renamed by PR #1034 |
| `agents-cloud-control-plane-backup-status-v1`, `agents-cloud-control-plane-backup-verification-v1` | `status.json` and the backup record under `/var/lib/shapebox-backup`; one journal line | **frozen** backup format tags (plan §4.4) |
| `agents-cloud-linux`, `Agents Cloud Linux guest control`, `Agents Cloud guest file streaming` | guest console text under `/var/lib/shapebox-helper/console` | **guest side**, R9: written by the guest image, not by the host |
| `agents-cloud/<name>/vN` and the other hashed separators | inside the binaries only (not swept as content) | **frozen** |

Not seen at all: the lab cgroup root `agents-cloud-m0` (no lab script ran on the VM), any
`agents_cloud_probe` table, any `AGENTS_*` variable, any old unit, path, account, lock, alias or
database name.

**Nothing else carries an old name. There is no naming finding.**

One note that is not a finding under the drill's rules: several host objects carry the neutral
`ac` prefix, which the rename plan (§4.4) keeps: namespaces `ac-persistent-<id>`, links
`acpo…`/`acpi…`, tables `acpn_…`, and the backup's scratch database `ac_backup_verify_<hex>`.

## Findings

### Product findings

#### P1. The node agent cannot start under its own unit

- **Seen:** every `service-apply` of the drill (passes A, A2 and B) ends with
  `service not verified active under owned unit`, and `shapebox-node.service` logs
  `node agent failed: openat2 /var/lib/shapebox-node/lock: function not implemented`.
- **Cause:** the node unit the installer renders sets `RestrictSUIDSGID=yes`
  (`internal/serviceinstall/units.go:45`; the `node install --apply-plan` unit at
  `internal/installer/service.go:70` sets it too). Under systemd 255 on Ubuntu 24.04 a unit with that
  setting gets `ENOSYS` for every `openat2` call (measured by the probe below; the other sandbox
  settings of the unit do not do it). The node agent opens its lock and journals with `openat2`
  (`internal/nodeclient/journal_beneath_linux.go:44`) since SEC-86 (`2cc4145a1`, 5 December).
- **Probe, on the VM:**

  ```text
  $ python3 openat2-probe.py                                   # syscall 437 on "/" with O_RDONLY|O_DIRECTORY
  openat2 -> ok
  $ systemd-run --quiet --wait --pipe -p RestrictSUIDSGID=yes python3 openat2-probe.py
  openat2 -> Function not implemented
  $ systemd-run … -p MemoryDenyWriteExecute=yes …              → openat2 -> ok
  $ systemd-run … -p LockPersonality=yes …                     → openat2 -> ok
  $ systemd-run … -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" …   → openat2 -> ok
  ```

  The probe script is in the evidence directory. With the drop-in `RestrictSUIDSGID=no` the same
  binary starts, enrolls and qualifies (pass B).
- **Scope:** every fresh node install on a supported host at this commit, with any configuration.
  The helper unit runs as root without that setting and starts. The control-plane unit was not
  affected in this drill. No test saw it because labci containers do not start the units under
  systemd, and the last lab install predates SEC-86.
- **Not a rename defect.** Fix: [PR #1038](https://github.com/Shapehost/shapebox/pull/1038)
  (INS-42) removes `RestrictSUIDSGID=yes` from the node unit. Pass B's drop-in
  (`RestrictSUIDSGID=no`) therefore matches the fixed unit's effective setting. The fix itself was
  not drilled.

#### P2. `teardown-plan` refuses an install whose helper has started with a qualification reserve

- **Seen (pass A):** on a never-enrolled, intent-only install, the plan is
  `planned_not_applicable` with one unattributed object,
  `/var/lib/shapebox/workspace/qualification` → `inventory_request_required`; `teardown-apply
  --check` refuses with `plan_not_applicable`. Exact output is in step 5 above.
- **Cause:** the helper creates `workspace/qualification` at its first start when the runtime has a
  `qualification_reserve` (`internal/localhelper/server.go:109-113`; the drill's smoke profile
  with `auto_qualification` set one, `internal/serviceinstall/runtime_config.go:46`). With no fleet owner, the planner's no-owner branch refuses every workspace child
  except `runtime-base-profile.json`, `fleet` and `persistent-network`, and that branch does not
  read an inventory request (`internal/nodeteardown/workspace_linux.go:97-106`). A node that never
  enrolled also has no accepted qualification to build the request's `OldGeneration` from
  (`docs/reboot-inventory-diagnostic.md`).
- **Effect:** such a failed install can be neither replayed (intent-only journal) nor torn down
  by the tool, and the docs forbid cleaning it by hand. It is the failed-install case the tool was
  built for, with the configuration the persistent workflow needs.
- With the minimal configuration (no smoke profile) the workspace does not exist and the
  teardown works (pass A2).
- Fix: [PR #1037](https://github.com/Shapehost/shapebox/pull/1037) (CKP-119) attributes the
  empty helper-created lane for a `never_enrolled` plan and retains it with the workspace. Not
  drilled.

#### P3. `teardown-plan` can refuse an install after a reboot

- **Seen (pass B):** `teardown plan refused: host_changed`, before any object is read.
- **Cause:** the planner compares the live mount ID of the data directory with the one in the
  install plan's snapshot (`internal/nodeteardown/planner_linux.go:93-95`). A mount ID is assigned per
  boot and can change across boots. Here the install plan recorded `mount_id` `59`; after the reboot of step 8
  `findmnt -no ID /var/lib/shapebox` gave `48`. Machine-ID hash, device (`64784`) and inode (`128`)
  were unchanged.
- **Effect:** once a node host has rebooted, no teardown plan can be made for its installation,
  unless the mount happens to get the same ID. `node-teardown-apply.md` names a reboot only as a
  refusal "when the plan rolls back forwarding"; the plan page does not mention it.
- **Not observed on the host:** `service-apply` replay after a reboot. The drill had no completed
  install to replay. The code compares the mount ID the same way there
  (`internal/serviceinstall/apply.go:106`, and `internal/installer/apply.go:69` for
  `node install --apply-plan`), so replay would refuse after a reboot too; the review of this
  report confirmed that from the code.

### Doc findings

| ID | Where | What is wrong | What worked | In this PR |
|---|---|---|---|---|
| D1 | `docs/operator/install.md:126` | `systemd-sysusers ./share/sysusers.d/shapebox-control-plane.conf` fails on systemd 255: a relative argument is looked up in the `sysusers.d` directories, so it prints `Failed to open … ignoring`, exits 1 and creates nothing | the absolute path of the extracted file | fixed |
| D2 | `docs/operator/node-teardown-plan.md` (whole-plan refusals), `node-teardown-apply.md` | `host_changed` after a reboot is not described for the plan (P3) | nothing: the plan cannot be made | noted on the plan page |
| D3 | `docs/operator/node-teardown-plan.md:52-56` | says `--inventory-request` is for a workspace that "still has owner directories under `fleet/`". It does not say that `workspace/qualification` alone gives `inventory_request_required`, and that no request clears it (P2) | nothing | noted on the plan page |
| D4 | `docs/operator/uninstall.md` | no words on the control plane: its units, `/etc/shapebox`, `/opt/shapebox`, the backup directories, the account and the database | `systemctl disable --now` of the unit and the timer; everything else stays | a short section added |
| D5 | `docs/operator/node-teardown-apply.md` §1 | asks only for workload teardown and cordon; it does not say whether the units must be stopped before the plan | both orders worked here: units left as they were (pass A2, node `failed`, helper `active`) and units stopped first (pass B, up to the P3 refusal). A serving, enrolled agent between plan and apply was not tested | a sentence added |

`docs/operator/nodes.md` was followed for the ticket, the cancellation, the inventory and the
cordon; every command worked as written.

### Runbook findings (PR #1034)

These concern `docs/runbooks/r8-fresh-install-drill.md` at `08f35920a`, which is not on the base.
They are for that PR; this PR does not edit the file.

| ID | Step | Finding |
|---|---|---|
| RB1 | "Window and host" | asks for the hostname `drill-node-01`; the drill used `shapebox-drill-01` as tasked. Both are neutral |
| RB2 | 3 | `systemd-sysusers ./share/…` has the same relative-path error as D1 |
| RB3 | 3 | "its log lines are JSON objects": the serving banner is a plain line by design; only `slog` records are JSON |
| RB4 | "Frozen identifiers" | the guest hostname `agents-cloud-linux` and the guest unit descriptions `Agents Cloud Linux guest control` and `Agents Cloud guest file streaming` appear in the console tail and are not in the table or in `frozen.sed`, so step 9's `old_names` is not empty with an image built by the current builder |
| RB5 | 5 | the observers must run under `nohup`/`setsid` (the reviewer's note; done here). Confirmed: `shapebox_probe` is visible only in the execve trace |
| RB6 | 5 | a fresh Ubuntu image with pending updates gives `NeedsReboot`; update and reboot before step 2 |
| RB7 | 9 | expects `"format": "shapebox-diagnostics/v1"`; at the commit under test it is still `agents-cloud-diagnostics/v1` (right only after PR #1034) |
| RB8 | 10 | `$NODE_ID` is never set (the reviewer's note); after a reboot the plan is refused with `host_changed` (P3), so step 10 cannot pass after step 8 |
| RB9 | 10 | the decision record kind and the expected plan kind are the new ones; at the commit under test the old kinds are required |
| RB10 | 7 | `shapebox user stop` and `delete` answer with `stop.operation_id` and `deletion.operation_id`; the step should name the field to watch |
| RB11 | 12 | `docker compose … exec control-plane ls /run/shapebox` fails: the image has no `ls`. `docker compose cp control-plane:/run/shapebox/tls.crt …` shows the path. Also, `docker compose run` reads standard input, so the block must not be piped into a shell |

## Host state after the drill

- The VM `shapebox-drill-01` was shut down and **deleted** on 11 December, with its disks, seed
  image, drill SSH key and the storage pool libvirt had defined for its directory. The first VM of
  10 December was deleted the same way. No domain, volume, pool or network of the drill is left.
  The state was not kept as evidence: the logs here and the three product findings reproduce on
  any fresh Ubuntu 24.04 host.
- The drill's work directory on the lab host (release output, the disposable signing key, the
  saved guest images and artifacts) was removed. The build container was `--rm`. No labci run
  and no labci network was used.
- Lab host free space on `/`: **149.1 GiB before** the drill (10 December), 140.1 GiB while the
  second VM existed, **147.2 GiB after** the cleanup. The 1.9 GiB difference is not a drill
  object: the host is shared, and the release build used the shared Go module and build cache
  volumes, which were left in place.
- lab01, lab02, the CI runner VM and the other project's VM were not touched.

## Evidence

[`evidence/r8-fresh-install-drill-2026-12-10/`](evidence/r8-fresh-install-drill-2026-12-10/)
holds the step logs, the scripts that produced them and the sweep library. They hold no ticket,
key, password, database URL or bootstrap token. No internal addresses were recorded.

| Files | Content |
|---|---|
| `provision.sh`, `guest-image-build.sh`, `lib.sh`, `openat2-probe.py` | VM creation, the guest image reduction, the sweep and filter, the P1 probe |
| `common-*.log` | release, data disk, baseline, control plane, bootstrap, backup (second VM); the `sysusers` relative path (first VM) |
| `pass-a-*.log` | first VM: the `NeedsReboot` preflight, the failed apply, unit and journal state, the unit text, the probe, the sweep, the refused teardown plan |
| `pass-a2-*.log` | second VM: the minimal install and the complete teardown |
| `pass-b-*.log` | second VM, non-product state: inputs, apply, drop-in, checks, qualification, observers, machine, running sweep, stop and delete, reboot, diagnostics, console tail, final plan, final sweep |
| `compose.log` | the Compose surface |
