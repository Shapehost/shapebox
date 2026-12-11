# R8 P4 confirmation on a real node (11 December 2026)

The [second R8 drill](r8-fresh-install-drill-2026-12-11.md) recorded product finding P4: an
enrolled node that had qualified and run a machine could not be torn down by the tool
(`inventory_request_required` on `/var/lib/shapebox/workspace`), and a reinstall on that host was
refused. #1044 ([CKP-120](../security/findings-register.md#ckp-120)) fixes it: the planner
attributes a drained workspace as `drain_verified_retained` and keeps it in place. This run checks
that fix on a real node. It follows the [runbook](../runbooks/r8-fresh-install-drill.md) step 10
flow for releases with #1044: plan, check, apply, verify, then reinstall.

## Verdict

**PASS. P4 is fixed on a real node.** On a fresh VM, the node was installed with the full
configuration (automatic qualification, smoke profile, runtime, managed forwarding). It enrolled
and qualified, then ran one machine, which was stopped and deleted with the typed commands. After
a reboot, the teardown plan was `planned` and applicable with nothing unattributed. The workspace
was attributed `drain_verified_retained` and retained. Check, apply and verify passed. The anchors
and the receipt carry the new kinds, and the workspace was unchanged. A reinstall with
`service-plan` and `service-apply` on the same host then succeeded. The new node was `Ready` about 24 s
after the apply started, running over the retained workspace. There were no drop-ins, no hand repairs and
no refusals, and every old-name sweep was 0.

The reinstall needs **a new enrollment ticket, which reserves a new node ID**. The old node record
stays in the control plane, cordoned and not revoked (see [observations](#observations)).

## What was tested

- **Commit under test:** `8c11f9920d8cffe07971a1372f3f9971ba318725` (`codex/network-retention-integration`).
  In the build clone it has these merge commits as ancestors: #1034 `0669a1ae`, #1037 `b743de7b`,
  #1038 `37297167`, #1040 `8621f9c4` and #1044 `5653269b`
  ([`release-build.sh`](evidence/r8-p4-confirmation-2026-12-11/release-build.sh)).
- **Release:** `v0.0.0-drill.1`, format 4, product `shapebox`, source commit as above. It was built
  with `cmd/release-build` in a `golang:1.27.3` container on the lab host, from a clean clone of the
  public repository. It was signed with a disposable Ed25519 test key, which has since been deleted.
  Key ID `06c963c9269eb4fa55f2f62725ab8bbd6c88505359980e1fb3f8e2cd249560c4`, archive SHA-256
  `19415e3c7a2498681f9451077de010283eb5f7acf6e5d6c7280eb50c041ad60f`.

  | Binary | SHA-256 | Same as the second drill |
  |---|---|---|
  | `bin/control-plane` | `73604ff668591e0aa3a28677b76b01e1c6d622338b8ad11d5fd772a1d250bc78` | yes |
  | `bin/control-plane-recovery` | `0e4b91d5e71abf7e3aefd6f34b313702985b6e61cd2a2f2e5cd0aa1c8227fa47` | yes |
  | `bin/guest-agent` | `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff` | yes |
  | `bin/node-agent` | `620cbacc587757f28566de78da21b521023fa2c5b0fa5957bc3a9dd55ed6d5ef` | yes |
  | `bin/shapebox` | `709bbd0ca5004aea078f1e175e656abbc58431a9a05a5aed1adf4f2a11be6f3b` | **no** (it carries the teardown planner that #1044 changed) |

- **Runbook:** `docs/runbooks/r8-fresh-install-drill.md` at the commit under test, steps 1-11. Step 12
  (Compose) was not run.
- **VM:** `shapebox-drill-04`, made by [`provision.sh`](evidence/r8-p4-confirmation-2026-12-11/provision.sh)
  (the second drill's script with another name). It ran Ubuntu 24.04.5 with kernel
  `6.8.0-155-generic` after updates and systemd `255.4-1ubuntu8.19`. It had 8 vCPU
  (`host-passthrough`), 12 GiB of memory, a fresh 40 GiB qcow2 OS disk and a fresh 40 GiB raw data
  disk. The data disk was XFS with `reflink=1`, mounted `prjquota` at `/var/lib/shapebox` as
  `root:root 0700`. The neutral hostname was `shapebox-drill-04`. The VM got its updates, then had
  unattended upgrades disabled and was rebooted before step 2.
- **Inputs:** Firecracker and jailer 1.16.0 from the upstream archive (SHA-256 `bd04e269…2e92d6`, file
  digests checked) and guest kernel `vmlinux-6.1.155` (`e20e46d0…3d4f2`). The root and data images
  were built on the VM from the release's `bin/guest-agent` with the first drill's
  `guest-image-build.sh`, in a private tmpfs. Their digests are `linux-root.ext4` `6c437a4e…84dc`
  and `linux-data.ext4` `93016547…ef17`. All of them were placed in `/var/lib/shapebox/drill-inputs`
  ([`s-inputs.sh`](evidence/r8-p4-confirmation-2026-12-11/scripts/s-inputs.sh)). The runtime
  shape was the M5 minimal one (1 vCPU, 512 MiB, digest `0881026e…c44c1`).

Steps 1-9 used the second drill's command files unchanged, apart from the hostname. Steps 10 and
11 used new files that follow the runbook's step 10 for releases with #1044
([`scripts/`](evidence/r8-p4-confirmation-2026-12-11/scripts/)). The commands were sent over SSH
from the lab host with [`vm.sh`](evidence/r8-p4-confirmation-2026-12-11/vm.sh).

## Results per step

| Step | Result | Evidence | Notes |
|---|---|---|---|
| 1. Release | **pass** | `drill04-step01-release.log` | Both verifiers passed with absolute paths, and extract passed. The manifest lists the four `share/` files, with old-name count 0 |
| 2. Clean-host baseline | **pass** | `drill04-s02-baseline.log` | Only `var-lib-shapebox.mount` and `/var/lib/shapebox`; sweep 0, 4 mounts |
| 3. Control plane | **pass** | `drill04-s03-cp.log`, `-s03b-bootstrap.log` | Migrated, `Shapebox control plane is serving`; 238 `shapebox_` metrics and 0 old; admin created with one `POST /v1/bootstrap` from the VM |
| 4. Scheduled backup | **pass** | `drill04-s04-backup.log` | `success: true`; the hook saw the four `SHAPEBOX_BACKUP_*` names; `old_names` empty |
| 5. Node install, qualification | **pass** | `drill04-s05a…d` | `PreflightPassed`; the plan has `True True`; `SplitServicesRunning` with no drop-in; `RestrictSUIDSGID=no`, `NRestarts=0`; `Validating`, then `Ready True True` 20 s after the policy |
| 6. Workload | **pass** | `drill04-s06-workload.log` | Capacity and quota applied; create watched to `succeeded`; running; veth alias `shapebox:<id>`, both locks `root:shapebox 0600`, `ac-persistent-<id>`, one runtime cgroup |
| 7. Running sweep, stop, delete | **pass** | `drill04-s07-running.log` | Sweep 0 (1 unfiltered journal line, the frozen backup tag); stop watched to `succeeded` **before** the delete was requested; delete to `succeeded`; host objects gone |
| 8. Node reboot | **pass** | `drill04-s08a.log`, `-s08b.log` | All four units active with no manual start; node `Ready`; sweep 0; boot ID changed; mount ID `48` both times, UUID equal |
| 9. Diagnostics, console tail | **pass** | `drill04-s09.log` | Both diagnostics files are `shapebox-diagnostics/v1` with `old_names` empty; the console has only the R9 guest strings |
| 10. Cordon, stop | **pass** | `drill04-s10a.log` | `"mode":"cordoned"` (the node had a capacity row); node and helper `inactive` |
| 10. Plan | **pass** | `drill04-s10a.log`, `-s10b.log` | Both plans `planned`, applicable, unattributed 0; the workspace is `drain_verified_retained` and retained |
| 10. Check, apply, verify | **pass** | `drill04-s10c.log` | `checked`, `applied` (11 archived, 20 steps, forwarding `rolled_back`), `verified` (19 checked, no problems) |
| 10. Anchors, receipt | **pass** | `drill04-s10c.log` | 4 anchors; owner kind `shapebox-node-teardown-anchor`; receipt kind `shapebox-node-teardown-receipt`; units and paths gone; account kept; workspace `diff` empty |
| 10. Reinstall | **pass** | `drill04-s10d.log`, `-s10d2.log` | New ticket and new node ID; plan and apply succeeded (`SplitServicesRunning`, `replayed False`); new node `Ready True True` 20 s later |
| 10. Control-plane removal | **pass** | `drill04-s10e-s11.log` | Units stopped again; control-plane units `inactive`/`disabled` |
| 11. Sweep after teardown | **pass** | `drill04-s10e-s11.log` | Sweep 0; 4 anchors; no archived or teardown file has an old name |
| 12. Compose | **not run** | | Outside the Linux window; not part of P4 |
| 13. Record, cleanup | **pass** | this report | VM, disks, pool and artefacts deleted |

### 10. Teardown (enrolled node that qualified and ran a machine)

```text
$ shapebox user node-maintenance-set … --node 4fd06564… --from active --to cordoned
{"node_id":"4fd065647a132fb43c5a7b18d36b1415","mode":"cordoned","sequence":2,…,"replayed":false}
$ systemctl stop shapebox-node.service shapebox-helper.service      → inactive, inactive
$ shapebox node teardown-plan --install-plan /root/service-plan.json --output /root/teardown-plan-0.json
{"status": "planned", "plan_sha256": "f582e49e…a518", "applicable": true, "shape": "complete", "enrollment": "enrolled",
 "objects": 47, "actions": 20, "unattributed": 0, "cp_binding": "unbound", "scope": "drained_archive_t3_lab_only"}
shapebox-node-teardown-plan shapebox-drill-04 <machine_id_hash> c0b8e5a3…8f2e enrolled 4fd065647a132fb43c5a7b18d36b1415
$ (decision record, kind shapebox-node-teardown-decision, enrolled, typed_teardown_completed; root:root 600)
$ shapebox node teardown-plan … --decision /root/teardown-decision.json --output /root/teardown-plan.json
{"status": "planned", "plan_sha256": "ab6f7652…a6e8", "applicable": true, "shape": "complete", "enrollment": "enrolled",
 "objects": 47, "actions": 20, "unattributed": 0, "cp_binding": "decision_record", …}
shapebox-node-teardown-plan True decision_record
/var/lib/shapebox/workspace drain_verified_retained retain drain verifier passed; every path in a family the inventory reader
  accepts; retained in place without an inventory request: owners 1 (completed deletes 1, loss accepted 0); qualification lane
  present; qualification provenance present; tree sha256 afd584e4…bc0c
/var/lib/shapebox/workspace/qualification drain_verified_retained retain enrolled node: qualification lane (operations and runs
  only, runs empty) retained in place; drain verifier passed; retained with the workspace (Q1)
/var/lib/shapebox/workspace/qualification-provenance drain_verified_retained retain enrolled node: qualification provenance
  captures retained in place; drain verifier passed; retained with the workspace (Q1)
retained: ['/var/lib/shapebox/workspace', 'account:shapebox:61002']    refused: None    unattributed: []
```

The workspace held one fleet owner (`fleet/<owner>/persistent-deletions` and so on), the
qualification lane, provenance captures, `persistent-network` records and
`runtime-base-profile.json`. Before #1044 the same layout gave `inventory_request_required`. The
plan was made after the reboot of step 8, so P3's fix is shown again: the boot ID changed and the
mount ID stayed `48`.

```text
$ shapebox node teardown-apply --check --plan … --plan-sha256 ab6f7652…a6e8 --confirm shapebox-drill-04 …
{"status": "checked", "cp": "cp_unverified", "use": "lab_drill", "scope": "drained_archive_t3_lab_only"}     rc=0
$ shapebox node teardown-apply …
{"status": "applied", "receipt": "/var/lib/shapebox/service-teardown/ab6f7652…/receipt.json", "archived": 11, "steps": 20,
 "forwarding": "rolled_back", "cp": "cp_unverified", …}                                                       rc=0
$ shapebox node teardown-verify --receipt /var/lib/shapebox/service-teardown/ab6f7652…/receipt.json
{"status": "verified", "checked": 19, "problems": []}                                                       rc=0
anchors (each .shapebox-node-teardown-ab6f7652…a6e8):
  /etc:              .owner.json 009-shapebox-services 010-shapebox-helper.service 011-shapebox-node.service
                     012-shapebox-helper.service 013-shapebox-network.service 014-shapebox-node.service
  /opt:              .owner.json 015-shapebox-services
  /var/lib:          .owner.json 016-shapebox-node
  /var/lib/shapebox: .owner.json 017-service-agent 018-service-network 019-service-install
owner record: {"version":1,"kind":"shapebox-node-teardown-anchor","plan_sha256":"ab6f7652…","root":"/etc"}
receipt kind: shapebox-node-teardown-receipt
receipt steps: unit_stop 2, reset_failed 3, verify_stopped 1, forwarding_rollback 1, unit_stop_oneshot 1, archive 11, daemon_reload 1
$ systemctl list-unit-files | grep -E 'shapebox-(node|helper|network)'          → (nothing)
$ ls -d /etc/shapebox-services /opt/shapebox-services /var/lib/shapebox-node /run/shapebox-helper   → all four absent
$ getent passwd shapebox                                                         → retained
$ ls -lnR /var/lib/shapebox/workspace | diff /root/workspace-before.txt -        → (nothing), rc=0
$ ls -d /var/lib/shapebox/service-install                                        → absent (archived as 019-service-install)
```

Unlike pass E of the second drill, this node had managed forwarding. So the apply also rolled back
forwarding and archived `shapebox-network.service` and `DATA/service-network`.

### 10. Reinstall on the same host

```text
nodes before: 4fd06564… lab Ready smoke True policy True    (the torn-down node; its last heartbeat was 15:46:39)
DATA/service-agent: absent (archived)
$ shapebox user enrollment-ticket … --pool lab --request enroll-drill-2 --ttl-seconds 600 --output …   → rc=0
new reserved node id ac7df713b1b2ba93cf25dfd51fc394e3 (old 4fd065647a132fb43c5a7b18d36b1415)
/etc/shapebox-input/node.json expected_node_id set; /etc/shapebox-input/runtime-trust.json node_id set; ticket file replaced
$ shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan-reinstall.json
rc=0; old-name count 0; plan_sha256 7bcf51dc…9261
$ shapebox node service-apply --plan /root/service-plan-reinstall.json
SplitServicesRunning node active enabled '' helper active replayed False                    rc=0
shapebox-network, -helper, -node: active, NRestarts=0
15:47:31 Validating False False / 15:47:41 Validating False False / 15:47:51 Ready True True
4fd06564… lab Ready smoke True policy True
ac7df713… lab Ready smoke True policy True
```

- **No `split service installation requires explicit recovery`.** The first install's journal had
  been archived, so the fresh plan applied.
- **A new enrollment ticket was used, as the runbook says.** The run did not try the old ticket.
  The teardown archived `DATA/service-agent`, which held the node's key, CSR and certificate, so the
  new agent has no identity and must redeem a ticket (`enroll` in `internal/nodeclient/client.go`).
  The step 5 ticket had already been redeemed by a node that then qualified. A used ticket is
  replayed only for the same CSR hash while the node is still `Validating`
  (`internal/enrollment/store.go:242-257`), so a new agent key gets a conflict. That the old ticket
  would be refused is a reading of the code, not something this run observed. A new ticket reserves a new node ID, so `node.json` and `runtime-trust.json` must name
  it. The runbook did not say so; that is added in this PR (RB17).
- **The retained workspace was reused, not reset.** The helper qualified the new node over it. The
  old owner's `fleet/<owner>` tree was untouched. The new qualification added one operation intent
  and receipt, one provenance capture and acceptance, and one set of `persistent-network` records
  (the `diff` in `drill04-s10d.log`, with IDs masked).
- After the reinstall, both units were stopped again and the control plane was stopped and
  disabled, as the runbook says.

## Old-name sweeps

The sweep is the runbook block verbatim ([`lib.sh`](evidence/r8-p4-confirmation-2026-12-11/lib.sh)).
Counts are in [`sweeps.txt`](evidence/r8-p4-confirmation-2026-12-11/sweeps.txt). Every `mounts.txt`
lists `/`, `/run`, `/sys/fs/cgroup` and `/var/lib/shapebox`.

| Sweep | State | names | units | kernel objects | environment | journal (filtered) | netns objects | journal (unfiltered) | find errors |
|---|---|---|---|---|---|---|---|---|---|
| `baseline` | clean host | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `running` | one machine running | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `rebooted` | after the node reboot | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `torn-down` | after apply and verify, the reinstall, units stopped, control plane disabled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Classified residue, all in the runbook's frozen table:

| String | Where | Class |
|---|---|---|
| `agents-cloud-control-plane-backup-status-v1`, `-backup-verification-v1` | backup `status.json` and record; one journal line before the reboot | frozen (backup format tags) |
| `agents-cloud-linux`, `Agents Cloud Linux guest control`, `Agents Cloud guest file streaming` | guest console tail | guest side, R9 |

Every other check came back empty. The content checks of step 7 (configuration, units and the
data-directory JSON), both observers, the diagnostics, the console after `frozen.sed`, the anchors
and the teardown files all had no old name. The teardown plan, decision, anchor, receipt and
diagnostics kinds are all `shapebox-*`. **No name finding.**

## Findings

**No product finding.** P4 is fixed as described above. No step refused.

### Doc and runbook findings

| ID | Where | What was missing | In this PR |
|---|---|---|---|
| RB17 | runbook step 10, reinstall | The runbook says to make a new ticket, but not that it reserves a new node ID. `expected_node_id` in `node.json` and `node_id` in `runtime-trust.json` must be set to that ID. It also did not say that the old node record stays, cordoned and not revoked, and stays listed `Ready` until its last heartbeat is 2 minutes old. Nor did it say that the new qualification writes to the retained workspace, so the workspace `diff` holds only before the reinstall | paragraph added |
| RB18 | runbook status and PR table | #1044 was not marked merged, and the status did not mention this run | updated |

### Observations

- **The torn-down node stays `Ready` for up to 2 minutes.** At 15:48:15 the old node, torn down at
  15:47, was still listed `Ready`, with its last heartbeat at 15:46:39. The `node_inventory` view
  computes `linux_smoke_current` from a heartbeat less than 2 minutes old
  (`migrations/0008_qualification_retirement.sql`), so the state would fall to `Validating` after
  that. This run did not watch it happen, because the control plane was stopped at 15:48:15. The
  node was cordoned, so no placement could use it. Teardown is `cp_unverified` by design: revoking
  the node (`shapebox user node-revoke`) is a separate control-plane step, and this run did not do
  it.
- **The reinstalled node is a new node.** After the reinstall the control plane holds two node
  records for one host: the old one (cordoned, its machine deleted) and the new one. The workspace
  keeps the old node's fleet owner directory.
- The second drill's runbook findings held: absolute release paths (RB12), images on the data
  filesystem (RB14), and the cordon succeeding once a capacity row exists (D6).

## Not exercised

- **Teardown of the reinstalled node.** The node that came up over the retained workspace, with two
  qualification histories and the old owner, was not torn down again.
- **The old ticket on reinstall.** It was not tried; see the reinstall section.
- **Revoking the old node** in the control plane, and the old node's state falling to `Validating`
  after its heartbeat aged out.
- **A `loss_accepted` workspace,** where a machine was stopped but not deleted. The runbook says this
  is not covered.
- **A teardown after a mount ID change.** The mount ID stayed `48` across the reboot.
- **P2's never-enrolled path (#1037).** No install failed.
- **Step 12 (Compose),** and the runbook's own "does not cover" list.

## Host state after the run

- `shapebox-drill-04` was destroyed and undefined. Its directory, with the OS and data disks, seed
  image, domain XML and drill SSH key, was removed, and so was the storage pool libvirt had defined
  for that directory. The lab-host work directory was also removed: source clone, release output,
  disposable signing key, publisher key, logs and helper scripts. The build container was `--rm`.
  No domain, pool, volume, container or file of this run is left. No labci run or labci network was
  used.
- Lab host free space on `/`: **147 GiB before** (15:36 UTC), 142 GiB with the VM, **146 GiB after**
  (15:48 UTC). Everything this run created was removed. The 1 GiB gap is not explained: four labci
  containers of another task and other projects' services ran during the window, and the shared Go
  module and build cache volumes that the release build used were not measured.
- Linux time used: 15:36-15:49 UTC, about 13 minutes of the approved hour.
- lab01 (off), lab02, `agents-cloud-lab-1`, other projects' VMs and containers, and other agents'
  labci networks were not touched. The cloud base image was read from its existing location and not
  changed.

## Evidence

[`evidence/r8-p4-confirmation-2026-12-11/`](evidence/r8-p4-confirmation-2026-12-11/) holds the
provision and build scripts, `vm.sh`, `lib.sh`, `sweeps.txt`, one `drill04-*.log` per step and
`scripts/` with the exact command files. The machine-ID hash, the ticket ID and MAC addresses are
masked. The logs hold no ticket, key, password, database URL, bootstrap token or lab address.
Passwords were generated on the VM and never printed.
