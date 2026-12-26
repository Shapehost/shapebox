# Typed teardown of failed node installations (design, CKP-02)

Status: **Proposed; slices T0–T2 implemented** ([#746](https://github.com/Shapehost/shapebox/pull/746));
**slice T3 code and local tests implemented ([#760](https://github.com/Shapehost/shapebox/pull/760)), lab drill pending.**
The design was merged as Proposed in #741 and the text below is unchanged. #746 adds the
T0 fact tests, the read-only planner `internal/nodeteardown` and
`shapebox node teardown-plan` (J, P, D and R attribution). #760 adds `teardown-apply` and
`teardown-verify` (§3.4). They stop, `reset-failed` and check the helper cgroup, roll back
forwarding, archive by `renameat2(RENAME_NOREPLACE)` into one anchor per root (`/etc`,
`/opt`, `/var/lib`, `DATA`), keep a step journal that resumes, and write a receipt. The CP
step is the §3.6 b decision record (or, for a never-enrolled install, the ticket
cancellation record). It is accepted **only with `use: lab_drill`**, and the receipt reports
`cp_unverified`: Q4 decided 2026-12-05 (U3); production use is a code slice after the T3 lab drill. K/E attribution, the CP half and purge
(T4–T8) are not implemented; their remaining questions are in §8. The operator pages are
[node teardown plan](../operator/node-teardown-plan.md) and
[node teardown apply](../operator/node-teardown-apply.md). Several decisions belong to the
human owner. §8 lists them, and every section that depends on one marks it **HUMAN**.

Base: `codex/network-retention-integration` at `c8c1e6b9` (after #723 and #739). Unpinned
`path:line` citations name current lines; one followed by "at `<commit>`" keeps that commit.

Finding: [CKP-02](../security/findings-register.md#ckp-02), "No reviewed teardown for failed
installations; bespoke per-run tools" (high). The register's next action is "generic typed
teardown/decommission for failed node installations". This is also the follow-up that the
INS-01 design proposes as "r5 teardown or product uninstall"
(`docs/design/node-service-upgrade.md:1082-1083`). Sources read: the CKP-02 row and its three
reports, `docs/operator/uninstall.md`, `docs/operator/nodes.md` (revocation, re-use),
`docs/runbooks/node-ca-replacement.md` §3.4 and §5.1 (#720), `docs/lnx-01-interrupted-create.md`,
the reboot-inventory documents, the INS-01 design, the LNX-18, SEC-16 and SEC-65 rows, and
the code cited below.

## Summary

- **Today.** The product has no teardown or uninstall
  (`docs/operator/uninstall.md:3-6`, `docs/operator/known-gaps.md:62`). Each failed lab
  installation was removed by a new one-run tool that hard-codes one host, one boot and one
  installation: `internal/d03teardown` (PR #330, #337, #341), `internal/m3teardown`
  revisions r2, r3 and r4 (the last also bound by `cmd/lab-m5-teardown`), the secret purges
  `internal/m3purge` and `internal/m5purge`, and the Python e604 archive executor
  (`scripts/lab/recover_retained_e604.py`). Every new failure needed a new reviewed tool, and
  each one blocked the lab for about a day.
- **What the tools share.** Each one plans, then applies a reviewed plan digest:
  - an exact allowlist, never a pattern;
  - a process guard and a stop bound to observed unit identities;
  - the product's same-boot forwarding rollback;
  - archiving by `renameat2(RENAME_NOREPLACE)` into root-only anchors on each filesystem,
    so inodes and bytes are kept;
  - per-step records, so a re-run resumes;
  - an absence check and a receipt.

  A separate purge removes secrets from the archive, using only the teardown's own records.
  What changes from run to run is the **inventory**, and a person typed it in by hand each
  time.
- **Where attribution is weak.** The install journal writes `intent.json` before any file
  (`internal/serviceinstall/apply.go:210`). It records each file's identity only in
  `complete.json`, after the health check (`internal/serviceinstall/apply.go:281`). So a
  *failed* install, the case CKP-02 is about, has an intent and no file records. The runtime
  workspace has a typed read-only reader, the reboot inventory
  (`internal/hostruntime/reboot_inventory.go:272`), but it still refuses many families. Kernel
  objects made before a create's prepared record have no pinned identity (LNX-18).
- **Proposal.** Add `shapebox node teardown-plan` → `teardown-apply --plan-sha256` → receipt,
  plus `teardown-verify` and a later `teardown-purge`. It is one typed model, in the shape of
  the INS-01 upgrade plan and apply. Every object it touches has a typed **attribution**
  (§3.2): a journal record, the reviewed plan, an accepted reboot-inventory graph, or a pinned
  kernel identity. The planner refuses anything it cannot attribute and names it. It never
  deletes by pattern. Its default disposition is archive, not delete. It takes the installer
  lock, writes a step journal, resumes after a crash, and re-checks every identity before it
  acts. Control-plane reconciliation comes **first**: typed workload teardown, then a
  readiness check. Revocation comes **last**, with reason `decommission`, because a revoke
  releases no holds (`docs/operator/nodes.md:127-128`) and holds left on a revoked node have
  no release path (`internal/machines/observability.go:228-230`). An install that failed before
  its ticket was redeemed has no node row; it cancels the ticket instead (§3.6).
- **Frozen material is untouched.** The one-run tools, their pins and the r4 `TEARDOWN_SHA`
  stay as they are, and they remain the only tools for their own runs. The new package does
  not import them. §4 maps each of their features onto the generic model.
- **LNX-18.** Seen from a whole installation with its helper unit stopped, an orphan network
  object is attributable **by name**, under conditions the plan can check (§5). That is still
  the by-name removal rule that LNX-18 leaves to a human, so the model only implements it
  behind that decision. A pinned identity recorded before `netns add` would make it
  attributable by identity instead.
- **Slices.** T0–T3 need no decision: facts pinned by tests, a read-only planner, and the
  apply/verify for a **drained** installation with everything archived. T3's CP interlock is
  a reviewed decision record reporting `cp_unverified`; Q4 was decided 2026-12-05 (U3), and using it on production
  nodes is a code slice after the T3 lab drill. T4–T8 wait on the questions in §8.

## 1. Today

### 1.1 What an installation creates, and which tool removes it

"Installer" means `serviceinstall.Apply` (`internal/serviceinstall/apply.go:108`). "Helper"
means the helper process the installer starts. "Lab" means the lab front ends
(`scripts/lab/m3_lab02_install.py`, `scripts/lab/m5_lab02_install.py`) and their fixtures.
Removers: **d03** = `internal/d03teardown`; **m3** = `internal/m3teardown` r2/r3; **r4** = its
M5 revision; **purge** = `internal/m3purge`/`internal/m5purge`; **e604** =
`scripts/lab/recover_retained_e604.py`; **OPS-36** = the manual `mv` sequence in
`docs/runbooks/node-ca-replacement.md` §5.1.

| Object | Created by | Evidence of ownership today | Removed by |
|---|---|---|---|
| Units `shapebox-{helper,node}.service`, optional `shapebox-network.service`, enablement links | Installer, exclusive writes (`internal/serviceinstall/apply.go:506`, `internal/serviceinstall/apply.go:502-504`; enable `:264-268`) | Plan bytes (`Plan.NodeUnit`, `Plan.HelperUnit`); per-file record in `complete.json` only on success | d03, m3, r4, e604 (archive); OPS-36 (`mv`) |
| `/etc/shapebox-services/` (`node.json`, `ticket`, `helper.json`, `preflight.json`, trust, optional `network.json` and publication credentials) | Installer (`internal/serviceinstall/plan.go:26`, `internal/serviceinstall/apply.go:215-228`) | Same | d03, m3, r4, e604, OPS-36 |
| `/opt/shapebox-services/releases/<sha256>/node-agent` | Installer (`internal/serviceinstall/plan.go:27`, `internal/serviceinstall/units.go:11`) | Same, plus the agent pin in the plan | d03, m3, r4, e604, OPS-36 |
| `DATA/service-install/` (`intent.json`, `complete.json`) | Installer (`internal/serviceinstall/apply.go:148`, `:210`, `:281`) | Is itself the ownership proof; replay accepts exactly two files (`internal/serviceinstall/replay.go:68-76`) | d03, m3, r4, e604, OPS-36 |
| `DATA/service-agent/` (identity and private key, certificate, sequence, command inbox, journals, `revoked.json`) | Installer creates the directory (`internal/serviceinstall/apply.go:149`, `:215-234`); node agent fills it | Directory record in `complete.json` (`internal/serviceinstall/apply.go:239`); contents are node-agent records | d03, m3, r4 (archive), purge (secrets); OPS-36 |
| `DATA/service-network/` and the forwarding sysctls | Installer forwarding transaction (`internal/serviceinstall/forwarding.go:173`) | Journal per boot; rollback is a product command (`internal/serviceinstall/forwarding.go:138`, `cmd/shapebox/services.go:28-35`), same boot only | d03, m3, r4 run `network-recover`, then archive; OPS-36 runs it by hand |
| `/var/lib/shapebox-node` bind target | Installer (`internal/serviceinstall/apply.go:315`, `:243`) | Record in `complete.json` | d03 (optional entry), OPS-36 (`rmdir`) |
| `/run/shapebox-helper/` | systemd `RuntimeDirectory=` of the helper unit (`internal/serviceinstall/units.go:77`) | Removed by systemd at stop | none needed; d03 checks absence |
| Account `shapebox` 61002 | **Pre-provisioned**; the installer only verifies it (`internal/serviceinstall/account.go:25-34`, `docs/operator/uninstall.md:54`) | None: not the installer's | d03 and m3 run `userdel`/`groupdel` (`internal/d03teardown/teardown.go:1803`) |
| Reboot-recovery state directory and parents | **Pre-provisioned**; verified by record (`internal/serviceinstall/reboot_recovery.go:104-119`) | Plan records | none |
| Runtime workspace (`fleet/`, `persistent*`, `checkpoint-*`, `guest-*`, `persistent-network`, disks under `persistent-disks/`) | Helper (`internal/hostruntime/fleet.go:139`) | Typed records per family; reader `InspectRecoveryInventory` (`internal/hostruntime/reboot_inventory.go:272`) | d03 archives the managed run (`internal/d03teardown/spec.go:153`); r4 copies the lab filesystem; otherwise only typed deletion and recovery |
| Runtime UID/GID range (base + 1024) | Helper, as file ownership only (`internal/hostruntime/fleet.go:203`) | Range in the fleet limits | archived with the workspace |
| Delegated cgroups `…/shapebox-helper.service/{smoke,persistent}/<id>` | Helper (`internal/hostruntime/cgroup.go:3-6`) | Inode pinned in the prepared ownership record | systemd stop kills the unit's processes; typed deletion removes the directory (`internal/hostruntime/persistent_delete_linux.go:15`) |
| netns `ac-persistent-<id>`, veths `aco`/`aci`+10 characters, nft `acsm_`+10, pool `acpo`/`acpi`/`acpn_`, TAP | Helper (`internal/hostruntime/persistent_linux.go:142`, `:286`; `internal/hostruntime/network_linux.go:34`; `internal/hostruntime/network_pool_linux.go:83`) | Pinned only after the prepared record (`internal/hostruntime/persistent_linux.go:339`) | typed deletion and recovery; the LNX-18 window only by N3 recovery (`docs/lnx-01-interrupted-create.md:143-196`) |
| Lab only: loop-mounted XFS data filesystem, sshd fragment, extra service accounts, CP database and role | Lab installers | Lab install journal | m3, r4 (`internal/m3teardown/spec.go:1-16`, `internal/m3teardown/m5.go:3-20`, `internal/m3teardown/sql.go:1-20`) |
| CP: `nodes` row, node certificates, enrollment ticket, capacities, machines, reservations, checkpoint holds, artifact policies | CP | CP rows | **none on the CP**: revoke deletes no row; it sets state, records any accepted checkpoint-hold leak and withdraws the node's publication credential holders (`internal/enrollment/store.go:536-567`); d03 never issues SQL (`internal/d03teardown/spec.go:1-6`); m3/r4 dump and may drop a lab database |
| Certificates: node leaf (one hour), server and node CA pins in the config root | CP issues the leaf; installer pins the CAs | Leaf in `service-agent`; pins in the plan | archived with their directories; purge removes the private key |

Two gaps follow from this table. The product removes none of it, and the docs say so
(`docs/operator/uninstall.md:39-42`). The tools disagree about the account: the installer
never creates it, yet d03 and m3 delete it.

### 1.2 What the install journal proves, and when

`Apply` takes the installer lock, an exclusive `flock` on `DATA`
(`internal/serviceinstall/apply.go:133-137`, `internal/serviceinstall/platform_linux.go:53`).
Under the lock it re-observes the host (`internal/serviceinstall/apply.go:138-144`). It
refuses if any installation path exists (`internal/serviceinstall/apply.go:181-185`) or if a
foreign unit or drop-in exists (`internal/serviceinstall/apply.go:186-194`). It then writes
`intent.json` with only the plan digest and the account IDs
(`internal/serviceinstall/apply.go:210-212,289-297`). From that point on, "any error intentionally
retains intent and owned resources" (`internal/serviceinstall/apply.go:213-214`). Files are
created `O_EXCL` (`internal/serviceinstall/plan.go:380`) and recorded in memory
(`internal/serviceinstall/apply.go:360-383`). They reach disk only in `complete.json`, after
`daemon-reload`, start and health (`internal/serviceinstall/apply.go:252-284`).

So there are three shapes:

| Shape | Journal | What it proves about each path |
|---|---|---|
| **complete** | `intent.json` + `complete.json` | Device, inode, owner, mode and hash per file (`internal/serviceinstall/apply.go:41-49`) |
| **intent-only** (the CKP-02 case) | `intent.json` | Only that, under the lock, every planned path was absent and this plan's apply began. A path present now was created by this apply *or* by another root actor since |
| **upgraded** (after INS-01 U3) | plus `service-upgrade/` | Not defined yet; the frozen r4 refuses it (`docs/design/node-service-upgrade.md:900`) |

The intent holds only a digest, so a teardown of an intent-only shape needs the plan file
itself, and the plan's digest must equal the intent's. `ValidatePlan` recomputes that digest
(`internal/serviceinstall/plan.go:247`, `:344`). A plan fixes every path the installer would
write, and every byte **except two secrets**. Unit bytes and generated configuration come
from the plan (`internal/serviceinstall/apply.go:502-506`), and inputs are pinned by SHA-256
(`internal/serviceinstall/plan.go:58-61`). But the enrollment ticket and the publication
credentials are read at apply time with `protected.ReadSecret`, not pinned
(`internal/serviceinstall/apply.go:497`, `internal/serviceinstall/publication_config.go:137`).
Both are recorded with `noHash`, so `complete.json` has no `sha256` for them either
(`internal/serviceinstall/apply.go:506`, `internal/serviceinstall/publication_config.go:151`,
`internal/serviceinstall/replay.go:16-31`). The first d03 teardown stopped on exactly this:
its plan listed the ticket as `install_file_drift`
(`docs/reports/retained-d03-installation-teardown-2026-11-17.md:274-293`). The node
configuration and preflight file are derived from pinned *source* files
(`internal/serviceinstall/apply.go:436-448`), so the planner can only re-derive their bytes
while those sources still exist with their pinned hashes. Enablement links are made by
`systemctl enable` and are never recorded, not even in `complete.json`
(`internal/serviceinstall/apply.go:264-268`). That is the basis of "plan attribution" (§3.2).

### 1.3 What the runtime side proves

- A helper stop ends every microVM. The VMMs run in the helper unit's delegated cgroup
  (`internal/hostruntime/cgroup.go:3`, `internal/serviceinstall/units.go:73`). The unit sets
  no `KillMode`, so systemd's default `control-group` stop kills every process in it,
  orphan `ip` children included.
- The installer's drain verifier proves a workspace drained, or refuses with
  `ErrUpgradeRuntimeNotDrained` or `ErrUpgradeCheckpointDependency`
  (`internal/serviceinstall/upgrade_preflight.go:18-25`, `:33-42`).
- The reboot inventory reader is the only typed reader of a whole retained root. It accepts
  some families and refuses the rest, with a typed reason or `unsupported_family`
  (`docs/reboot-inventory-reader.md:9-31`). `TestRebootInventoryFamilyAuditCoversWriters`
  (`internal/hostruntime/reboot_inventory_family_audit_linux_test.go:121`) keeps that table
  complete. It is read-only. It was built for reboot retirement and authorizes nothing.
- The fleet directory is bounded at 2,048 entries (`internal/hostruntime/fleet_journal.go:132`).
  Terminal records of an old identity are never selected by the new one
  (`docs/runbooks/node-ca-replacement.md:565-581`).
- Interrupted-create recovery refuses the LNX-18 window unless it has an N3 attribution (the
  create's kernel intent or an operator evidence record); with one it removes the objects by
  derived name (`internal/hostruntime/persistent_recovery_interrupted.go:32-39`, `docs/lnx-01-interrupted-create.md:143-196`).

### 1.4 Control-plane side

- `node-revoke` requires `--confirm` with the same node ID and takes an optional reason
  (`cmd/shapebox/user_node_admin.go:48-49`). `RevokeWithReason` sets `Revoked` and records
  `node.revoke` with the reason in the same transaction
  (`internal/enrollment/store.go:482-568`, `internal/audit/actions.go:106`, `:270-278`).
- Revocation does not stop runtimes and does not release reservations
  (`docs/operator/nodes.md:127-128`). Checkpoint holds on a revoked node are counted
  separately, and "no receipt can release them" (`internal/machines/observability.go:228-230`,
  `:279-281`; CKP-104).
- The supported order is typed workload teardown first, then revoke
  (`docs/operator/uninstall.md:12-37`). The OPS-36 runbook follows it: evacuate or accept the
  loss, cordon, verify empty, revoke (§3.2–§3.4), and only then the host teardown (§5.1).
- A node agent that is down past its one-hour certificate can never acknowledge a revoke.
  r4 has a CP-only "dead node" form for exactly this case
  (`internal/m3teardown/m5_dead_node.go:3-30`). m3 accepts a reviewed
  `RevocationDecision` when typed revocation was not reached
  (`internal/m3teardown/teardown.go:180-197`).

### 1.5 What the one-off tools taught

| Lesson | Where |
|---|---|
| Plan writes a manifest; apply takes its digest; a re-run resumes from step records | `internal/d03teardown/teardown.go:810`, `:1126`, `:1043-1080` |
| Identity bound to host, VM UUID and boot; helper bound to PID and start ticks | `internal/d03teardown/spec.go:15-19`, `:57-58` |
| Exact allowlist of moves, with an optional flag and a mutation kind per entry | `internal/d03teardown/spec.go:122-154` |
| Archive anchor per filesystem, root-owned 0700, `.creating` owner record | `internal/d03teardown/spec.go:113-118`, `internal/d03teardown/teardown.go:1500` |
| `renameat2(RENAME_NOREPLACE)`, never unlink | `internal/d03teardown/rename_linux.go:13` |
| Refuse every symlink except a reviewed fixture list; the first d03 run refused a busybox link before writing anything | `internal/d03teardown/spec.go:157-164`; `docs/reports/retained-d03-installation-teardown-2026-11-17.md:9-12` |
| A secret input with no recorded hash (the ticket) shows up as drift; drift outside the runbook stops the operator | `docs/reports/retained-d03-installation-teardown-2026-11-17.md:22-25`, `:274-293` |
| Forwarding rollback only through the product command, same boot, then stop the oneshot unit | `docs/runbooks/node-ca-replacement.md:490-513` |
| A revocation that cannot be reached needs a reviewed decision record | `internal/m3teardown/teardown.go:180-197` |
| Secret purge is a later, separate step, derived from the teardown's own records | `internal/m5purge/spec.go:1-20`, `internal/m3purge/spec.go:1-10` |
| String-replacing a one-run tool for another run is unsafe | `docs/reports/network-741-terminal-failure-2026-11-16.md:23` |

## 2. Constraints

1. **No pattern deletion.** Every object is named by the plan with an attribution (§3.2).
   A glob or prefix match is never a reason to act.
2. **Fail closed on anything unattributed.** The planner lists unattributed objects under
   their own heading and produces no applicable plan while any remain. There is no override
   flag. The answer is a typed workload action, a reviewed evidence record (§5), or a
   follow-up slice.
3. **Archive by default.** Moving into anchors keeps evidence and makes the step
   reversible by hand. Deleting bytes is a separate purge, derived from the teardown
   receipt, like m3purge and m5purge.
4. **The same boot for forwarding.** Rollback stays the product transaction
   (`internal/serviceinstall/forwarding.go:138`). After a reboot the plan refuses forwarding
   with `forwarding_outside_contract`. It does not guess a rollback.
5. **Never adopt or signal workloads.** Like interrupted-create recovery, teardown never
   signals a VMM and never adopts a process. It stops the node and helper units through
   systemd, and only after the CP-side and local drain checks.
6. **One owner of the installer lock.** Teardown takes the same `flock` on `DATA` as the
   installer. So teardown, `service-apply` and a future `upgrade-apply` exclude each other.
7. **Hostile paths.** Every path is a plan constant or a `hostpath.Join` of validated
   components (`internal/hostpath/hostpath.go:74`, `:102`, `:114`). Every regular
   expression passes `hostpath.SafePattern` (`internal/hostpath/hostpath.go:136`). Every
   read opens without following a final symlink. The new package is inside the SEC-16 guard
   (`TestHostPathInventoryGuard`). It ships runtime hostile cases for every reader it adds,
   so it does not widen SEC-65.
8. **Frozen material.** REV_S3 (`3cadf7d1`), the r4 `TEARDOWN_SHA`, the one-run tools and
   their reports do not change (§4).
9. **No new authority.** Teardown runs as node root. A CP readiness statement (§3.6) is an
   interlock, as INS-01's authorization is, not a boundary against node root.

## 3. Proposal

### 3.1 Commands

```text
shapebox node teardown-plan   --install-plan FILE [--decision FILE] --output PLAN
shapebox node teardown-apply  --plan PLAN --plan-sha256 SHA --confirm HOSTNAME
shapebox node teardown-verify --receipt RECEIPT
shapebox node teardown-purge-plan / teardown-purge-apply   (slice T6, after the retention decision)
shapebox user node-decommission-status --node ID           (CP side, slice T5)
```

- `teardown-plan` is read-only. It writes only `--output`, exclusively.
- `teardown-apply` refuses unless the plan file hashes to `--plan-sha256` and `--confirm`
  repeats the hostname in the plan, the same idea as `node-revoke --confirm`
  (`cmd/shapebox/user_node_admin.go:48-49`). The confirmation UX is **HUMAN** (Q5).
- `teardown-verify` repeats every absence and archive check from the receipt. It writes
  nothing, so an independent observer can run it.

### 3.2 Attribution

Each planned object carries exactly one attribution. The planner tries them in this order.

| Class | Applies to | Proof required at plan **and** apply |
|---|---|---|
| **J** journal | Files and directories in `complete.json` | Device, inode, owner, mode and, where the record has one, hash equal to the record (as replay does, `internal/serviceinstall/replay.go:30-57`). The ticket and publication credentials have no hash (§1.2): they are attributed by identity alone and marked `secret` in the plan |
| **P** plan | Intent-only shape: each path the plan's apply would create | The plan's digest equals the intent's. The path is in the plan's derived path set. Its bytes equal the plan-derived bytes or the pinned hash; for the node configuration and preflight file that needs their pinned source files still present, otherwise the path is unattributed. The two secrets cannot be compared with anything: they are attributed by path, a regular root-owned `0600` file and inode only, marked `secret`, and never hashed into the plan. Owner and mode are as `Apply` sets them. Not a symlink. Its inode is recorded in the teardown plan and must be unchanged at apply. A planned path that is **absent** is recorded as `not_created` (apply stopped before it). A path present with **other** bytes is unattributed |
| **D** directory content | Contents of a J- or P-attributed directory that the installer created empty and a service fills: `DATA/service-agent/` (node agent), `DATA/service-network/` (forwarding) | The directory itself is J or P. It is archived by **one** rename of the directory, so its contents move with it and are never walked for deletion. The walk is read-only, for the receipt: no mount point or other filesystem inside, no device or FIFO, and each entry's identity listed. Symlinks inside are recorded, not followed and not refused. A compromised node agent controls these bytes, so the purge (T6) never follows a path or name read from them |
| **R** runtime | Runtime workspace content | Either the installer drain verifier passes (`internal/serviceinstall/upgrade_preflight.go:33-42`) and the inventory reader accepts the root, so every file belongs to an accepted family; or the workspace is absent. Any refused family makes the workspace unattributed. A root without owners is attributed without the reader when it holds only `runtime-base-profile.json`, `fleet/`, `persistent-network/` and, for a never-enrolled install only, the empty `qualification/` lane the helper's first start creates (`0700` root:61002, no entry; `internal/nodeteardown/workspace_linux.go`). **Changed 2026-12-11 (P4, [design](teardown-inventory-request.md) option C, accepted by the coordinator):** owners, an enrolled node's `qualification/` lane and its `qualification-provenance/` are also attributed without the reader, as `drain_verified_retained`: each directory has its writer's shape, and every owner is a completed machine delete unless the decision record says `loss_accepted`. Such a workspace is retained in place and never purged on that attribution. A supplied inventory request still decides owners, and is the only way to attribute a root child that needs the reader's content checks; without one that child is unattributed |
| **K** kernel | cgroups, netns, veth, nft table, TAP | An identity pinned in a prepared or launched ownership record (cgroup inode, netns inode) that equals the live object. Objects made before that record fall under §5 |
| **E** evidence | Only what §5 and Q2 allow | A reviewed evidence record, bound into the plan digest, in the shape of `RevocationDecision` (`internal/m3teardown/teardown.go:180-189`) |

Not attributed, and so refused: the account and the reboot-recovery directories
(pre-provisioned; Q3); lab-only objects (loop filesystems, sshd fragments, CP databases);
any path under the installer roots that is in neither the journal nor the plan, other than D content; any
`service-upgrade/` journal until INS-01 U3 defines its shape; and every symlink except the
enablement links whose target equals the installed unit path.

### 3.3 The teardown plan

Canonical JSON, version 1, strict decoder (unknown fields refused, as in
`internal/serviceinstall/plan.go:86-96`). Fields:

- `host`: machine-id hash, boot ID, data directory device, inode, mount ID and filesystem
  UUID. These are the fields of `sameHost` (`internal/serviceinstall/apply.go:105-107`), plus
  hostname. The mount ID and the device bind only within the recorded boot; across a
  reboot the UUID and inode decide (`CompareDataIdentity`, `internal/installer/host_identity.go`).
- `install`: shape (`complete` or `intent_only`), SHA-256 of `intent.json` and of
  `complete.json` (absent for intent-only), and the install plan digest.
- `cp`: the readiness statement digest, or the decision record digest (§3.6).
- `actions[]`, in apply order. Each has `kind` (`unit_stop`, `forwarding_rollback`,
  `unit_stop_oneshot`, `reset_failed`, `archive`, `daemon_reload`, `kernel_remove`), `object` (path or kernel
  name), `attribution` (J/P/D/R/K/E with its evidence), `identity` (device, inode, mode, owner
  and hash, or the kernel identity), and `disposition` (`archive`, `rollback`, `stop`,
  `retain` or `remove`). `remove` exists only for kernel objects in v1.
- `retained[]`: objects deliberately kept, with a reason. Examples: workspace disks under
  Q1, the account under Q3.
- `unattributed[]`: must be empty for the plan to be applicable. The planner still writes
  the file so the operator can review it, but marks it `applicable: false`.
- `digest`: over all of the above.

### 3.4 Apply

1. Linux root. Take the installer lock (Constraint 6). Re-observe the host, which must
   equal `host`. Same boot unless the plan has no forwarding and no kernel actions.
2. Create the teardown journal `DATA/service-teardown/<plan-sha>/`, write `plan.json`
   exclusively, fsync the directory and its parent. `service-apply` does not list this path
   (`internal/serviceinstall/apply.go:181`), so a completed teardown does not block a fresh
   install. A T0 test pins that.
3. Run each action as `steps/NN-<kind>.intent.json` → act → `steps/NN-<kind>.result.json`,
   both exclusive and fsynced. Before an action, re-check its `identity`. After it, check
   its postcondition.
4. Stop order: node unit, then helper unit, both through systemd. A failed install often
   leaves a unit `failed` or in its `Restart=on-failure` back-off
   (`internal/serviceinstall/units.go:30`, `:80`). Stop cancels the back-off, and a unit
   that is then `failed` with no process gets `reset-failed`, as d03 and m3 did
   (`internal/d03teardown/teardown.go:339`, `internal/m3teardown/spec.go:658`). Then
   require that the helper unit's cgroup subtree is unpopulated (`cgroup.events`
   `populated 0` on `DelegatedCgroupRoot`, which covers the delegated children,
   `internal/hostruntime/cgroup.go:3`) and `/run/shapebox-helper` is absent. Then roll back
   forwarding through `RecoverIPv4Forwarding` and stop the network oneshot
   (`docs/runbooks/node-ca-replacement.md:490-513`).
5. Kernel actions (K, and E under §5) go through the existing typed removers. Apply has no
   new removal code for kernel objects.
6. Archive with `renameat2(RENAME_NOREPLACE)` into one anchor per filesystem that holds a
   planned object, named by the plan digest. d03 needed four, `/etc`, `/opt`, `/var/lib`
   (for the bind target) and `DATA` (`internal/d03teardown/spec.go:113-118`). Each anchor has a `.creating` owner
   record, as in d03. A cross-filesystem move is refused. The r4 copy-then-verify of a lab
   filesystem is out of scope.
7. `daemon-reload`. Each unit must be `not-found` and `inactive` with no fragment path, as in d03's
   final check (`internal/d03teardown/teardown.go:1772-1779`).
8. Write `receipt.json`: the plan digest, each step's result, each archived object's old
   path, new path and identity, the forwarding result, and the CP digest. Fsync it.

**Idempotence and crash safety.** A re-run with the same digest reads the step records.
A step with a result is skipped after its postcondition is re-checked. A step with only an
intent is re-checked. If the observed state equals the post-state, apply writes the result.
If it equals the pre-state, apply acts. In any other state it stops with
`teardown_recovery_required` and changes nothing. That is the same rule as the INS-01
journal (`docs/design/node-service-upgrade.md:826-864`). A different digest while a journal
without a receipt exists is refused. **Dry run** is `teardown-plan` itself, plus
`teardown-apply --check`, which runs every identity check under the lock and stops before
step 2.

### 3.5 Hostile-path rules

- Path roots are plan constants: `configRoot`, `releaseRoot` and the unit directory
  (`internal/serviceinstall/plan.go:26-29`), and `DATA` from the install plan. Components
  from records (operation IDs, release digests) pass `hostpath.Component` or `ID` before
  any join.
- Every directory walk opens with `O_NOFOLLOW|O_DIRECTORY` from the parent's descriptor,
  and refuses mount points and other filesystems inside an archived tree (the
  `checkMounts` idea, `internal/d03teardown/teardown.go:555`).
- Every record is read through a bounded strict reader. Size limits are those of the
  inventory reader (`docs/reboot-inventory-reader.md:7`).
- SEC-65 hostile cases come with the code (T2/T3). They cover planted symlinks at each root,
  anchor and record path, hostile operation IDs in fleet records, a swapped inode between
  plan and apply, and a planted `.creating` anchor.

### 3.6 Control-plane reconciliation and ordering

Proposed order. Q4 (decided 2026-12-05, decisions brief U3) lets a reviewed decision record replace step b.

**A failed install may never have enrolled.** The CP creates the `nodes` row only when the
agent redeems its ticket (`internal/enrollment/store.go:306`). If the install failed before
the node agent redeemed (for example before `start`, `internal/serviceinstall/apply.go:269-274`),
there is no node to drain, cordon or revoke, but the ticket on disk is still a live,
single-use secret. The planner tells the two shapes apart by the node identity in
`DATA/service-agent/`. For the **never-enrolled** shape, steps a, b and d become one step:
cancel the unredeemed ticket with `shapebox user enrollment-ticket-cancel --reason withdrawn`
(`docs/operator/nodes.md:43-49`), and bind the cancellation (ticket ID and its
`reserved_node_id`) into the plan's `cp` block instead of a readiness statement. A ticket the
CP reports as redeemed while the host has no node identity is refused as unattributed.

a. **Typed workload teardown** through the CP (`docs/operator/uninstall.md:19-28`): stop and
   delete machines, delete or dispose of checkpoints, delete snapshots, cancel publications.
   Then cordon.

b. **Readiness.** `shapebox user node-decommission-status --node ID` (T5) returns a signed,
   short-lived statement. It says the node is cordoned and has no non-terminal machine,
   checkpoint, snapshot or publication, and zero unreleased holds of every kind in
   `RevokedNodeHoldKinds` and its siblings. `teardown-plan --decision` binds its digest.
   Without T5 (beta, or a dead CP), a reviewed decision record replaces it, as
   `RevocationDecision` does. The receipt then reports `cp_unverified`. Until T5, this
   record is the only form, so T3 ships it and always reports `cp_unverified`. Q4 (decided
   2026-12-05, U3) accepts the record; production use is a later code slice after the T3 lab drill.

c. **Host teardown** (`teardown-apply`). It stops the node agent itself, so no revocation
   has to reach the agent. That avoids the r4 dead-node problem.

d. **Revoke** with reason `decommission`. Revocation comes after the host teardown, so a
   failed teardown can still use a CP-reachable node for typed recovery. A revoke issued
   earlier is accepted: the plan then requires `revoked.json` in the archived state, or the
   dead-node form.

e. **Report** (T5). The CP records the receipt digest against the node row in a new
   append-only table, with an audit event `node.teardown.report` (SEC-07). Revoked-node
   holds are not released automatically. Releasing them on the strength of a receipt is a
   new CP authority, and that is Q6.

## 4. Subsuming the one-off tools without touching them

- `internal/d03teardown`, `internal/m3teardown` (r2, r3, r4), `internal/m3purge`,
  `internal/m5purge`, their `cmd/lab-*` binaries, `scripts/lab/recover_retained_e604.py`
  and every pin, report and runbook section stay byte-identical. They are the reviewed tools
  for their own runs, and r4's `TEARDOWN_SHA` pins one binary
  (`docs/runbooks/m5-lab02-installed-transition.md:2761`).
- The new code lives in a new package (working name `internal/nodeteardown`). A T1 test
  fails if it imports any of them, or if any of them imports it.
- A run those tools already tore down has no `service-install/` left. `teardown-plan`
  answers `no_installation` and writes nothing. A host where a one-off tool stopped
  part-way has its anchors and step records. The new planner treats anchors whose name it
  did not create as unattributed. So the new tool never continues an old tool's run.
- Feature mapping:

| One-off feature | Generic element |
|---|---|
| Hard-coded host, boot and helper PID | `host` block and unit identities observed at plan |
| `Allowlist()` and pinned hashes | `actions[]` from J/P attribution |
| Fixture-symlink table | Refused. A fixture tree is lab content, not an installation path |
| Helper unit restore (d03 `helper_unit_restored`) | Out of scope: a recovery helper is a lab artifact |
| Forwarding rollback then oneshot stop | Steps 4 and 5 of §3.4, unchanged |
| Account removal | Retained by default (Q3) |
| Revocation decision record, dead-node form | §3.6 b and d |
| CP database dump and drop (m3) | Out of scope: the product CP is not on the node |
| Lab filesystem copy and loop detach (r4) | Out of scope; refused as unattributed |
| Secret purge from the teardown records | `teardown-purge`, slice T6 |
| e604 / d03 "reviewed per run" | One reviewed tool; each run gets a reviewed **plan**, not a new tool |

- After T3 is drilled, a new one-run tool should need a written reason why the product
  tool cannot attribute the run. The register can then close CKP-02's "bespoke tools" half.

## 5. LNX-18 orphan network objects

LNX-18: a create killed between `netns add` (`internal/hostruntime/persistent_linux.go:286`)
and its prepared ownership record (`internal/hostruntime/persistent_linux.go:339`) leaves a
netns, a claim, a veth, an nft table, a TAP or a cgroup, and none of them has a pinned
identity. Names come from the operation ID (`internal/hostruntime/persistent_linux.go:142`,
`internal/hostruntime/network_linux.go:34`, `internal/hostruntime/network_pool_linux.go:83`).
The race: the `ip` child (`internal/hostruntime/runner_support_linux.go:54`) outlives the
helper. Since #865 it inherits the owner lock (`docs/lnx-01-interrupted-create.md:150-154`).

**Can the model attribute them?** Not by identity. By name, within one installation and
under conditions the planner can check:

1. The operation has a start intent in this installation's workspace and no prepared
   record. That is the W1 shape (`docs/lnx-01-interrupted-create.md:129-137`).
2. The helper unit is stopped and its cgroup subtree is unpopulated (§3.4 step 4). Systemd's `control-group` stop
   killed every process in the unit, the orphan `ip` child included (§1.3). The race in
   LNX-18 needs a live helper restarted on top of the orphan, and that cannot happen during
   teardown.
3. Same boot as the intent. Kernel objects do not survive a reboot, so after a reboot the
   window has nothing left to remove. The start intent records no boot ID
   (`internal/hostruntime/persistent.go:14-29`), so the plan must take the boot from the
   helper's journal or the installed-boot record. T0 pins which source is sound.
4. Each name is the exact derived name, not a prefix. No two operations in the fleet share
   the 10-character veth prefix. A collision is refused.
5. No other installation or tool on the host creates `ac`-prefixed objects. The process
   guard checks this, and so does `service-apply`'s one-installation rule. The guard cannot
   prove there is no *past* foreign tool, so this one condition needs **operator
   evidence**: a reviewed record that names the host and states that no qualification or
   lab-network fixture ran outside this installation since boot.
6. The live identities (netns inode, ifindex, nft handle, cgroup inode) are recorded in the
   plan and must be unchanged at apply. Review then approves exactly those objects.

Together these make an **E** attribution. Owner decision N3 (`docs/decisions-brief.md:292-297`)
accepted it for hosts that already have the window, and LNX-18 option (a) for new creates.
#865 implements both in the helper's explicit recovery: a new create writes a kernel intent
before `netns add`, and recovery removes the window's objects by derived name on that intent
or on an `UnpinnedCreateEvidence` record (`docs/lnx-01-interrupted-create.md:143-196`). T7 can
bind the same record into a plan. The interrupted intent stays the only record of the
operation, and the teardown archives it with the workspace.

## 6. Slices

Each slice is its own reviewed PR. A slice that adds a migration takes the next free number
at its implementation time. This design reserves none.

| Slice | Content | Decision? | Lab? | Tests |
|---|---|---|---|---|
| **T0** facts | Test-only. Pins: intent before files and records only in `complete.json`; the ticket and publication credentials recorded without a hash; the path set derived from a plan; a `DATA/service-teardown` path does not block `service-apply`; the helper unit's default `KillMode`; the boot source for §5.3 | none | source (root parts in the Colima VM) | each fails on a mutation of the cited code |
| **T1** model and planner | `internal/nodeteardown` types, strict reader and canonical plan; J and P attribution; `teardown-plan` read-only; the import-isolation test | none | source | golden plans for complete and intent-only fixtures; each unattributed class refuses; hostile cases (§3.5); the planner writes only `--output` (tree snapshot) |
| **T2** R attribution | Workspace through the drain verifier and `InspectRecoveryInventory`; an unsupported family is unattributed | none | source | per family: accepted, typed, generic; SEC-65 hostile cases for the new readers |
| **T3** apply and verify, drained, archive-only | §3.4 without kernel actions; forwarding rollback; receipt; `teardown-verify` | none for the code and the lab drill (account and disks retained by default; CP interlock is the decision record with `cp_unverified`, §3.6 b). Q4 decided 2026-12-05 (U3); production use is a code slice after the T3 lab drill | source + **lab** drill on a fresh lab02 install that was failed on purpose | crash at every step (before and after each record), then re-run reaches the receipt or `teardown_recovery_required`; real systemd in the disposable container; ≥ 15 named mutants (lock removed, identity re-check skipped, rename without NOREPLACE, fsync missing, wrong stop order) all killed |
| **T4** K attribution | Kernel objects pinned by ownership records, removed through the typed removers | none | source + lab | fake kernel side as in the LNX-01 matrices |
| **T5** CP half | `node-decommission-status` statement; receipt report table; audit event | Q6 (Q4 decided 2026-12-05, U3) | source (PG on the lab host) | authorization matrix; a statement voided by a placement; replay |
| **T6** purge | `teardown-purge-*` derived from the receipt, like m5purge | Q1 | source + lab | records-only derivation; drift refuses |
| **T7** E attribution (LNX-18) | §5 rule behind an evidence record | Q2 | source + lab | the W1 matrix points; prefix collision; non-empty cgroup; boot change |
| **T8** docs | `docs/operator/uninstall.md` procedure, `known-gaps.md`, OPS-36 §5.1 pointing at the product command | after T3 drill | — | link check |

## 7. Compatibility

- REV_S3 and older installations have the v1 install journal, and the planner reads it. No
  install path or journal byte changes. `service-apply` is unchanged apart from T0's
  test.
- An installation upgraded by INS-01 U3 has `service-upgrade/`. Until U3 defines that
  journal, the planner refuses it, as r4 does. U3 then adds a J-attribution adapter for it.
- `revs3frozen` is not changed. The CP half adds a table and an audit action. A REV_S3 CP
  never sees them, because only the new `shapebox` writes them.
- Lab hosts keep their lab installers. Their extra objects stay unattributed, so the lab
  either keeps using its one-off teardown or installs through `service-apply`.

## 8. Open human questions

Items marked **[security design]** decide security properties. The others are operational.

1. **Data retention on teardown.** Are runtime disks, checkpoint artifacts and snapshot
   bytes in the workspace archived (proposed: yes, always, in T3) and purged only by T6
   under an explicit retention period? Or may an "accept the loss" machine's disks be
   removed in apply? Who holds the archived private key and the ticket until purge, and for
   how long (the OPS-36 runbook says custody rules, `docs/runbooks/node-ca-replacement.md:544-546`)?
2. **[security design] LNX-18 by-name rule.** Accept the §5 conditions with an operator
   evidence record for hosts that already have the window? Or require LNX-18 option (a)
   first and leave such hosts fenced? Is condition 5 acceptable as an attestation?
   **Decided 2026-12-05 (decisions brief N3): both.** Option (a) for new creates, and the
   §5 conditions with an operator evidence record for hosts that already have the window;
   condition 5 is accepted as an attestation. The helper's explicit recovery implements the
   rule in [#865](https://github.com/Shapehost/shapebox/pull/865)
   ([LNX-01 doc](../lnx-01-interrupted-create.md#windows-w1-and-w2-owner-decision-n3)): the
   record is `UnpinnedCreateEvidence`, drafted read-only by
   `shapebox node runtime-recover-evidence`. T7 can bind the same record into a plan.
3. **The account.** The installer never creates `shapebox` 61002, yet d03 and m3 removed
   it. Should teardown retain it (proposed), remove it behind a flag, or never touch it?
4. **[security design] CP reachability.** Must `teardown-plan` bind a CP readiness statement
   (T5), or may a reviewed decision record replace it for a dead CP or dead node (proposed
   for beta: yes, with `cp_unverified` in the receipt)? Revoke after the host teardown
   (proposed), or before, as the OPS-36 runbook does today? **Decided 2026-12-05 (decisions brief U3): the proposals.**
5. **Destructive confirmation UX.** `--plan-sha256` plus `--confirm HOSTNAME` (proposed)?
   Or also a typed phrase, a second operator, or a CP-issued one-time code?
6. **[security design] Releasing revoked-node holds.** May a verified receipt let the CP
   release `checkpoint` and `resume_copy` holds on a revoked node (CKP-104)? That is a new
   CP authority based on a node-root claim. Or do they stay counted until a separate
   reviewed release?
7. **Scope beyond failed installs.** Is the same tool the product uninstall for healthy
   nodes (INS-01 §5.3 follow-up 1)? The model needs no change, but the docs and the
   readiness statement would treat a healthy node the same way.
