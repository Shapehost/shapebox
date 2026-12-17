# Device numbers (`st_dev`) compared across a reboot (design, INS-43 follow-up)

<!-- citations pinned at 6fc78657 -->

Status: S1 implemented. The S2 and S3 changes use optional per-object
boot IDs and filesystem UUIDs for XFS. The helper resolves its configured
registry identity at startup. Inventory validates records in the old boot's
device numbering, then returns the registered graph in the registration
boot's numbering. Collection uses fresh identities while retaining the
original intent and receipt hashes. Legacy records retain strict device
comparisons. The ext4 ioctl still needs confirmation on Linux 6.8, so new
recovery registries require the XFS DATA disk per D2. Physical device
renumbering qualification remains outstanding. The design below describes
the original proposal and alternatives.

Base: `codex/network-retention-integration` at `6fc78657` (after #1059). Every `path:line`
citation is against that commit.

Finding: [INS-43](../security/findings-register.md#ins-43), fixed by
[#1040](https://github.com/Shapehost/shapebox/pull/1040). The R8 drill found that a mount ID
saved before a reboot did not match after it (drill finding P3). #1040 replaced the mount ID
across boots with the boot ID plus the XFS superblock UUID (`CompareDataIdentity`,
`XFS_IOC_FSGEOMETRY` v5). The row's next action is still open: "follow-up decision whether
`st_dev` should stop binding across boots (needs re-keyed object identities)". This document
answers it.

## Summary

- **`st_dev` binds across a reboot in four families** (§2): the install and teardown records
  (A), hostruntime reboot recovery (B), qualification provenance retention (C), and some
  checkpoint and persistent-machine records that are not reachable across a boot today (D).
- **A reboot that renumbers the device of the bound filesystem causes false refusals.** A
  reboot can also give the recorded number to a *different* filesystem: with kernel-name
  mounts (`/dev/sdX`, `/dev/nvmeXnY`, `/dev/vdX`), a probe-order swap mounts the other disk
  at the same path, and `st_dev` follows the name. Mount roots have fixed inode numbers (XFS
  128, as in the drill's `DATA`; ext4 2), so a site that binds only (`st_dev`, inode) and has
  no UUID or content check before it can then accept the other filesystem (A4, B5; §4).
  `DATA` itself is covered by the UUID check of A1.
- **The worst refusals:**
  - The helper does not start at all if `reboot_recovery.state_directory_identity` in
    `helper.json` moved to another device (A4). That is the path a rebooted node needs.
  - The reboot inventory refuses every old-boot root (B1), and a collection that resumes
    after a second reboot refuses (B6).
  - Every reader that scans the qualification captures fails from the first renewal after
    the reboot while an old-boot capture remains: checkpoint transitions, current-helper
    resume retirement and every source-window check. Renewal itself stops when the record
    cap is reached, at most about 2.6 days later (C1).
- **Proposed rule** (§5): across boots, an object is (filesystem UUID, inode), not
  (`st_dev`, inode). The device number stays binding within the boot it was recorded in,
  like the mount ID in #1040. Records gain the UUID (and a boot ID where they lack one).
  Readers in a later boot translate the recorded device to the live device of the filesystem
  with the same UUID. Records without a UUID keep today's rule and refuse after a
  renumbering. The fix for them is a fresh reinstall. There are no shims and no SQL
  migrations.
- **Tests** (§5.5) fake a changed `st_dev` in two ways. Unit and root-fixture tests write
  records with a shifted device number and inject the boot-ID and UUID readers. An opt-in
  privileged test re-attaches one XFS image on another loop or dm-linear minor.

## 1. Why `st_dev` changes across a boot

`st_dev` is the kernel's number for the block device (or anonymous device) that a
filesystem is mounted from. It is assigned at probe or activation time, not stored on disk:

| Source | How it can change across a boot |
| --- | --- |
| device-mapper (LVM, dm-crypt, multipath): major 253 | Minors are allocated in activation order. A new or removed LV, a LUKS volume opened earlier, or a multipath map shifts them. The drill's `DATA` was `253:16` (INS-43). |
| NVMe namespaces and partitions: major 259 (`BLOCK_EXT_MAJOR`) | Minors are handed out dynamically in probe order. With two controllers, the probe is asynchronous, so `nvme0n1` and `nvme1n1` can swap. |
| SCSI/SATA `sdX`: major 8 | Minors are fixed per letter, but letters follow asynchronous probe order. |
| virtio-blk: a dynamic major | Minors follow device order, which a changed VM definition changes. |
| btrfs, overlayfs, tmpfs: major 0 (anonymous) | Allocated per mount in mount order. |

Two facts from #1040 matter here:

- The XFS UUID is on disk and survives every renumbering. It changes only with `xfs_admin -U`
  or a new `mkfs`.
- XFS inode numbers are on disk too. A new `mkfs` that the same writer fills in the same order
  gives the same inode numbers: the #1040 loop test saw the same device, inode and even mount
  ID after a new `mkfs`. So (`st_dev`, inode) cannot tell a replaced filesystem from the
  original on the same device. (UUID, inode) can.

The runtime workspace is below the `DATA` directory and on its XFS mount
(`internal/installer/preflight.go:494`, `:507`). The service-install files and the mount
target live on the root filesystem (`/etc/shapebox-services`,
`internal/serviceinstall/plan.go:26`; `/var/lib/shapebox-node`,
`internal/serviceinstall/apply.go:243`). The root filesystem can be any type.

## 2. Inventory: saved device numbers compared across a restart or a reboot

"Saved" means written to a file, a plan, a config, or a record that the control plane (CP)
stores. Each row gives the writer, then the comparison that can run in a later boot.

### A. Install and teardown records

| # | What is saved | Writer | Compared in a later boot | Cross-boot path |
| --- | --- | --- | --- | --- |
| A1 | `DATA` device in the install snapshot (`DataDevice`) | `internal/installer/preflight.go:429` | `internal/installer/host_identity.go:82`, through `CompareDataIdentity` from `internal/serviceinstall/apply.go:106`, `internal/nodeteardown/planner_linux.go:100` and `internal/nodeteardown/apply_linux.go:249-250` | service-apply and its replay after a power loss; teardown-plan after any reboot; teardown-apply resume after a crash and a reboot (allowed since #1040) |
| A2 | `complete.json` object records: installed files under `/etc/shapebox-services` (root fs), the state directory (`DATA`), the mount target `/var/lib/shapebox-node` (root fs) | `internal/serviceinstall/replay.go:20` via `internal/serviceinstall/apply.go:239`, `:243`, `:369` | `internal/serviceinstall/replay.go:32` (`verifyRecord`), `:232` (`verifyRootMountTarget`), called from `:109`, `:116`, `:119`; teardown J classification `internal/nodeteardown/planner_linux.go:266` (`recordMatches`) and `:305` | the same replay; every teardown-plan |
| A3 | The service plan's reboot-recovery directories (state directory and allowed parents, any fs) | `internal/serviceinstall/reboot_recovery.go:74` | `internal/serviceinstall/reboot_recovery.go:114`, from `internal/serviceinstall/apply.go:116` | service-apply replay after a power loss |
| A4 | `helper.json` `reboot_recovery.state_directory_identity` | `internal/serviceinstall/apply.go:530` | helper config validation `internal/localhelper/config.go:83`, at every helper start; then `internal/hostruntime/reboot_collection_linux.go:70`, `internal/hostruntime/reboot_retirement_executor_linux.go:110`, and the ordinary-fleet fence `internal/hostruntime/reboot_retirement_executor_linux.go:483` (from `internal/hostruntime/reboot_retirement_authority.go:143`). Also the *inequality* alias check in `allowsRoot` (`internal/hostruntime/reboot_retirement_authority.go:92`), through `RebootRecoveryPolicy` (`internal/localhelper/server.go:141`) | every helper start after a reboot |
| A5 | The teardown plan's object identities | `internal/nodeteardown/planner_linux.go:97` and the planner's `identityOf` | `internal/nodeteardown/apply_linux.go:786` (`sameIdentity`) | teardown-apply resume after a crash and a reboot |
| A6 | Teardown receipt anchors | `internal/nodeteardown/receipt.go:84-85` | `internal/nodeteardown/apply_linux.go:1380` (`verifyReceiptArchive`) | teardown verify, at any later time |

### B. Hostruntime reboot recovery (the old boot's runtime state)

These readers exist *to* run in a later boot: a registration requires
`OldGeneration.BootID != CurrentGeneration.BootID` (`internal/hostruntime/reboot_retirement.go:438`).

| # | What is saved | Compared in a later boot |
| --- | --- | --- |
| B1 | `HostGeneration.WorkspaceDevice` (`internal/hostruntime/generation.go:31`, written at `internal/hostruntime/generation_linux.go:139`) | The inventory gate: live root identity and device against the old generation, `internal/hostruntime/reboot_inventory_linux.go:218`. The walk then refuses any object off the live root's device (`:245`). |
| B2 | The same, in the registration | `RecoveryRootRegistration.wellFormed`: the registered root's device against `OldGeneration.WorkspaceDevice` (`internal/hostruntime/reboot_retirement.go:442`). The node and the CP share this code. |
| B3 | The old qualification-lane generation | `qualifiedLaneBinding`: the live lane directory against the old generation's workspace identity (`internal/hostruntime/reboot_generation_role.go:31`) |
| B4 | Every old-boot object record that the inventory reads, checked against the old device and then matched to live objects | `internal/hostruntime/reboot_inventory_collections_linux.go:181`, `:191`; `internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:411`, `:570`; `internal/hostruntime/reboot_inventory_resume_retirement_linux.go:311`; `internal/hostruntime/reboot_inventory_linux.go:821`; `internal/hostruntime/reboot_inventory_restore_linux.go:177`; `internal/hostruntime/reboot_inventory_node_held_linux.go:288`; `internal/hostruntime/reboot_inventory_ordinary_cleanup_linux.go:352`; `internal/hostruntime/reboot_nonregular.go:35`; old provenance captures at `internal/hostruntime/reboot_inventory_qualification_provenance_linux.go:108` |
| B5 | `RetainedRecoveryBinding` workspace and fleet `(device, inode)` (`internal/hostruntime/retained_recovery_fleet.go:16-19`), from static helper config | `internal/hostruntime/retained_recovery_fleet.go:35`, opened by historical recovery (`internal/localhelper/historical_recovery.go:55`) |
| B6 | The registration's root components and graph directories, and the collection intent's resources and quarantine marker. A collection may run after *another* reboot: `authorizeCollection` accepts a current generation other than the registration's (`internal/hostruntime/reboot_retirement_authority.go:50-53`, `internal/hostruntime/reboot_collection.go:723-725`). | Root components `internal/hostruntime/reboot_collection_linux.go:455`; fleet and owner directories `:541`, `:593` (through `:477`); planned resources `:522`, `:827`, `:837`; quarantine `:783`. The `/proc` absence check matches live objects against the recorded identities (`:627-638`, `:690`). |

### C. Qualification provenance retention

| # | What is saved | Compared in a later boot |
| --- | --- | --- |
| C1 | Each `<challenge>.capture.json` embeds the root `HostGeneration`, with `WorkspaceDevice` | Every capture scan reads every capture, old boots included: retention (`internal/hostruntime/qualification_provenance_retention.go:203`), the source-window check behind every source binding (`internal/hostruntime/qualification_provenance_retention.go:247`), transition capture resolution (`internal/hostruntime/checkpoint_transition_provenance.go:195`), current-helper resume retirement (`internal/hostruntime/checkpoint_resume_retirement_current_linux.go:171`) and history retention (`internal/hostruntime/qualification_history_retention_linux.go:131`). The read requires `root.matches(p.Root)` (`internal/hostruntime/qualification_provenance_files.go:190`), which compares the live workspace pin with the capture's device and inode (`:57`). |

### D. Records not reachable across a boot today (latent)

Ordinary old-boot recovery is refused until the reboot contract review. The cold families and
the damage fence are gated on CKP-10 Q6 (decided 2026-12-05: "no old-boot recovery until the
reboot contract review"; see [reboot-inventory-remaining-families.md](reboot-inventory-remaining-families.md)).
The comparisons below run in the boot that wrote the records. When a later slice admits
old-boot resume, they become cross-boot sites.

| # | What is saved | Compared |
| --- | --- | --- |
| D1 | Published checkpoint provenance (device, inode) | `internal/checkpoint/damage_reader.go:311`: a mismatch is classified `ObjectSubstituted` |
| D2 | Collection intents' directory identity | `internal/checkpoint/collection.go:386`, `internal/checkpoint/collection_ordinary_terminal.go:263`, `internal/checkpoint/collection_transition.go:225` |
| D3 | Persistent ownership disks and jail (`internal/hostruntime/persistent_ownership.go:20`, written at `internal/hostruntime/persistent_ownership_linux.go:203`) | `internal/hostruntime/persistent_snapshot_linux.go:48`, `internal/hostruntime/persistent_snapshot_export_linux.go:49`. Snapshot create and export are also boot-gated today: the helper requires the current generation to equal the command's (`internal/localhelper/runtime_snapshot.go:70`, `internal/localhelper/runtime_snapshot_export.go:95`), and the generation hash covers the boot ID. |
| D4 | Cold allocation metadata and import allocations | `internal/hostruntime/checkpoint_cold_drain.go:167`, `internal/hostruntime/publication_import_allocation_linux.go:198`, `:232` |

## 3. Excluded: compared only within one boot

- **Device and inode of one descriptor or path, inside one call:** `internal/checkpoint/store.go:312`,
  `internal/hostruntime/journal_beneath_linux.go:258`, the before/after checks in `nodeclient` and
  `internal/serviceinstall/forwarding_files_linux.go`, the damage reader's own before/after
  (`internal/checkpoint/damage_reader.go:186`, `:262`), and prepared ownership
  (`internal/checkpoint/ownership_prepared_linux.go:202`). Also the teardown archive
  `checkSameMount` and `ValidateRuntimeWorkspace` (`internal/installer/preflight.go:507`).
- **Gated by an equal boot ID:**
  - Checkpoint transitions: source and target generations must have equal `BootID`
    (`internal/hostruntime/checkpoint_transition.go:84`, `:87`).
  - Version 3 generation sets (`internal/hostruntime/reboot_v3.go:127`).
  - `PreflightPolicyDigest` (`internal/installer/policy_digest.go:103`). #1040 showed that
    every comparison of it also needs equal boot IDs.
  - Live suspend checks against an ownership record of the running machine's boot
    (`internal/hostruntime/checkpoint_backend_linux.go:212`).
- **Per-boot kernel objects:**
  - Cgroup identities (`internal/checkpoint/ownership.go:29`,
    `internal/hostruntime/generation.go:19`). They are cleared or boot-gated.
  - Network namespace identities. The inventory requires them to be zero after a release
    (`internal/hostruntime/reboot_inventory_network_linux.go:85`).
- **Character-device numbers (`st_rdev`), not `st_dev`:** jail device nodes are checked against
  fixed Linux numbers. `userfaultfd`'s dynamic minor is accepted in a range
  (`internal/hostruntime/reboot_nonregular.go:49-56`). A reboot changes nothing here.
- **Inside the guest:** `internal/guestfilestream/operator_repair_linux.go:227` (the guest's
  `/data`, NewEngine at `internal/guestfilestreambridge/service_linux.go:33`) and
  `internal/androidruntime/startup_linux.go:151`. The device order comes from the host's
  Firecracker configuration.
- **Frozen lab tools, not product:** `internal/m3teardown/fs.go:20`, `internal/m5purge/types.go:103`,
  `internal/d03teardown/fs.go:20`, `internal/labnetwork/server.go:326` and `scripts/lab/`.
- **CP lookup keyed within one old boot:** `rebootOldBootGenerationsSQL`
  (`internal/machines/qualification_anchors.go:139`) filters one old boot's generations by
  that boot's own device and inode. Nothing calls it yet, because version 3 is refused.

## 4. What a reboot does to each site

| # | False refusal after a renumbering | False acceptance | Why |
| --- | --- | --- | --- |
| A1 | Yes: `host_changed` (`data_device`) in teardown, `sameHost` false in service-apply | No | The UUID and the machine ID are compared first. A different filesystem refuses as `filesystem` before the device is looked at. |
| A2 | Yes: replay refuses `ErrRecoveryRequired`; teardown-plan refuses `identity_mismatch` | No | File records carry SHA-256, except the ticket files (`noHash`, `internal/serviceinstall/apply.go:369`). Every reader checks host identity (A1) first, and a reinstalled OS changes the machine ID. |
| A3 | Yes: replay refuses | No | The same host check runs first. |
| A4 | **Yes, and the worst:** the helper refuses to start ("recovery registry identity changed"). Every fenced admission refuses. | **Possible, and a reboot can cause it** if the state directory is the root of its own filesystem and that filesystem is mounted by kernel device name: a probe-order swap mounts another filesystem at the same path with the recorded number, and its root has the same fixed inode. The helper then starts on an empty registry, and every fence is gone. With the default layout (a subdirectory) the inode differs and it refuses. | (device, inode) is the only binding of the state directory. The `allowsRoot` alias check (`internal/hostruntime/reboot_retirement_authority.go:92`) is an inequality: after a renumbering it passes vacuously, which is safe today only because `internal/localhelper/config.go:83` refuses first. |
| A5 | Yes: a resumed apply refuses at the next step | No | The plan also binds mode, owner, links and content, and #1040's host check runs first. |
| A6 | Yes: verify reports `anchor_changed` | No | The owner record inside each anchor is checked too. |
| B1–B4 | **Yes:** every old-boot root refuses `ErrInvalid` at the gate. No recovery or retirement is possible. | No | Records and objects are on the same workspace filesystem. A replaced filesystem carries no old records, so there is nothing to accept. |
| B5 | Yes: historical recovery refuses `ErrRecoveryRequired` | Only in the A4 mount-root case | The profile binding file is read after the identity check. |
| B6 | Yes: a collection resumed after another reboot refuses (`collection_original_changed`, or at the root components) | No | The `/proc` absence check is a membership test and passes vacuously after a renumbering. Removal is safe today only because every removal step re-checks `collectionStatMatches` with the recorded device. |
| C1 | Yes, from the first renewal after the reboot: every capture scan fails while an old-boot capture remains, so transitions, current-helper resume retirement and source-window checks refuse at once. Every prune fails and is reported. The record cap (256) is the backstop, so renewal stops when the cap is reached: at most about 2.6 days later, sooner by the number of captures already kept (`internal/hostruntime/qualification_provenance_retention.go:23-24`, `internal/hostruntime/qualification_lane.go:227-235`, `internal/hostruntime/qualification_provenance_files.go:13`). | No | A capture is a historical root identity. |
| D1–D4 | Not today (refused earlier, see §2 D). Later: D1 would label intact checkpoint objects `substituted`, and the others would refuse. | No | — |

For a renumbering of the bound filesystem, every site fails closed. The cost is availability: a
node whose `DATA` or root device is renumbered at a reboot cannot be torn down, replayed,
recovered or renewed, and nothing on the node tells the operator why. The exception is a
mount-root object without a UUID or content check (A4, B5), which a device-name swap can
satisfy with another filesystem. The proposed rule closes that case too.

Two checks run the other way: the `allowsRoot` alias check (A4) and the collection's `/proc`
absence check (B6) refuse on *equality* with a recorded identity. A renumbering makes them pass
vacuously. Today a positive identity check on the same objects refuses first. Once the
positive checks translate (§5), these must translate too, or the fix opens them.

## 5. Proposal

### 5.1 The rule

Extend #1040's rule from the mount ID to the device number:

- **Within the recorded boot:** compare (`st_dev`, inode) exactly as today.
- **In another boot:** compare (filesystem UUID, inode). The recorded device number is not
  compared. The reader *translates* it to the live device of the filesystem with the recorded
  UUID, and every record-to-live comparison uses the translated value.
- **A record without a UUID** (written before this change) keeps today's rule. Its device binds
  in every boot, so it refuses after a renumbering. The fix is a fresh reinstall (re-plan for
  teardown). No shim.
- **A fresh observation without a readable UUID** refuses (`observation_failed` /
  `ErrRecoveryRequired`), as in #1040.

One pure function holds the rule (proposed package `internal/fsidentity`):

```go
type Binding struct{ BootID string; Device uint64; FilesystemUUID string }
// LiveDevice returns the device a recorded object must have now, or a reason.
func LiveDevice(recorded, now Binding) (uint64, string)
```

Behaviour:

- same boot → `recorded.Device`, or `device` if it differs from `now.Device`;
- another boot with the same UUID → `now.Device`;
- another boot with another UUID → `filesystem`;
- no recorded UUID → the legacy rule;
- `now` incomplete → `unobserved`.

`installer.CompareDataIdentity` becomes a caller of it. The UUID reader moves from
`internal/installer/preflight_linux.go:88` into the package and works on any descriptor of
the filesystem.

**Security trade-off (decision D1).** Across boots, (UUID, inode) is stronger than
(`st_dev`, inode) against a filesystem replaced on the same device: a new `mkfs` gets a new
UUID. It is weaker only for a block-level clone (same UUID) attached on *another* device.
Today such a clone refuses; with this rule it would be accepted. Making a clone needs root on
the node, and content digests still apply wherever they exist today. Within one boot nothing
gets weaker. XFS also refuses to mount a second filesystem with a UUID already mounted, unless
`nouuid` is given. ext4 does not refuse.

**Where `now` comes from.** `now` is read from the object being compared, or from the pinned
root that holds it: `fstat` and the UUID ioctl on the *same* descriptor. The reader never
resolves a UUID to a device by searching (`/dev/disk/by-uuid`, `blkid`, a mountinfo scan,
"the filesystem with this UUID"). Then a second filesystem with a duplicated UUID (a clone, a
loop-attached image, or an ext4 volume with a copied UUID) cannot redirect the binding: it is
consulted only if the opened path already leads into it, and that is the clone case above.
The product does not mount guest or tenant disk images on the host (`verifyOfflineExt4`
reads them as files), so no tenant can supply such a filesystem.

**Both directions.** Every comparison of a recorded identity with a live one translates,
including those that refuse on *equality*: the `allowsRoot` alias check (A4) and the collection's
`/proc` absence check (B6). If only the positive checks translate, these pass vacuously after a
renumbering, and the fix becomes a false acceptance.

### 5.2 What each record gains

| Family | New fields (all `omitempty`, so old digests and receipts are unchanged) | Reader change |
| --- | --- | --- |
| A1 | None: the snapshot already has `boot_id` and `filesystem_uuid` | `CompareDataIdentity`: compare `DataDevice` only when `BootID` equals, like `MountID` |
| A2, A3 | `complete.json` and `Plan.RebootRecovery`: `boot_id` and `filesystems: [{device, uuid}]`, one entry per distinct recorded device | `verifyRecord`, `verifyRootMountTarget`, `verifyRebootRecoveryDirectories` and teardown `recordMatches` compare against `LiveDevice` |
| A4 | `helper.json` `reboot_recovery`: `state_directory_boot_id` and `state_directory_filesystem_uuid` | `localhelper/config.go`, the three hostruntime checks and the `allowsRoot` alias check translate before comparing. `WithRecoveryState` and `RebootRecoveryPolicy` carry the binding, not only the identity. |
| A5, A6 | Teardown `Host`: `filesystems` for objects off `DATA`. Each anchor: `filesystem_uuid`. | `sameIdentity` and `verifyReceipt` translate |
| B1–B4, C1 | `HostGeneration.workspace_filesystem_uuid` | The inventory gate, `wellFormed`, `qualifiedLaneBinding` and `qualificationWorkspacePin.matches` use the rule. The inventory computes one translation (old workspace device → live root device) and passes the *recorded* device to the record-internal checks and the *live* device to record-to-live checks. One mapping is enough because the walk already refuses any object off the root's device. |
| B5 | `RetainedRecoveryBinding`: `boot_id` and `filesystem_uuid` | `retainedRecoveryDirectory` uses the rule |
| B6 | None: the registration carries both generations, and the root is pinned | Collection computes one translation, from the registration's current generation to the live root, and applies it to the root components, the graph directories, `collectionStatMatches`, the quarantine and the `/proc` absence check |
| D1–D4 | Nothing now. The slice that admits old-boot resume (CKP-10 Q6) must route these comparisons through `LiveDevice`, with the generation's UUID as the binding. | — |

CP impact:

- `wellFormed` gets both generations from the registration. Both carry the UUID, so the CP
  needs no fresh observation. The rule is: equal non-empty UUIDs and the root's device equal to
  `CurrentGeneration.WorkspaceDevice`; otherwise the legacy rule.
- The generation hash covers the new field. New generations therefore hash differently,
  which is correct: they are new generations.
- Rollout order: the CP decodes receipts with `DisallowUnknownFields`
  (`internal/machines/restart_generation.go:59`), so a CP without the field refuses every
  receipt that has it. The CP change ships first or in the same release.
- `node_qualifications.receipt` and `node_qualification_anchors.host_generation` are JSON
  columns, so no SQL change is needed. `migrations/*.sql` is not touched.

### 5.3 Root filesystem UUIDs (decision D2)

A2, A3, A5 and A6 bind objects on the root filesystem. That filesystem need not be XFS:
Ubuntu 24.04 installs ext4 by default. Options:

1. **Read the root filesystem's UUID too** (recommended): XFS with `XFS_IOC_FSGEOMETRY`, ext4
   with `EXT4_IOC_GETFSUUID`. To be confirmed on the 6.8 GA VM before use, as #1040's B1 was:
   kernel history puts the ext4 ioctl in 6.0, but that is not yet verified here. Any other
   type has no UUID, so it keeps the legacy rule (fails closed).
2. Across boots, bind root-fs objects by path, inode, owner, mode and content digest only. This
   is weaker for the directories and the ticket files, which have no digest.
3. Keep the device for root-fs objects and accept the refusal. Root devices are renumbered less
   often than dm `DATA` volumes.

Do not use `statfs` `f_fsid`. On ext4 it is derived from the UUID, but on XFS it is derived
from the device number (#1040), so the rule would differ by filesystem type.

### 5.4 Existing records

The Shapebox rename is a fresh reinstall, so there are no shims for the old layout, and no
code reads or rewrites a record to add the UUID. Records written before the change keep the
device in every boot (§5.1). Fresh installs write the new fields from the first record. This
matches what #1040 did for install plans without `filesystem_uuid`. The operator docs
(`node-teardown-plan.md`, "Host identity across a reboot") gain one sentence: a renumbered
device on an install from before this change refuses; reinstall.

### 5.5 Tests

**Faking a changed `st_dev` without a reboot.** A comparator sees only the recorded value
and the live one. So a test can shift the *recorded* device instead of the live one, which
needs no privileges:

1. Write the record with the real writer on a `t.TempDir()` tree.
2. Set `device` to `live ^ 0x10`, and the record's `boot_id` to a fixed other UUID. Do this
   *before* the record is digested or signed: through a stat seam in the writer, or by
   building the fixture with the test signer. Captures are canonical JSON whose digest the
   signed acceptance binds, and generation hashes are bound in grants, so editing a written
   record fails on the digest, not on the device.
3. Inject the boot-ID and UUID readers. #1040 already made them injectable for preflight
   (`TestObserveBlocksWithoutBootOrFilesystemUUID`); teardown and hostruntime get the same
   seam.

The matrix for every site:

- same boot, shifted device → refuse (`data_device` / `ErrRecoveryRequired`);
- other boot, same UUID, shifted device → accept;
- other boot, other UUID → refuse `filesystem`;
- record without a UUID, other boot, shifted device → refuse (legacy);
- UUID unreadable → refuse.

Per site:

- `fsidentity` unit matrix.
- `installer` `CompareDataIdentity` cases.
- `serviceinstall` replay and `verifyRebootRecoveryDirectories`.
- `localhelper` config validation with a shifted `state_directory_identity`.
- `nodeteardown` planner J classification, apply resume after a crash and a reboot, and
  receipt verify.
- `hostruntime`: inventory gate, registration `wellFormed`, lane binding, retained recovery,
  collection resumed in a third boot, and the provenance retention scan, which must prune
  old captures after a faked renumbering.
- The equality checks, as negative tests: an aliased registry with a shifted recorded device
  must still refuse in `allowsRoot`, and a live process pinning a planned resource must still
  refuse the collection (`collection_mapped_pin` and the open-descriptor case).

**Real renumbering (opt-in, privileged, like `SHAPEBOX_TEST_LOOP_FILESYSTEMS=1` in #1040).**

1. Make an XFS image file and attach it to loop A.
2. Mount it and write the records with the real writers.
3. Unmount and detach. Occupy loop A with a dummy, then attach the same image to loop B and
   mount it at the same path.
4. `st_dev` now differs, while the UUID and inodes are equal. Expect acceptance with an
   injected other boot ID, and `device` with the same boot ID.
5. Repeat with two `dmsetup create` linear maps, so the minor shifts in major 253 as in the
   drill. A container has no udev: use `dmsetup --noudevsync` and create the node with
   `dmsetup mknodes`.
6. A `cp --sparse=always` clone of the image on loop B is the documented limit of §5.1. A
   `xfs_admin -U` on loop A must refuse `filesystem`.

Run this on the lab host in a privileged container, and confirm the ioctl on the 6.8 GA VM.

**Optional end to end:** in a disposable VM with two virtio disks, swap the disk order in the
domain definition and reboot. That renumbers `vda`/`vdb` for real. Teardown-plan, service-apply
replay and the reboot inventory must still pass.

**Mutation targets:** the boot gate, the UUID equality, the legacy branch, the translation in
the inventory, and reverting each call site to a direct device comparison.

### 5.6 Slices

| Slice | Content | Depends on |
| --- | --- | --- |
| S1 | `CompareDataIdentity` compares `DataDevice` only in the recorded boot (A1). Small. Removes the `host_changed` refusal only: on a renumbered `DATA`, teardown-plan and service replay still refuse on the `complete.json` state-directory record (A2) until S2. | D1 |
| S2 | `internal/fsidentity`, plus the A2–A6 record fields and readers | D1, D2 |
| S3 | `HostGeneration.workspace_filesystem_uuid`, plus B1–B6 and C1. The CP `wellFormed` change ships with it, or before it. | D1 |
| S4 | D1–D4 inside the slice that admits old-boot resume | CKP-10 Q6 |

## 6. Decisions for the owner

- **D1.** Should `st_dev` stop binding across boots where a filesystem UUID is recorded, and be
  replaced by (UUID, inode) with a same-boot device check (§5.1)? The trade-off is the
  block-clone case. Recommendation: yes.
- **D2.** How should objects on the root filesystem bind across boots (§5.3)? Recommendation:
  option 1, if the ext4 ioctl is confirmed on 6.8. Otherwise option 3 for root-fs objects, and
  S1 and S3 go ahead alone.
- **D3.** Priority. S1 and A4 (the helper start) are the most valuable: A4 blocks the reboot
  recovery path itself.
