# Node teardown plan (read-only)

Status: DRAFT. CKP-02 slices T0–T2 of the
[failed-installation teardown design](../design/failed-installation-teardown.md).
**This command changes nothing on the host.** Slice T3 adds
[teardown apply and verify](node-teardown-apply.md), which apply a reviewed plan
**in lab drills only**: the code refuses other use (Q4 was decided 2026-12-05, but production use is not built). On production nodes, take
a node out of service as [uninstall and teardown](uninstall.md) describes. The plan
tells you which objects a teardown acts on and why.

## What it does

`shapebox node teardown-plan` reads one installation and writes one plan file. For
every object the installer created, the plan names its **attribution**: the
evidence that the object belongs to this installation (design §3.2):

| Class | Objects | Evidence |
| --- | --- | --- |
| `J` | Files and directories recorded in `DATA/service-install/complete.json` | Device, inode, owner, mode and (where recorded) SHA-256 equal to the record |
| `P` | Planned paths of an install whose journal holds only `intent.json`, enablement links, `/run/shapebox-helper`, the forwarding journal | The path is in the install plan's path set and its bytes equal the plan, the pin, or the bytes re-derived from the pinned source |
| `D` | Content of `DATA/service-agent/` and `DATA/service-network/` | The directory itself is `J` or `P`. Content is listed by identity only, never hashed or followed |
| `R` | The runtime workspace | The installer's drain verifier passes and every path is in a family the reboot inventory reader accepts, or the workspace is absent. Owners, an enrolled node's qualification lane and its provenance captures need local checks on top ([below](#a-node-that-qualified-or-ran-machines)). A never-enrolled install may also hold the empty qualification lane its helper's first start creates ([below](#a-never-enrolled-install-whose-helper-started)). The workspace is always retained in place |

The ticket and the publication credentials have no recorded hash. They are
attributed by path, owner, mode and inode only. The plan marks them `secret` and
never reads, hashes or prints them. The plan does not include the node key: only
`node_id` is taken from `identity.json`.

The planner never acts on a name pattern. It matches names by pattern only to
**refuse** them, for example `ac-` network namespaces, other teardown tools'
anchors, unknown `DATA/service-*` directories. Each object it cannot attribute is
listed in `unattributed[]` with a reason, and the plan is then
`"applicable": false`. There is no override flag.

## Running it

As root on the node, with the protected install plan the installation was applied
from:

```sh
shapebox node teardown-plan \
  --install-plan /root/service-plan.json \
  --output /root/teardown-plan.json
```

- `--install-plan` must be a root-owned regular file, not group- or
  world-writable, with no symlink on its path. Its digest must equal the one in
  `intent.json`.
- `--output` must be a new path with no symlink on any component. It is created
  `0600` with `O_EXCL|O_NOFOLLOW` and must not lie inside `DATA`, `/etc/shapebox-services`,
  `/opt/shapebox-services`, `/etc/systemd`, `/var/lib/shapebox-node` or
  `/run/shapebox-helper`.
- `--inventory-request FILE --inventory-request-sha256 SHA`: optional, and not
  needed for an ordinary node. It is the same pinned request
  `reboot-inventory-inspect` takes (its owner claims come from the control plane).
  When given, the inventory reader decides a workspace that has owner directories
  under `fleet/` or a root child only the reader's content checks attribute (for
  example `snapshot-exports/`); the reader's refusals are then kept. Without it,
  such a root child is `inventory_request_required`, and owners follow the
  [drain-verified rule](#a-node-that-qualified-or-ran-machines). A workspace with
  neither never reads it.

**Inventory-backed v1 plans are for review only.** If the runtime
workspace evidence records the inventory reader's request and graph
digests, `"applicable": true` means every object was attributed.
[Check and apply](node-teardown-apply.md#inventory-authority) refuse
with `inventory_authority_required` because those digests cannot establish
the [required signed export and fresh control-plane check](../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply).
An unused request and ordinary `drain_verified_retained` attribution
do not trigger this refusal.

While it observes, the command takes the installer's lock on `DATA`, so it
excludes a running `service-apply`. It reads units with `systemctl show` only.

stdout is one JSON report with digests and counts, never object contents:

```json
{"status": "planned", "output": "/root/teardown-plan.json",
 "plan_sha256": "<sha256 of the file>", "digest": "<canonical digest>",
 "applicable": true, "shape": "intent_only", "enrollment": "never_enrolled",
 "objects": 31, "actions": 2, "unattributed": 0, "cp_binding": "unbound",
 "scope": "drained_archive_t3_lab_only"}
```

| `status` | Meaning |
| --- | --- |
| `planned` | Every object is attributed. Review the file |
| `planned_not_applicable` | The file was written for review, but `unattributed[]` is not empty |
| `no_installation` | No `DATA/service-install`. Nothing is written. A host that a one-run tool already tore down answers this |
| `refused` | Whole-plan refusal with `reason` (below). Nothing is written |

The same observations always give byte-identical plans, so `plan_sha256` is
stable. The volatile unit active state (for example a restart back-off) is
observed but not bound.

### A never-enrolled install whose helper started

When the install configures a smoke profile with a qualification reserve, the
helper's first start creates the qualification lane directory
`WORKSPACE/qualification` before it serves anything. If the install then fails
before the node agent redeems its ticket, nothing else ever writes there: every
qualification record, run or operation directory below it needs a request from an
enrolled node agent. No accepted qualification exists, so no inventory request can
be built for this host.

For that shape only, the planner attributes the lane as `R` and retains it with the
workspace (Q1). All of these must hold, or the lane is unattributed with
`qualification_lane_not_initial` (a symlink lane, a special file inside it, or a
mount from another filesystem keeps the workspace walk's own reason: `symlink`,
`content_special` or `content_mount`):

- the plan's `enrollment` is `never_enrolled` (no node identity in
  `DATA/service-agent/`);
- the workspace has no owner directory under `fleet/`;
- `qualification` is a directory, not a symlink, on the workspace's filesystem,
  mode `0700`, owner `root`, group `shapebox` (61002, the helper unit's group);
- it is empty: no file, no `operations/` or `runs/` directory, nothing.

Its device, inode, mode and owner are bound into the plan, so a lane that changes
after review makes `teardown-apply` refuse with `plan_changed`. An enrolled node,
or a node whose identity is unreadable, does not use this rule: its lane follows
the [drain-verified rule](#a-node-that-qualified-or-ran-machines). On a
never-enrolled install every other workspace child keeps its own reason (for
example `qualification-provenance/` is `inventory_request_required`: renewal
needs a node identity). Teardown does not remove the lane: a later install's
helper reuses the directory as it is.

### A node that qualified or ran machines

An enrolled node has an accepted qualification lane and usually provenance
captures, and a node that ran machines has an owner directory under `fleet/` for
each of them. The [second R8 fresh-install drill](../reports/r8-fresh-install-drill-2026-12-11.md#p4-an-enrolled-node-that-ever-ran-a-machine-cannot-be-torn-down-or-reinstalled)
found that no product input could attribute them (finding P4). The planner now
attributes them without an inventory request
([design](../design/teardown-inventory-request.md), option C), as the
[P4 confirmation run](../reports/r8-p4-confirmation-2026-12-11.md) showed on a real
node. The workspace
object then carries `"attribution": "drain_verified_retained"`, and its evidence
names the owner counts and a tree digest. All of these must hold:

- the installer's drain verifier passes and every name is in a family the
  inventory reader accepts (as for every `R` workspace);
- `qualification/` (enrolled or identity-unreadable node) and
  `qualification-provenance/` are directories on the workspace's filesystem, mode
  `0700`, owner `root`, group `root` or `shapebox`. The lane holds only
  `operations/` and `runs/` of that same shape, with `runs/` empty and
  `operations/` holding files only. Provenance holds files only. Every file is a
  regular file with one link, owner `root`, with no group or other permission
  bits. Otherwise: `retained_object_shape`;
- every owner under `fleet/` is a **completed machine delete**: one
  `persistent-deletions/` pair `H.intent.json` and `H.receipt.json` (root `0600`,
  one link, byte-equal, the canonical encoding of a valid delete receipt for
  operation `H`), `H` is the owner or the owner has a restart lineage,
  `persistent/H.stopped.json` is a cleanup-verified stop of `H` with the
  receipt's command and profile and no later than the delete, `H`'s fleet route
  names the owner and command, no `persistent-disks/` entry is left, and no
  `ordinary-resume-cleanups/`. With a decision record that says
  `"workload_teardown": "loss_accepted"`, any drain-verified owner is accepted
  and counted as `loss accepted`. With `typed_teardown_completed`, or with no
  decision (`plan-0`), any other owner is unattributed with
  `owner_not_deleted`, on the owner's path. Delete the machine with the typed
  command, or record `loss_accepted`.

The records are local and unsigned, so this attribution only ever **retains**:
the plan refuses any action on such an object or on an ancestor of it, and a later
purge never deletes it on this attribution (it needs a reader graph or a
control-plane statement). A stale or forged record can make the plan retain the
workspace, never delete it, and nothing on the control plane follows from the
plan or its receipt. The tree digest covers the path, type, mode, owner, size,
inode and change times of every entry, so any change after review makes
`teardown-apply` refuse with `plan_changed`.

After apply, the installer can reuse archived installation paths and
`service-apply` rechecks the drain status of the retained workspace.
**Reinstalling does not clear the next teardown.** A new plan refuses
prior archive names with `foreign_anchor` and an existing teardown
journal with `teardown_journal_present`. Preserve these records. Follow
the [installation boundaries after reinstall](../design/teardown-inventory-issuer.md#installation-boundaries-after-reinstall)
for each original installation. Unassigned or ambiguous history blocks
teardown even if a later installation uses the same host and paths.

## Reading the plan

- `host`: machine-id hash, boot ID, hostname, `DATA` device, inode, mount ID and
  filesystem UUID ([host identity across a reboot](#host-identity-across-a-reboot)).
- `install`: `complete` or `intent_only`, the install plan digest, the SHA-256 of
  the install plan file, `intent.json` and `complete.json`.
- `cp`: `enrolled` (with `node_id`) needs typed workload teardown first, then a
  decision record. `never_enrolled` (no node identity) needs the unredeemed ticket
  cancelled: `shapebox user enrollment-ticket-cancel --reason withdrawn`
  ([nodes](nodes.md)). `binding` is `unbound` without `--decision`. With a reviewed
  decision record (see [apply](node-teardown-apply.md#1-before-you-start)) it is
  `decision_record` or `ticket_cancellation_record`. The record's SHA-256, the
  cancelled ticket, `verification: cp_unverified` and `use: lab_drill` are then bound.
  A record for another host, plan or enrollment shape refuses the plan
  (`decision_mismatch`). A record for any use other than `lab_drill` is refused
  (`decision_production_use_refused`).
- `objects[]`: every classified object with class, evidence, `present` or
  `not_created`, disposition and identity.
- `actions[]`: the apply order of design §3.4. Node and helper stops come first,
  then their `reset_failed`, then `verify_stopped` (the helper cgroup is unpopulated
  and its runtime directory is gone), then the forwarding rollback, the network
  oneshot stop and its `reset_failed`, then archives with the install journal last,
  then `daemon_reload`. [`teardown-apply`](node-teardown-apply.md) executes them.
- `retained[]`: kept on purpose. This is the `shapebox` account (the installer only
  verifies it, Q3) and an attributed workspace (data retention, Q1). A
  drain-verified workspace's reason also says it is never purged on that
  attribution.
- `unattributed[]`: the objects that block the plan.

## Host identity across a reboot

The planner compares the host with the install plan's preflight snapshot, which
may be from an earlier boot. A mount ID and a device number are numbered per
boot: the same `DATA` filesystem can get another mount ID after a reboot, and
another device number when its device-mapper, NVMe or SCSI device is probed or
activated in another order. Two boots can give one number to different mounts
or devices. So the comparison
(`CompareDataIdentity` in `internal/installer/host_identity.go`) is:

| Field | Compared |
| --- | --- |
| machine-ID hash | always |
| XFS filesystem UUID (`XFS_IOC_FSGEOMETRY`, the superblock UUID that `blkid` and `xfs_admin -u` show) | always |
| `DATA` inode | always |
| `DATA` device (`st_dev`) | only when the boot ID is the snapshot's |
| mount ID | only when the boot ID is the snapshot's |

The planner and teardown-apply read the UUID with the ioctl on the same `DATA`
directory descriptor whose device and inode they compare, never by path.

A reboot alone therefore passes this check. `DATA` on another filesystem, a new
`mkfs` on the same device, another directory or another machine refuses with
`host_changed`, and so does another device number or mount ID within the
snapshot's boot. The `path` of the refusal names the first
field that differs: `machine`, `filesystem`, `data_device`, `data_inode` or
`mount`. If the UUID, boot ID, mount ID or machine ID cannot be read now, the
plan is refused with `observation_failed` (`host`). The UUID is read with the XFS
geometry ioctl, which every supported kernel has (Ubuntu 24.04's 6.8 included); the
generic `FS_IOC_GETFSUUID` is not used, because it only exists from Linux 6.10. Any
filesystem other than XFS has no UUID this way and is refused, as preflight already
requires XFS.

Install plans written before the snapshot recorded `boot_id` and
`filesystem_uuid` cannot tell a reboot from a remount. They keep the old rule:
the mount ID and the device number must be equal in every boot. After a reboot
they refuse with `host_changed` (`data_device` or `mount`) ([R8 drill](../reports/r8-fresh-install-drill-2026-12-10.md),
finding P3). There is no override: install again with a current release.

New XFS install records, teardown plan objects and receipt anchors bind
the boot ID and filesystem UUID. A renumbered device is accepted only after
a reboot with the same filesystem UUID and inode. Earlier records and
objects on other filesystem types retain the device comparison. If a
renumbering prevents replay for those records, plan a fresh installation.
New installations with reboot recovery require the external registry on
the XFS `DATA` disk. Keep it outside the retained roots and their allowed
parents. Deploy the control plane with support for `workspace_filesystem_uuid`
before or alongside the node that writes it.

## Refusals and reasons

Whole-plan refusals: `no_installation`, `invalid_install_plan`,
`install_plan_mismatch` (the journal names another plan), `journal_tampered` (a
journal entry is extra, missing, a symlink or FIFO, the wrong owner or mode, or
does not decode exactly), `upgrade_journal_unsupported` (`service-upgrade/` until
INS-01 U3), `host_changed`, `unsafe_data_directory`, `installer_lock_busy`,
`unit_state_unavailable`, `observation_failed`, `invalid_inventory_request`,
`invalid_decision`, `decision_mismatch`, `decision_production_use_refused`,
`retention_violation` (the plan would act on a drain-verified retained object;
no valid planner output has that shape).
The command itself also refuses with `invalid_arguments`, `root_required`,
`unsafe_install_plan` (the `--install-plan` file fails the protected-file rules
above) and `unsafe_output` (the `--output` path fails its rules, or the file
cannot be created).

`host_changed` compares the install plan's snapshot with the host: the machine-ID
hash, the `DATA` filesystem UUID and inode in every boot, and the device and **mount ID**
only in the boot the snapshot was taken in
([host identity across a reboot](#host-identity-across-a-reboot)). A reboot alone no
longer refuses the plan. Only install records written before the snapshot recorded
`boot_id` and `filesystem_uuid` still compare the mount ID in every boot, so after a
reboot they are refused with `host_changed` (`mount`) even though nothing else
changed ([R8 drill](../reports/r8-fresh-install-drill-2026-12-10.md), finding P3).
There is no override: install again with a current release.

Unattributed reasons include `unplanned_path`, `recorded_object_missing`,
`symlink`, `nonregular`, `hard_link`, `identity_mismatch`, `content_mismatch`,
`derived_source_unavailable` (the pinned source of `node.json` or `preflight.json`
is gone or changed), `unsafe_ancestor`, `foreign_enable_link`,
`enable_link_unplanned`, `foreign_unit`, `foreign_drop_in`,
`legacy_installation_path`, `foreign_anchor`, `teardown_journal_present`,
`mount_inside_archived_tree`, `special_file_inside_archived_tree`, `archived_tree_bound`,
`node_identity_unreadable`, `forwarding_outside_contract`,
`kernel_object_requires_t4`, `unplanned_cgroup`, `workspace_profile_unavailable`,
`workspace_overlaps_installation`, `runtime_not_drained`,
`checkpoint_dependency`, `drain_unverified`, `inventory_request_required`,
`qualification_lane_not_initial` (see [above](#a-never-enrolled-install-whose-helper-started)),
`inventory_request_mismatch`, `inventory_refused`, `owner_not_deleted`,
`retained_object_shape`, `reboot_registration_v3_unsupported` (a
version 3 inventory request, refused by the reader before any root access; multi-generation
reboot contract §7 step 2), `workspace_bound`, and the inventory reader's own
family reasons (`unsupported_family`, `unsupported_root_context`,
`deleted_owner_history`, …).

What to do with an unattributed object is the design's answer: a typed workload
action, a reviewed evidence record (§5, not implemented), or a follow-up slice.
Never move or delete it by hand to make the plan applicable. The plan would then
attribute a tree that someone else edited.

## Submitting one inventory approval

This command is for controlled rehearsals with an explicitly enabled
[approval collector](../design/teardown-inventory-issuer.md#approval-sessions-on-26-december).
Normal control-plane startup leaves the collector disabled. A submission
cannot start a review, retrieve inventory, approve a plan or remove files.

Each administrator works on their own operator machine with an existing
HTTPS login. Obtain the expected statement SHA-256 from the independent
review and the Ed25519 public key from local custody. Both values use
64 lowercase hexadecimal digits. Never take either value from the offer.
Have the custodian sign the complete, domain-separated statement after
checking its scope against the reviewed installation and history. Keep
the private key with the custodian. The signature file contains exactly
64 raw bytes. The statement file holds at most 16 KiB, including its
domain prefix. Preserve the exact bytes without a trailing newline.

Use absolute paths under trusted directories. The statement and signature
must be regular files owned by the operator with a single link, no symlink
at the final component and no group or other permissions.

```sh
shapebox user teardown-approve \
  --origin "$CONTROL_ORIGIN" --ca-file "$CONTROL_CA" \
  --state-dir "$ADMIN_PROFILE" \
  --statement "$STATEMENT_FILE" --statement-sha256 "$REVIEWED_SHA256" \
  --public-key "$ADMIN_PUBLIC_KEY_HEX" --signature "$SIGNATURE_FILE"
```

The client checks the signature locally, verifies the administrator and
their slot, rechecks the session and sends only the digest and signature
in the request body. An `accepted` receipt confirms one submission for
the displayed digest. The other administrator must submit separately.
The issuer still needs a successful final audit transaction. If the reply
is lost, check the review with the coordinator before any resubmission.
