# Node teardown apply and verify (lab only)

Status: DRAFT. This is CKP-02 slice T3 of the
[failed-installation teardown design](../design/failed-installation-teardown.md).
**Lab drills only.** Human question Q4 asks whether a reviewed decision record may stand in for
a control-plane readiness statement on production nodes. The owner took the proposal on 2026-12-05
([decisions brief](../decisions-brief.md) U3), but the code still takes only `"use": "lab_drill"`. It
refuses every other value with `decision_production_use_refused`, and every receipt
reports `cp_unverified`. The command cannot tell a lab host from a production host:
`"use": "lab_drill"` is the operator's attestation in the reviewed record, so writing it
for a production node is a misuse, not a supported path. On a production node, follow
[uninstall and teardown](uninstall.md) instead.

`shapebox node teardown-apply` applies one reviewed [teardown plan](node-teardown-plan.md)
to a **drained** failed installation:

- it stops the node and helper units (and the network oneshot) through systemd and
  clears `failed` with `reset-failed`;
- it requires the helper's delegated cgroup subtree to be unpopulated and
  `/run/shapebox-helper` to be gone;
- it rolls back managed forwarding through the product command, in the same boot
  only;
- it **archives** every attributed object and deletes nothing;
- it writes a receipt.

`shapebox node teardown-verify` repeats the receipt's checks and writes nothing.

What T3 does not do: purge archived bytes (T6), remove kernel objects (T4 and T7),
remove the `shapebox` account (Q3, retained), touch the runtime workspace (retained
under Q1, including the empty qualification lane of a never-enrolled install, see
[plan](node-teardown-plan.md#a-never-enrolled-install-whose-helper-started), and the
history of a node that qualified or ran machines, see
[plan](node-teardown-plan.md#a-node-that-qualified-or-ran-machines)), or call
the control plane (T5). Teardown does not touch the control plane: for an enrolled
node that will not return, revoke its identity afterwards
([nodes](nodes.md#revocation)).

After apply, archiving the install journal and installation paths allows
a fresh `service-plan` and `service-apply` to reuse those paths. The
installer rechecks the retained workspace and enrolls with a new ticket.
Prior archives still block the [fresh lab baseline](../runbooks/release-n-format4.md#review-the-lab02-reinstall-baseline-offline)
and a new teardown plan.

Keep [each installation separate](../design/teardown-inventory-issuer.md#installation-boundaries-after-reinstall).
Review each installation under the exclusive lock on its original,
verified `DATA` directory. Each export needs its own two-administrator
approval and audit event. A verified receipt cannot supply those
approvals. Preserve all archives and stop if any record has no clear
owner. Separate reviews grant no permission to clear mixed history.

## 1. Before you start

1. Do the typed workload teardown and cordon the node, as in
   [uninstall](uninstall.md#order-typed-workload-teardown-first). For an install that
   never redeemed its ticket (`"enrollment": "never_enrolled"` in the plan), cancel
   the ticket instead: `shapebox user enrollment-ticket-cancel --reason withdrawn`
   ([nodes](nodes.md)).
   You need not stop the node and helper units first: apply stops them. But apply
   refuses any difference from the reviewed plan (`plan_changed`), and a serving
   node agent keeps writing its state directory, so either stop both units before
   the plan or let a failing unit reach `failed`, and start neither between plan
   and apply. In the [R8 drill](../reports/r8-fresh-install-drill-2026-12-10.md) a
   plan made with the node unit `failed` and the helper still active applied
   cleanly.
2. Write the decision record as a root-owned file, not group- or world-writable,
   with no symlink on its path:

```json
{"version": 1, "kind": "shapebox-node-teardown-decision", "use": "lab_drill",
 "hostname": "lab02-node", "machine_id_hash": "<64 hex, as in the plan host block>",
 "install_plan_sha256": "<install plan digest>",
 "enrollment": "enrolled", "node_id": "<node id>",
 "workload_teardown": "typed_teardown_completed",
 "reason": "…", "decided_by": "…", "reference": "…"}
```

   On a node that ran machines, `typed_teardown_completed` is checked on disk: the
   plan refuses each owner that is not a completed machine delete with
   `owner_not_deleted`. A machine that is only stopped keeps its disks; delete it
   with the typed command, or write `"workload_teardown": "loss_accepted"` to
   retain it as it is.

   For a never-enrolled install, set `"enrollment": "never_enrolled"` and replace
   `node_id` and `workload_teardown` with `"ticket_id"`, `"reserved_node_id"` and
   `"ticket_cancellation": "cancelled_withdrawn"`. `workload_teardown` is
   `typed_teardown_completed` or `loss_accepted`. Unknown fields are refused. The record
   must name the same host, machine, install plan and enrollment shape that the
   planner observes, or the plan is refused with `decision_mismatch`.
3. Build the plan with the record. Its file SHA-256 is then bound into `cp`:

```sh
shapebox node teardown-plan --install-plan /root/service-plan.json \
  --decision /root/teardown-decision.json --output /root/teardown-plan.json
```

   Review the plan. It must say `"applicable": true` and `"cp_binding":
   "decision_record"` (or `"ticket_cancellation_record"`).

## 2. Check, then apply

### Inventory authority

If a v1 plan used the inventory reader to attribute its workspace, stop
after [read-only planning](node-teardown-plan.md). Even with a reviewed
lab decision, `teardown-apply --check`, a fresh apply and an interrupted
apply refuse with `inventory_authority_required`. The plan records the
request and graph digests. The [owner rule](../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply)
also requires binding the exact signed export, original installation and
workspace history to the plan, then checking both administrators and
unchanged history with the control plane under the exclusive `DATA` lock
immediately before apply.

Preserve the plan, journal, workspace and archives. Escalate for reviewed
recovery under INS-46. Do not edit the journal, construct a request by hand
or remove evidence to obtain another plan. Ordinary drain-verified
retention and [verification of completed receipts](#3-verify) are unchanged.

### Checking an eligible plan

```sh
shapebox node teardown-apply --check \
  --plan /root/teardown-plan.json --plan-sha256 <plan_sha256> --confirm <hostname> \
  --install-plan /root/service-plan.json --decision /root/teardown-decision.json
```

`--check` takes the installer lock, re-observes the host, re-derives the plan and
runs every identity check. It then stops before writing anything (`"status":
"checked"`). Run the same command without `--check` to apply.

Before a fresh apply or resume writes anything, it also locks
`/etc/systemd/system` exclusively. If another installation or rollback
review holds the directory, apply reports `installer_lock_busy`. Wait for
that operation to finish and check the plan again. Read-only checks and
verification of a completed receipt do not take this second lock.

What apply refuses, before it changes anything:

- a plan file whose SHA-256 is not `--plan-sha256` (`plan_sha256_mismatch`), or a
  plan that is not canonical (`invalid_teardown_plan`);
- a plan that is not applicable (`plan_not_applicable`), has no decision binding
  (`cp_unbound`), or is not for lab use (`decision_production_use_refused`);
- a `--confirm` that is not the plan's hostname (`confirmation_mismatch`), or a
  decision record or install plan that is not the one the plan binds
  (`plan_input_mismatch`);
- another machine, `DATA` filesystem or hostname, another mount in the plan's boot,
  or a reboot when the plan rolls back forwarding (`host_changed`, with the field
  as its path; [host identity across a reboot](node-teardown-plan.md#host-identity-across-a-reboot)).
  A first run after a reboot is refused with `plan_changed`, because the plan binds
  its boot and mount ID: plan again. A run that resumes a committed journal after
  a reboot (a crash or power loss during apply) continues when the `DATA`
  filesystem is the same and the plan has no forwarding rollback;
- **any** difference between the plan re-derived now and the reviewed file
  (`plan_changed`), for example a new file, a swapped inode or changed bytes. A unit
  that is still restarting can change its state directory. Wait until it stays
  `failed` (it gives up after its start limit), then plan again;
- another plan's journal in `DATA/service-teardown` (`teardown_journal_foreign`), or
  a busy installer lock (`installer_lock_busy`);
- an archived object on another mount than its root (`cross_filesystem_archive`), or a
  mount at or below one (`mount_inside_archived_tree`).

### What apply does

1. It creates the journal `DATA/service-teardown/<plan_sha256>/`. `plan.json` and
   `steps/` are written under `<plan_sha256>.creating` and committed with one rename.
2. It runs each plan action as `steps/NNN-<kind>.intent.json`, then the action,
   then `steps/NNN-<kind>.result.json`. Both records are written exclusively and
   fsynced. The order is: stop node, stop helper, `reset-failed` both,
   `verify_stopped`, forwarding rollback, stop and `reset-failed` the network
   oneshot, archives (the install journal last), `daemon-reload`.
3. **Archive.** Each object is renamed with `renameat2(RENAME_NOREPLACE)` into the
   anchor of its root: `/etc`, `/opt`, `/var/lib` or `DATA`, each
   `<root>/.shapebox-node-teardown-<plan_sha256>/`. Every anchor is root-owned
   `0700` with an `.owner.json` record. The archived name is `NNN-<basename>`, so
   inodes and bytes are kept. An object on another mount than its root is refused
   (`cross_filesystem_archive`, by `statx` mount ID), and so is a mount at or below an
   archived object (`mount_inside_archived_tree`). Both are checked for every archive
   before the journal is created (and by `--check`), and again before each rename.
   - The ticket and the publication credentials are only `fstatat`'d, never opened,
     by the planner, by apply and by verify.
   - `DATA/service-agent` and `DATA/service-network` move with one rename, and no
     name inside them is opened.
   - Before a directory moves, every planned child keeps its identity (non-secret
     files are re-hashed), and no unplanned name may have appeared.
   - Disabling a unit is the archive of its enablement link: a rename, not
     `systemctl disable`.
4. `daemon-reload`, after which every planned unit must be `not-found`, `inactive`
   and without a fragment.
5. `receipt.json` in the journal: every step's outcome, each archived object's old
   path, new path and identity, the anchors, the forwarding result, the CP block
   (`cp_unverified`, `lab_drill`) and what was retained.

stdout is one JSON report:

```json
{"status": "applied", "plan_sha256": "…", "receipt": "DATA/service-teardown/<sha>/receipt.json",
 "receipt_digest": "…", "archived": 9, "steps": 18, "forwarding": "rolled_back",
 "cp": "cp_unverified", "use": "lab_drill", "scope": "drained_archive_t3_lab_only"}
```

### Crashes and re-runs

For an unfinished [inventory-backed v1 plan](#inventory-authority), the
refusal also applies after journal commit, even if the request is omitted.
A completed run with a verified receipt can still report `already_applied`
without further actions.

For other plans, re-run the identical command. A re-run with the same
`--plan-sha256` resumes from the journal:

- a step that has a result is skipped after its post-condition is re-checked (a
  unit that started again is refused);
- a step that has only an intent is completed if its post-state is observed, and
  run if its pre-state is observed;
- any other state stops with `teardown_recovery_required` and changes nothing.

Before any further step acts, the re-run re-checks every remaining archive. A
planted or swapped object, a foreign `.creating` anchor or an anchor symlink stops
it first. After the receipt, a re-run reports `already_applied`, verifies the
receipt and changes nothing.

`helper_not_stopped` (the helper cgroup is still populated or the runtime directory
is still there) and `unit_not_stopped` leave the earlier stops in place. Re-run the
command once the processes are gone.

After a completed teardown, `DATA/service-install` is gone, so a fresh `service-apply`
is not blocked. `DATA/service-teardown` and the anchors stay until a later purge
(T6). A new `teardown-plan` on that host refuses them (`teardown_journal_present`,
`foreign_anchor`), so it never continues or adopts an earlier run.

## 3. Verify

```sh
shapebox node teardown-verify --receipt DATA/service-teardown/<plan_sha256>/receipt.json
```

It checks:

- every anchor (owner, mode and inode) and its owner record;
- every archived object: absent at its old path and present at its new path with the
  same identity;
- every planned unit: `not-found` and `inactive`;
- `/run/shapebox-helper`: absent.

It writes nothing, so another operator can run it. `"status": "verified"`, or
`"failed"` with `problems[]` naming the objects.

## 4. Lab drill

The T3 lab drill runs on a fresh lab02 install that is failed on purpose. It is
tracked separately and is not part of this slice's tests. The local tests run as
root in a disposable container with a fake systemd seam (§T3 in the
[design](../design/failed-installation-teardown.md#6-slices)).
