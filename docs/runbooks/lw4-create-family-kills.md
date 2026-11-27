# LW4: create-family kills on a real install (LNX-01)

Status: **NOT DRILLED.** Source-reviewed procedure only. No step here has run
on any host. This page credits no register row. It is the lab procedure the
[lab evidence plan](../lab-evidence-plan.md) names as missing for window
**LW4** ("a lab procedure for the create-family kills on real XFS, cgroups,
netns and Firecracker"). A row closes only when a merged report from this
window cites it.

The window kills the helper, or the node agent, at each durable step of a
machine create on lab02. It then checks that every run ends one of two ways:

- **full create**: the machine runs, and every resource it owns exists and is
  consistent; or
- **full cleanup**: after explicit recovery and ordinary deletion, the TAP,
  network namespace, veth, nft tables, network claim, cgroup leaf, disks,
  jail, helper records and CP compute reservation are all gone.

The step map, the durable records and the expected outcome per kill come from
the [LNX-01 step map](../lnx-01-interrupted-create.md#step-map). The local
proof is the fault matrices with a fake kernel side
(`internal/hostruntime/persistent_create_interrupt_linux_test.go`). This
window runs the same kill points against the production proofs that the
matrices do not reach: `inspectRecoveryResourcesLocation`, `recoveryDead`
and `recoveryEmptyCgroup` (`docs/lnx-01-interrupted-create.md:149-152`).

Do not edit the frozen `m5-*.md` runbooks. Never reboot lab02 in this window.

## Rows this window targets

From the [plan, LW4 row](../lab-evidence-plan.md#group-a-release-n-on-lab02):

| Row | What this page supplies | What stays open |
|---|---|---|
| [LNX-01](../security/findings-register.md#lnx-01) | The installed-host run of the create family: helper and node-agent kills at every durable step except the two refused windows, each ending in full create or full cleanup | power loss (below), cross-boot ([LNX-02](../security/findings-register.md#lnx-02)), two-host ([LNX-17](../security/findings-register.md#lnx-17)) |

The plan also puts LNX-04 (host-side pre-launch capacity validation) and an
OPS-10 part (helper metric values against `/proc` and cgroup files) in LW4.
This page does not cover them. They need their own steps in the same window.

### What this window must not do

**Do not open the LNX-18 or LNX-19 windows** (plan, LW4 prerequisites).
Recovery refuses both, and the host then stays fenced until a human decision
([LNX-01, windows that need a human decision](../lnx-01-interrupted-create.md#windows-that-need-a-human-decision)).
A refusal ends install A early and moves LW14 forward:

- **LNX-18 (W1):** a kill after the network namespace exists and before
  `persistent-ownership/<OP>.prepared.json` is committed (step 8).
- **LNX-19 (W2):** a kill that leaves a zero-length route, start intent or
  started record.

The second matters for timing. `writeExclusive` creates the record's final
name with `O_EXCL` first, then writes, fsyncs and closes it
(`internal/hostruntime/journal.go:190-225`). Ownership records do the same
(`internal/hostruntime/persistent_ownership.go:209-233`). So a record exists
**empty** for a moment. A kill timed to the record's appearance would often
open W2. The trigger below therefore waits for the record to be closed after
its write, and checks that it is non-empty, before it kills.

### Power loss is not in this window

The step map's power-loss column needs a host power-off, and that is a reboot
of lab02. Lab02 power control needs H-PWR, and the reboot cases are LW13's
([plan, LW13 row](../lab-evidence-plan.md#group-a-release-n-on-lab02)).
Kernel objects do not survive a reboot, so the power-loss outcome is the
cross-boot case [LNX-02](../security/findings-register.md#lnx-02). This page
lists the power-loss kill points for LW13 and runs none of them.

## Prerequisites

| ID | Prerequisite | Who | Notes |
|---|---|---|---|
| P-1 | LW1 passed: release N on lab02, node Ready; release N contains #683 | delegate | — |
| P-2 | Only fixture machines exist on lab02 | delegate | a helper kill kills every VMM in the unit (no `KillMode`; [INS-04 map (b) 1](../ins-04-oom-capacity.md#b-the-helper-itself-is-oom-killed)) |
| P-3 | **Gap G1 closed**: the trigger payload, committed, tested and pinned | delegate drafts, independent review | see [Gaps](#gaps-before-this-window-can-run) |
| P-4 | **Gap G2 closed**: the absence-observation payload, committed, tested and pinned | delegate drafts, independent review | read-only |
| P-5 | One fixture project `P` with a template for each network mode: `isolated_no_nic` and `restricted_ipv4_egress` | delegate | the matrices cover `create-isolated` and `create-restricted` (`docs/lnx-01-interrupted-create.md:128-129`) |

No human input is needed (plan, LW4 row). The standing operator rule applies
(Mac on AC power, lid open).

## Gaps before this window can run

- **G1: trigger payload `create-kill-at`.** It does not exist. Required
  behaviour, which its tests must pin:
  1. Inputs: the target unit (`helper` or `node`), the marker (one path
     pattern from the table in [§C](#c-kill-points)), and the operation ID once
     known. It refuses every other path.
  2. Watch for the marker with inotify `IN_CLOSE_WRITE` (files) or
     `IN_CREATE` (directories: `mkdir` has no empty-record window, and the
     K3 and K4 markers are empty directories). Polling is acceptable only if
     it checks size > 0 and that the bytes parse as JSON. The marker only
     starts the check: by the time the trigger acts, the target may have
     moved on and opened the next record, which step 4 judges.
  3. On the trigger, freeze the helper's own cgroup
     (`$H/supervisor/cgroup.freeze` = 1). The helper and the commands it runs
     (`ip`, `nft`, copies) are in `supervisor`; VMMs are not
     (`internal/hostruntime/cgroup_linux.go:159-184`). Freezing therefore
     stops the create where it is, without touching other VMMs.
  4. While frozen, take the [§B record set](#b-names-and-reads). Then decide:
     - **thaw, do not kill**, if any route, intent, started or ownership
       record of the operation is zero-length (W2), or if
       `ac-persistent-<OP>` exists and `prepared.json` is absent or
       zero-length (W1), or if `$H/supervisor/cgroup.procs` holds any PID
       besides the helper's `MainPID`. The last rule closes the race in
       [LNX-01 W1](../lnx-01-interrupted-create.md#windows-that-need-a-human-decision):
       an in-flight `ip netns add` child (`fixedCommand`) is frozen with the
       helper, does not die with it, and could create the namespace after
       this check. Record the case as `missed:<window>` (`missed:child` for
       the last rule);
     - otherwise SIGKILL the target's `MainPID` through a pidfd, as the earlier
       helper crash fixture does (`scripts/lab/helper_crash_fixture.py:116-128`),
       and then thaw. The freeze is held at most 5 s.
  5. Prove the kill from systemd (`ExecMainCode=2`, `ExecMainStatus=9`) and
     print the step actually reached, judged from the records present, not
     from the marker.
  6. For a node-agent kill, the helper is not frozen. The trigger freezes the
     node unit's cgroup instead
     (`/sys/fs/cgroup/system.slice/agents-cloud-node.service/cgroup.freeze`),
     then applies the same rule to the inbox: thaw without a kill if any
     `command-inbox/*.json` is zero-length. `writeCommandImmutable` also
     creates with `O_EXCL` before it writes
     (`internal/nodeclient/commands.go:236-272`), and an empty command or
     receipt fails the whole inbox read (`internal/nodeclient/commands.go:198-220`),
     so the restarted agent would refuse every command. Otherwise it kills the
     node unit's `MainPID` and thaws.
  7. cgroup v2 delivers a fatal signal to a frozen task, so the SIGKILL in
     step 4 lands while the cgroup is still frozen.
- **G2: absence-observation payload.** It runs the read set below, and it must
  not write. Precedent: `scripts/lab/observe_network_d03_absence.py`, which is
  bound to its own run and cannot be reused as is.
- **G3: workspace path.** `$WS` and the node state directory are release N
  install values. LW1 does not record them yet. Read them from the installed
  helper profile and from `<data_dir>/service-agent`
  (`internal/serviceinstall/apply.go:149`).

## Conventions

[M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase):
pinned QGA runner, `compose` and `send`, the global stop conditions, no retry
of a mutating payload, no deletion to make a step pass.

## B. Names and reads

For a create with start operation `OP`, owner `OWN`, and network claim with
the same ID:

| Resource | Path or name | Source |
|---|---|---|
| fleet route (host capacity reservation) | `$WS/fleet/<OP>.json`; `command_sha256` in it is the recovery `--command-sha` | `internal/hostruntime/fleet.go:207`, `internal/hostruntime/fleet.go:573` |
| owner workspace | `$WS/fleet/<OWN>/` | `internal/hostruntime/fleet.go:219` |
| lifecycle records | `$WS/fleet/<OWN>/persistent/<OP>.{intent,started,stopped}.json` | step map rows 5, 6, 12 |
| disks and jail | `$WS/fleet/<OWN>/persistent-disks/<OP>/`, jail `…/jails/firecracker/<OP>/root` | `internal/hostruntime/persistent_linux.go:137`, `internal/hostruntime/persistent_linux.go:208-209` |
| ownership records | `$WS/fleet/<OWN>/persistent-ownership/<OP>.{prepared,launched,receipt}.json` | `internal/hostruntime/persistent_linux.go:184` |
| network namespace | `ac-persistent-<OP>` (`/run/netns/…`) | `internal/hostruntime/persistent_linux.go:135-136` |
| network claim | `$WS/persistent-network/<OP>.{intent,staged,activation-intent,active,released}.json` | `internal/hostruntime/network_pool_linux.go:314` |
| host veth and nft tables | `acpo<OP[:10]>` (host), `acpi<OP[:10]>` (namespace); `inet acpn_<OP[:12]>` in the host, and `inet` + `arp` `acpn_<OP[:12]>` in the namespace; `tap0` in the namespace | `internal/hostruntime/network_pool_linux.go:81` |
| cgroup leaf | `$H/persistent/<OP>` | `internal/hostruntime/persistent_linux.go:135` |
| node inbox | `<state>/command-inbox/<id>.command.json`, `.receipt.json` | `internal/nodeclient/commands.go:29` |
| CP | machine row and `observed_state`; the reservation's `compute_released_at` | `internal/machines/stop.go:286` |

`$H` = `/sys/fs/cgroup/system.slice/agents-cloud-helper.service`
(`internal/hostruntime/cgroup.go:3`).

Read set (G2 payload body, read-only):

```bash
ls -la --time-style=full-iso "$WS/fleet" "$WS/fleet/$OWN" "$WS/fleet/$OWN"/persistent* 2>&1
find "$WS/fleet/$OWN" "$WS/persistent-network" -maxdepth 3 -name "$OP*" -printf '%p %s %y\n'
ip -j netns list; ip -j link show | grep -F -e "acpo${OP:0:10}" || true
ip netns exec "ac-persistent-$OP" ip -j link show 2>&1          # tap0, acpi…
/usr/sbin/nft -j list tables; ip netns exec "ac-persistent-$OP" /usr/sbin/nft -j list tables 2>&1
ls -d "$H/persistent/$OP" 2>&1 && cat "$H/persistent/$OP/cgroup.procs"
pgrep -a -f "firecracker.*$OP" || echo no_vmm
systemctl show agents-cloud-helper.service agents-cloud-node.service -p MainPID,ActiveState,NRestarts,ExecMainCode,ExecMainStatus
cat "$H/supervisor/cgroup.freeze"
```

## A. Pre-checks

1. [M3 fresh cycle §A.1–A.4](m3-lab02-fresh-cycle.md#a-pre-checks-before-each-lab-window)
   with release N's boot ID and node ID. Parent comparison before.
2. P-2. Record CP reservations (`agents_cloud_capacity_reserved`,
   `docs/observability.md:81`) as **C0**.
3. One uninterrupted create and delete per network mode. Record the time
   between the first and the last record (the window each kill point has),
   and the full record set while running. This is the reference for "full
   create".

## C. Kill points

One fresh machine per row. Run each row once per network mode, unless the row
says otherwise. Steps 0–2 are CP-side and have no host kill (step map rows
0–2).

| Kill | Step (map row) | Trigger marker (closed, non-empty) | Target | Expected (step map) | Ends in |
|---|---|---|---|---|---|
| K1 | 1 inbox | `command-inbox/<id>.command.json` present, `.receipt.json` absent | node | inbox re-read; the unacked command is acked again | full create |
| K2 | 3 route | `fleet/<OP>.json` | helper | `Inspect` not-found; the route keeps the slot; the node's retry completes the create | full create |
| K3 | 4 owner workspace | `fleet/<OWN>/` exists, `persistent/` absent | helper | retry | full create |
| K4 | 5 journal dir | `fleet/<OWN>/persistent/` exists and is empty | helper | retry; the empty directory is no history ([LNX-20](../security/findings-register.md#lnx-20) regression) | full create; admission of a second machine is not fenced |
| K5 | 6 start intent | `persistent/<OP>.intent.json`, no `persistent-disks/<OP>` | helper | recovery proves absence, removes nothing | full cleanup |
| K6 | 7 disks | `persistent-disks/<OP>/` with the disk files, no `ac-persistent-<OP>` | helper | recovery; disks retained, then removed by deletion | full cleanup |
| — | 8 netns … prepared | **never killed** (W1). The trigger thaws | — | — | — |
| K7 | 9 prepared | `persistent-ownership/<OP>.prepared.json`, no `.launched.json` | helper | recovery: the pinned cgroup must be empty or gone; drain | full cleanup |
| K8 | 10 launched | `.launched.json`, no `.started.json` | helper | systemd kills the VMM with the unit; recovery drains. If a VMM is still alive in the pinned cgroup, recovery refuses: stop and report (recovery never signals) | full cleanup |
| K9 | 11 boot | as K8, plus 1 s | helper | as K8 | full cleanup |
| K10 | 12 started | `persistent/<OP>.started.json` | helper | existing owner-lost recovery; a running VMM is never adopted | full cleanup (receipt cause `helper_owner_lost`) |
| K11 | 3–12, any | the helper's start is in flight (any of the markers K2–K10) | node | the helper start continues on the manager context; the node's retry finds it | full create |
| K12 | 12 started, before report | `.started.json` present and the CP still `pending` | node | the restarted agent reports the runtime | full create |

Power-loss column, for LW13 only: K2–K10 each have a power-loss form (route
lost → retry; intent durable → recovery; kernel objects gone after reboot,
which is LNX-02). None runs here.

### Per kill: procedure

1. Read set before (G2). Start the create:
   `vmctl user create …` / `vmctl user start …`, with a fresh `--request`.
2. Send `create-kill-at` (G1) with the row's target and marker. Keep its
   output: trigger time, frozen record set, decision (`killed` or
   `missed:<W1|W2>`), systemd kill proof, step reached.
3. A `missed` row is not a failure. Let that create finish, delete the
   machine, and run the row again on a new machine, at most three times. Three
   misses: record the row as not reached.
4. Wait for both units to be `active` again (helper `RestartSec=10s`,
   `internal/serviceinstall/units.go:69-70`; node `Restart=on-failure`,
   `internal/serviceinstall/units.go:30`). Check `$H/supervisor/cgroup.freeze`
   reads `0`.
5. **Full-create rows:** wait for the CP to show `running`. Take the read set:
   it must equal A.3's reference set, with no extra record. Then stop and
   delete the machine and go to step 7.
6. **Full-cleanup rows:** the node's retry is refused while the start intent
   has no terminal. That is expected, because recovery is explicit. Run, as
   root on lab02:

   ```bash
   vmctl node runtime-recover --helper-config /etc/agents-cloud-services/helper.json \
     --operation "$OP" --command-sha "$(jq -r .command_sha256 "$WS/fleet/$OP.json")" \
     --recovery-id "$REC_ID"
   ```

   (`cmd/vmctl/runtime_recovery.go:20-32`; the dispatch is at
   `cmd/vmctl/main.go:39-41`; the request shape is
   `internal/hostruntime/persistent_recovery.go:25-27`.) Expected receipt:
   `scope` `persistent_linux_recovery`, `cause` `create_interrupted`
   (K5–K9, `internal/hostruntime/persistent_recovery.go:46`) or
   `helper_owner_lost` (K10, `internal/hostruntime/persistent_recovery.go:235`),
   `cleanup_verified: true`, `disks_preserved: true`. Expect the CP to release
   compute only (`docs/lnx-01-interrupted-create.md:24-27`). Then delete the
   machine through the CP. Retry a lost response only with the same
   `--recovery-id`.
7. Read set after (G2). For full cleanup **every** row of [§B](#b-names-and-reads)
   must be absent, except the CP machine row (deleted state). The network
   claim must end `.released.json`. CP reservations must return to **C0**.
8. Admission check: create and delete one more machine. It must succeed, so
   nothing is left fencing the host.

## Stop conditions

The [M3 fresh cycle stop conditions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply. In addition, stop, keep every file and report when:

- a non-fixture machine exists on lab02;
- the trigger killed in W1 or W2 (its own check failed), the restarted node
  agent refuses its command inbox, or recovery refuses
  an owner: the host is fenced. Do not remove anything by hand
  ([LNX-01](../lnx-01-interrupted-create.md#windows-that-need-a-human-decision):
  "Any manual removal of the objects or records is outside the safety
  rules"). Report; LW14 moves forward;
- a full-create row ends with an extra record or a missing resource, or a
  full-cleanup row leaves any resource of §B;
- a recovery receipt has a cause other than the row's, or
  `cleanup_verified`/`disks_preserved` false;
- the CP releases disk with compute, or releases compute before the receipt or
  stop proof;
- `$H/supervisor/cgroup.freeze` reads `1` after a row, or the freeze lasted
  more than 5 s;
- a helper restart loop (`NRestarts` rises by more than one per kill), or the
  unit hits `StartLimitBurst=5` (`internal/serviceinstall/units.go:58`). Pace
  helper kills at least 70 s apart: five starts in 300 s trips the limit;
- a VMM of the killed create is still alive after the helper restart (K8–K10).

## Evidence to keep

Per row and mode: the trigger output (frozen record set, decision, kill
proof, step reached), the read set before and after, the helper and node
journals from the kill to the end of the row, the recovery receipt when there
is one, `vmctl user machines` before and after, CP reservations, and the
admission check. Once: A.3's reference sets and timings, both units'
properties, and the parent comparison before and after. The report gives one
line per row: step reached, outcome (`full create`, `full cleanup`, `missed`,
`refused`), and the residue found (none expected).

## Teardown

1. Delete every fixture machine through the CP.
2. Read set: no `$WS/fleet/<OP>*`, no `ac-persistent-*` of this window, no
   `acpo*` veth, no `acpn_*` tables of this window, no `$H/persistent/<OP>`.
3. CP reservations equal C0, and parent comparison equal.

## Validation of this page

The `path:line` citations were checked with the `internal/docscheck`
citation logic against this branch. Nothing was run on any host.
