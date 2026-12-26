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
and `recoveryEmptyCgroup` (`docs/lnx-01-interrupted-create.md:291-294`).

Do not edit the frozen `m5-*.md` runbooks. Never reboot lab02 in this window.

## Rows this window targets

From the [plan, LW4 row](../lab-evidence-plan.md#group-a-release-n-on-lab02):

| Row | What this page supplies | What stays open |
|---|---|---|
| [LNX-01](../security/findings-register.md#lnx-01) | The installed-host run of the create family: helper and node-agent kills at every durable step except the two refused windows, each ending in full create or full cleanup | power loss (below), cross-boot ([LNX-02](../security/findings-register.md#lnx-02)), two-host ([LNX-17](../security/findings-register.md#lnx-17)) |
| [LNX-04](../security/findings-register.md#lnx-04) | [§L](#l-host-side-pre-launch-capacity-refusal-lnx-04): the helper's own pre-launch `MemAvailable` refusal on a real node, with a control run and the retry after the pressure ends | placement spill and races across two real nodes (LNX-05, LW18) |
| [OPS-10](../security/findings-register.md#ops-10) part | [§O](#o-helper-metrics-on-a-real-node-ops-10-part): the helper poll, launch-stage, relay, cgroup and filesystem values checked against `/proc`, cgroup files and `statvfs` on a real node | the VMM-exit hook (INS-40, LW7), guest session readiness (LAB-21), alert thresholds (an operator decision) |

### What this window must not do

**Do not open the LNX-18 or LNX-19 windows** (plan, LW4 prerequisites).
A release without the N3 rules (owner decision 5 December 2026,
[PR #865](https://github.com/Shapehost/shapebox/pull/865)) refuses both, and
the host then stays fenced
([LNX-01, windows W1 and W2](../lnx-01-interrupted-create.md#windows-w1-and-w2-owner-decision-n3)).
Opening them on purpose on a release with N3 is a separate, later LW4
extension.
A refusal ends install A early and moves LW14 forward:

- **LNX-18 (W1):** a kill after the network namespace exists and before
  `persistent-ownership/<OP>.prepared.json` is committed (step 8).
- **LNX-19 (W2):** a kill that leaves a zero-length route, start intent or
  started record.

The second matters for timing. `writeExclusive` creates the record's final
name with `O_EXCL` first, then writes, fsyncs and closes it
(`internal/hostruntime/journal.go:225-260`). Ownership records do the same
(`internal/hostruntime/persistent_ownership.go:226-250`). So a record exists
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
| P-5 | One fixture project `P` with a template for each network mode: `isolated_no_nic` and `restricted_ipv4_egress` | delegate | the matrices cover `create-isolated` and `create-restricted` (`docs/lnx-01-interrupted-create.md:270-271`) |
| P-6 | §L and §O payloads committed, tested and pinned ([Pins of the LW4 payloads](#pins-of-the-lw4-payloads)) | delegate drafts, independent review | `lw4-mem-balloon.sh` (mutating), `lw4-ops10-observe.sh` (read-only); unit tests on a fake tree only, not run on any host |
| P-7 | The node's `metrics_listen` is set (for §O) | delegate | if not, §O is "not configured"; §L still runs |

No human input is needed (plan, LW4 row). The standing operator rule applies
(Mac on AC power, lid open).

## Gaps before this window can run

The [lab-create-kill source](lw4-create-kill-tool.md) implements both
payloads. P-3 and P-4 still require independent review and a
[reproducible build pin](lw4-create-kill-tool.md#build-and-pin) for
the selected release. A historical build digest cannot clear either
prerequisite. The following describes the review criteria.

- **G1 trigger.** Compare `lab-create-kill trigger` with these requirements.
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
       [LNX-01 W1](../lnx-01-interrupted-create.md#windows-w1-and-w2-owner-decision-n3):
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
     (`/sys/fs/cgroup/system.slice/shapebox-node.service/cgroup.freeze`),
     then applies the same rule to the inbox: thaw without a kill if any
     `command-inbox/*.json` is zero-length. The inbox writer
     (`writeImmutableAt`, `writeCommandImmutable` before SEC-90 slice 2) also
     creates with `O_EXCL` before it writes
     (`internal/nodeclient/journal_write.go:139-175`), and an empty command or
     receipt fails the whole inbox read (`internal/nodeclient/commands.go:194-216`),
     so the restarted agent would refuse every command. Otherwise it kills the
     node unit's `MainPID` and thaws.
  7. cgroup v2 delivers a fatal signal to a frozen task, so the SIGKILL in
     step 4 lands while the cgroup is still frozen.
- **G2 absence observation.** Review the read-only
  [absence report](lw4-create-kill-tool.md#absence-g2) and its control
  plane evidence. The manual read set supplements this report. An
  observation bound to a different run cannot substitute for it.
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
| fleet route (host capacity reservation) | `$WS/fleet/<OP>.json`; `command_sha256` in it is the recovery `--command-sha` | `internal/hostruntime/fleet.go:156`, `internal/hostruntime/fleet.go:557` |
| owner workspace | `$WS/fleet/<OWN>/` | `internal/hostruntime/fleet.go:865` |
| lifecycle records | `$WS/fleet/<OWN>/persistent/<OP>.{intent,started,stopped}.json` | step map rows 5, 6, 12 |
| disks and jail | `$WS/fleet/<OWN>/persistent-disks/<OP>/`, jail `…/jails/firecracker/<OP>/root` | `internal/hostruntime/persistent_linux.go:144`, `internal/hostruntime/persistent_linux.go:231-232` |
| ownership records | `$WS/fleet/<OWN>/persistent-ownership/<OP>.{kernel-intent,prepared,launched,receipt}.json` | `internal/hostruntime/persistent_ownership_linux.go:203-230` |
| network namespace | `ac-persistent-<OP>` (`/run/netns/…`) | `internal/hostruntime/persistent_linux.go:142-143` |
| network claim | `$WS/persistent-network/<OP>.{intent,staged,activation-intent,active,released}.json` | `internal/hostruntime/network_pool_linux.go:362` |
| host veth and nft tables | `acpo<OP[:10]>` (host), `acpi<OP[:10]>` (namespace); `inet acpn_<OP[:12]>` in the host, and `inet` + `arp` `acpn_<OP[:12]>` in the namespace; `tap0` in the namespace | `internal/hostruntime/network_pool_linux.go:83` |
| cgroup leaf | `$H/persistent/<OP>` | `internal/hostruntime/persistent_linux.go:142` |
| node inbox | `<state>/command-inbox/<id>.command.json`, `.receipt.json` | `internal/nodeclient/commands.go:29` |
| CP | machine row and `observed_state`; the reservation's `compute_released_at` | `internal/machines/stop.go:286` |

`$H` = `/sys/fs/cgroup/system.slice/shapebox-helper.service`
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
systemctl show shapebox-helper.service shapebox-node.service -p MainPID,ActiveState,NRestarts,ExecMainCode,ExecMainStatus
cat "$H/supervisor/cgroup.freeze"
```

## A. Pre-checks

1. [M3 fresh cycle §A.1–A.4](m3-lab02-fresh-cycle.md#a-pre-checks-before-each-lab-window)
   with release N's boot ID and node ID. Parent comparison before.
2. P-2. Record CP reservations (`shapebox_capacity_reserved`,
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
   `shapebox user create …` / `shapebox user start …`, with a fresh `--request`.
2. Once authorized and pinned, use the [G1 trigger](lw4-create-kill-tool.md#trigger-g1)
   for the reviewed row. Retain the trigger time, frozen record set,
   exact decision, systemd proof and step reached. Preserve the full
   reason for every missed or refused observation. A refusal supplies
   no kill evidence.
3. A `missed` row is not a failure. Let that create finish, delete the
   machine, and run the row again on a new machine, at most three times. Three
   misses: record the row as not reached.
4. Wait for both units to be `active` again (helper `RestartSec=10s`,
   `internal/serviceinstall/units.go:80-81`; node `Restart=on-failure`,
   `internal/serviceinstall/units.go:30`). Check `$H/supervisor/cgroup.freeze`
   reads `0`.
5. **Full-create rows:** wait for the CP to show `running`. Take the read set:
   it must equal A.3's reference set, with no extra record. Then stop and
   delete the machine and go to step 7.
6. **Full-cleanup rows:** the node's retry is refused while the start intent
   has no terminal. That is expected, because recovery is explicit. Run, as
   root on lab02:

   ```bash
   shapebox node runtime-recover --helper-config /etc/shapebox-services/helper.json \
     --operation "$OP" --command-sha "$(jq -r .command_sha256 "$WS/fleet/$OP.json")" \
     --recovery-id "$REC_ID"
   ```

   (`cmd/shapebox/runtime_recovery.go:21-33`; the dispatch is at
   `cmd/shapebox/main.go:43-45`; the request shape is
   `internal/hostruntime/persistent_recovery.go:25-27`.) Expected receipt:
   `scope` `persistent_linux_recovery`, `cause` `create_interrupted`
   (K5–K9, `internal/hostruntime/persistent_recovery.go:52`) or
   `helper_owner_lost` (K10, `internal/hostruntime/persistent_recovery.go:278`),
   `cleanup_verified: true`, `disks_preserved: true`. Expect the CP to release
   compute only (`docs/lnx-01-interrupted-create.md:24-27`). Then delete the
   machine through the CP. Retry a lost response only with the same
   `--recovery-id`.
7. Read set after (G2). For full cleanup **every** row of [§B](#b-names-and-reads)
   must be absent, except the CP machine row (deleted state). The network
   claim must end `.released.json`. CP reservations must return to **C0**.
8. Admission check: create and delete one more machine. It must succeed, so
   nothing is left fencing the host.

## L. Host-side pre-launch capacity refusal (LNX-04)

The CP admits a create against the node's reported capacity. It never reads
the host's free memory. The helper checks that itself before anything of the
create exists. Fleet admission (`internal/hostruntime/fleet.go:549`, function
at `internal/hostruntime/fleet.go:371-434`) sums the memory budget
(`memory_mib + overhead_mib`) of every active runtime, adds the new one and the
qualification reserve, checks the ancestor cgroups, and refuses with `ErrBusy`
when `MemAvailable` is below that sum plus 256 MiB
(`internal/hostruntime/qualification_lane.go:139-169`,
`internal/hostruntime/fleet_linux.go:15-41`). This happens before the route
record is written (`internal/hostruntime/fleet.go:557`). `ErrBusy`'s text is
`smoke busy` (`internal/hostruntime/journal.go:16`). If fleet admission
passes, `persistentAdmission` checks the one runtime again before the start
intent (`internal/hostruntime/persistent_linux.go:34-75`, called at
`internal/hostruntime/persistent.go:201`). No real node has exercised either
check ([scheduling evidence](../scheduling-capacity-evidence.md#still-requires-two-physical-hosts-m2-gate)).
Nothing in them needs a second host.

The window lowers `MemAvailable` with the pinned balloon payload
[`lw4-mem-balloon.sh`](../../scripts/lab/lw_lab02/README.md). It is labelled
lab fault injection. It maps and `mlock()`s anonymous memory until
`MemAvailable` reaches `LEAVE_MIB`, holds it for `HOLD_S`, then frees it.
It sets its own `oom_score_adj` to 1000, frees everything below a 512 MiB
floor, and is freed by the kernel if it is killed. It changes no sysctl,
cgroup or unit. Lowering the helper's `MemoryMax` is LW7's INS-04 drill, not
this one.

**Threshold.** `T` (MiB) = Σ `memory_mib + overhead_mib` over the active
persistent runtimes (each route's `runtime_profile` in `$WS/fleet/*.json`)
\+ the new machine's template `memory_mib + overhead_mib`
\+ `qualification_reserve.memory_mib` of the helper's resource envelope (0
if absent) \+ 256. With P-2 and no machine running, only the new machine and
the reserve count. Record every input. If `T − 512 < 1024`, L.3 cannot run
above the balloon's 1024 MiB minimum: record "not run: T too small".

```bash
X="$K/scripts/lab/lw_lab02"
compose "$E/l2-balloon.sh" "$X/lw4-mem-balloon.sh" BOOT_ID=$BOOT RUN=$RUN LEAVE_MIB=$((T + 1024)) HOLD_S=300 \
  LAB_CONFIRM=--lab-confirm=balloon:$((T + 1024)):$RUN
send "$E/l2-balloon" "$E/l2-balloon.sh"   # blocks for the fill and HOLD_S; start the create meanwhile
```

| Step | Action | Pass |
| --- | --- | --- |
| L.1 | Before: no fixture machine runs. Read set (§B) and `ops10` (§O) once. Record `T` and its inputs | — |
| L.2 control | Balloon `LEAVE_MIB = T + 1024`, `HOLD_S = 300`. While it holds (`held_from` in its output, or 60 s after the send), create and start `ML2` (fresh `--request`) | receipt `"verdict":"held"`, `samples_min_mib` ≥ `T`; `ML2` reaches `running`. This shows the balloon alone does not block a create. Stop and delete `ML2` after the balloon ends |
| L.3 refusal | Balloon `LEAVE_MIB = T − 512`, `HOLD_S = 600`. While it holds, create and start `ML3`. Watch it for 5 minutes | the balloon's `samples_max_mib` < `T` for the whole hold. The helper journal shows the start refused, with its exact text recorded (`smoke busy` from fleet admission, or `persistent runtime requires …MiB available memory`). The §B read set shows no `$WS/fleet/<OP>.json`, no start intent, no `ac-persistent-<OP>`, no cgroup leaf and no VMM. `ML3` is never `running` during the hold. `shapebox_node_helper_launches_total` does not change (§O.3) |
| L.4 | After the balloon frees (`after_mib` back near L.1's value) | the node's retry starts `ML3` within 5 minutes (`running`). If the CP records a failed start instead, record it. That is acceptable for LNX-04 only if compute was released and nothing launched during the hold |
| L.5 | Delete `ML3`. Run the §C step-8 admission check and the read set | full cleanup, as §C step 7 |

Stop: a VMM launched for `ML3` while the balloon held `MemAvailable` under
`T`; a balloon exit 4 (`floor`, `fault`, `interrupted`); any OOM kill of a
process other than the balloon (`shapebox_node_host_oom_kills_total` rose,
and the kernel log names another process); the CP or PostgreSQL on lab02
failing a request during the hold. If the refusal came from
`ErrAncestorCapacity` (a cgroup `memory.max`, logged as such), record it as
INS-04 evidence for LW7, not as LNX-04.

## O. Helper metrics on a real node (OPS-10 part)

[OPS-10](../security/findings-register.md#ops-10) remainder: "real-node
checks of the helper poll, launch stage, relay, cgroup and filesystem
values". The read-only payload `lw4-ops10-observe.sh` scrapes the node's
loopback metrics twice. Between the scrapes it reads what the node exports
from the host: the helper's open fds and soft `RLIMIT_NOFILE`
(`/proc/<MainPID>/fd`, `/proc/<MainPID>/limits`); the helper cgroup's
`pids.current`, `memory.current` and `memory.events`; `/proc/vmstat`
`oom_kill`; and `statvfs` of each monitored filesystem. It compares each
pair within a fixed tolerance. The node caches these values. The helper
values are polled on their own 30 s ticker
(`cmd/node-agent/helper_metrics.go:24`). The cgroup, OOM and filesystem
values are refreshed once per run-loop iteration, after the heartbeat and the
reconcile, followed by a 30 s sleep (`cmd/node-agent/main.go:688-718`). Their
interval is therefore 30 s plus that iteration's work, not at most 30 s as
[observability, node agent](../observability.md#node-agent) puts it.
So the payload reads the host, waits 35 s, scrapes, and reads the host again.
That covers an iteration of up to 5 s of work.
A node value matches if it is within tolerance of either host read. The first
scrape is printed only as evidence. Each observe therefore takes about 40 s. It also prints
every launch-stage, launch-outcome and relay series for the deltas below.

```bash
ops10() { compose "$E/ops10-$1.sh" "$X/lw4-ops10-observe.sh" METRICS=<metrics_listen> FILESYSTEMS=state=<node state dir>[,<name>=<path> for each metrics_filesystems entry]
          send "$E/ops10-$1" "$E/ops10-$1.sh"; }   # pass: qga exit 0, "observation":"complete"
```

`metrics_listen` and `metrics_filesystems` come from the node configuration
(`internal/nodeclient/client.go:70`). If release N's node has no
`metrics_listen`, §O cannot run. Record "not configured": enabling it is a
reviewed node configuration change before the window.

| Step | When | Pass |
| --- | --- | --- |
| O.1 baseline | before §A.3 | `all_match` true. Every row is `match` (helper poll up, max fds exact, open fds, cgroup pids and memory within tolerance, OOM counters and filesystem sizes exact, free bytes and inodes within tolerance) |
| O.2 launch stages | before and after §A.3's first uninterrupted create | `shapebox_node_helper_launches_total{path="start",outcome="success"}` +1. Each `…_launch_stage_seconds_count{path="start",stage=…}` the start path entered +1 (record which stages moved). No `…_launch_stage_failures_total` series moved |
| O.3 refusal is not a launch | before and after L.3 | no launch, stage or failure series moved: fleet admission refuses before the launch is timed |
| O.4 helper restart | within 60 s after the helper is `active` again after the first §C helper kill | `all_match` true for the new helper process; no `launches_total` series went down (the node adds the new helper's counts, [helper-side metrics](../observability.md#helper-side-metrics)) |
| O.5 relay | before and after one `shapebox user file-upload` of a 1 MiB file to a running fixture machine | the `shapebox_node_relay_bytes_total{relay="file_stream",…}` series together rose by at least 1,048,576; `shapebox_node_relay_connections{relay="file_stream"}` is back at its O.5-before value |
| O.6 end | after teardown | `all_match` true |

A `differs`, `nan` or `missing` row is an OPS-10 finding. Record it with both
values and report it. It is not a window stop. A `differs` row on a cgroup,
OOM or filesystem value taken while the node is busy (O.2 just after a
create, O.4 just after a helper restart) can come from a loop iteration that
took more than 5 s. Run `ops10` once more before reporting it. Report it if
the second run differs too. A `refused` observation
changed nothing: fix the inputs and send it again. Thresholds for the
launch and relay alerts stay an operator decision.

## Stop conditions

The [M3 fresh cycle stop conditions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply. In addition, stop, keep every file and report when:

- a non-fixture machine exists on lab02;
- the trigger killed in W1 or W2 (its own check failed), the restarted node
  agent refuses its command inbox, or recovery refuses
  an owner: the host is fenced. Do not remove anything by hand
  ([LNX-01](../lnx-01-interrupted-create.md#windows-w1-and-w2-owner-decision-n3):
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
  unit hits `StartLimitBurst=5` (`internal/serviceinstall/units.go:69`). Pace
  helper kills at least 70 s apart: five starts in 300 s trips the limit;
- a VMM of the killed create is still alive after the helper restart (K8–K10).

## Evidence to keep

Per row and mode: the trigger output (frozen record set, decision, kill
proof, step reached), the read set before and after, the helper and node
journals from the kill to the end of the row, the recovery receipt when there
is one, `shapebox user machines` before and after, CP reservations, and the
admission check. Once: A.3's reference sets and timings, both units'
properties, and the parent comparison before and after. The report gives one
line per row: step reached, outcome (`full create`, `full cleanup`, `missed`,
`refused`), and the residue found (none expected).

For §L: `T` and its inputs, both balloon receipts, the helper and node
journal lines of `ML3`'s refused start and its later start, the read sets,
and the CP state of `ML2` and `ML3` over time. For §O: every `ops10-*`
output, and for each `differs`, `nan` or `missing` row both values.

## Teardown

1. Delete every fixture machine through the CP.
2. Read set: no `$WS/fleet/<OP>*`, no `ac-persistent-*` of this window, no
   `acpo*` veth, no `acpn_*` tables of this window, no `$H/persistent/<OP>`.
3. CP reservations equal C0, and parent comparison equal.

## Validation of this page

The `path:line` citations were checked with the `internal/docscheck`
citation logic against this branch. Nothing was run on any host. The §L and
§O payloads ran only against fakes (`scripts/lab/test_lw_lab02_lw4.py`).

## Pins of the LW4 payloads

Checked by `scripts/lab/test_lw_lab02_pins.py`: each row equals the SHA-256
of the file in this checkout. A changed file needs review and a new row before
it is sent. The G1 trigger and the G2 absence read are the separately
reviewed [`lab-create-kill`](lw4-create-kill-tool.md) tool.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw_lab02/lw4-mem-balloon.sh` (mutating, lab fault injection) | `395d2925093d76fd0680950233f7fb74152067994f53fba679ba81127deb792f` |
| `scripts/lab/lw_lab02/lw4-ops10-observe.sh` (read-only) | `6eaebdd48ee7d4034e32b83fe6fbd34c3add2b7a7db6b8806927d74b1fa58054` |
| `scripts/lab/test_lw_lab02_lw4.py` (tests) | `a298f3ceaa116724877721ca51d52dabc469186b43ca2e12bcfb1b50a5b0cd39` |
