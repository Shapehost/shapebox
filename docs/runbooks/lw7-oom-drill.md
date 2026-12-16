# LW7: installed-host OOM drill on lab02

Status: **NOT DRILLED.** Source-reviewed procedure only. No step here has run
on any host. This page credits no register row. It is the step procedure the
[lab evidence plan](../lab-evidence-plan.md) names as missing for window
**LW7** ("[INS-04 map, Remaining](../ins-04-oom-capacity.md#remaining-installed-host-only).
**Missing:** a step procedure"). A row closes only when a merged report from
this window cites it.

The drill kills fixture VMMs on purpose: one at its own leaf limit, one at an
ancestor limit, and the helper itself. For each kill it checks five things:

1. the typed exit class (#701);
2. the INS-40 dead-VMM report (#713) in the CP machine status;
3. that CP capacity did not change;
4. whether the helper unit survived;
5. the recovery path.

It then checks that the ancestor fence refuses admission after a limit is
lowered. Background, quantities (H, N, R, T, Q) and source references are in
the [INS-04 map](../ins-04-oom-capacity.md). This page does not repeat them.

Do not edit the frozen `m5-*.md` runbooks. Never reboot lab02 in this window.

## Rows this window targets

From the [plan, LW7 row](../lab-evidence-plan.md#group-a-release-n-on-lab02):

| Row | What this window supplies | What stays open |
|---|---|---|
| [INS-04](../security/findings-register.md#ins-04) part | The installed OOM drill: guest at its leaf limit, ancestor-limit kill, helper OOM; journal class, header, unit result, co-tenant survival; fence refusal after a limit is lowered | the overcommit and auto-restart decisions (human); natural-workload sizing; publication resume, cancel and drain under pressure (LW9) |
| [INS-39](../security/findings-register.md#ins-39) | The journal and header observed on a real host ("None in source; journal/header observed in the INS-04 drill") | — |
| [INS-40](../security/findings-register.md#ins-40) part | "report observed in the INS-04 drill" | whether a recorded exit may release compute, and auto-restart (human) |

Not covered here, although the plan puts them in LW7: SNP-29 (helper side),
which still needs its own steps, and OPS-02 (nested-host baselines), which
the [multi-process load test](lab-load-test.md) covers.

## Prerequisites

| ID | Prerequisite | Who | Notes |
|---|---|---|---|
| P-1 | LW1 passed: release N on lab02, node Ready, release N contains #701, #713 and #734 | delegate | a REV_S3 helper never sends the header, and a REV_S3 CP refuses the report route |
| P-2 | Install A's plan has a `resource_policy` (resource envelope). Record whether it sets `helper_memory_limit` | delegate | read-only, from the installed plan (`internal/serviceinstall/plan.go:53-55`) |
| P-3 | Only fixture machines exist on lab02 for the whole window | delegate | a helper OOM, and an OOM under `OOMPolicy=stop`, kill **every** VMM on the host ([INS-04 map (b)](../ins-04-oom-capacity.md#b-the-helper-itself-is-oom-killed)) |
| P-4 | **Gap G1 closed**: the payloads below committed under [`scripts/lab/lw_lab02/`](../../scripts/lab/lw_lab02/README.md) with tests and pinned ([pins](#pins-of-the-lw7-payloads)) | delegate drafts, independent review | see [Gaps](#gaps-before-this-window-can-run); not run on any host |
| P-5 | LW6 passed | delegate | plan order; LW7 does not depend on LW6's results |

No human input is needed (plan, LW7 row). The plan marks LW7 "Partly"
destructive: it kills fixture VMMs and the helper by design, and the install
survives. The standing operator rule applies (Mac on AC power, lid open).

### `helper_memory_limit`: one variant per install

`helper_memory_limit` is fixed when the plan is built. The service install is
fresh-only (`internal/serviceinstall/plan.go:440`), so the window cannot switch
it on or off. The opt-in renders `MemoryMax = H + R` on the helper unit
(`internal/serviceinstall/units.go:93-97`,
`internal/serviceinstall/units.go:109-123`). From the release carrying
[INS-37](../security/findings-register.md#ins-37), every helper unit, opted in
or not, sets `OOMPolicy=continue` (`internal/serviceinstall/units.go:65-86`).
An install from an earlier release has no `OOMPolicy` line without the
opt-in. Because that unit sets `Delegate=`, systemd 243 and later still
resolve it to `continue`; `DefaultOOMPolicy=` applies only to undelegated
units
([INS-04 map, INS-37](../ins-04-oom-capacity.md#oompolicycontinue-on-every-helper-unit-ins-37)).

So this window observes **the variant install A has**, and reads the other
from systemd:

- With the opt-in, or any install from the INS-37 release on: expect
  `OOMPolicy=continue`, and the helper survives every VMM OOM.
- An earlier release without the opt-in: record `systemctl show agents-cloud-helper.service -p OOMPolicy`
  and `systemctl --version`. If the effective policy is `continue`, expect
  survival. If it is `stop`, expect the first VMM OOM to stop the whole unit
  and kill every VMM ([INS-37](../security/findings-register.md#ins-37)). The
  drill then continues at [§E recovery](#e-recovery-and-capacity-release) for
  every owner.

Measuring the other variant needs another install, which LW1 decides. The
report says which variant ran.

## Gaps before this window can run

- **G1: payloads. Committed** (not run on any host) under
  [`scripts/lab/lw_lab02/`](../../scripts/lab/lw_lab02/README.md), pinned in
  [Pins of the LW7 payloads](#pins-of-the-lw7-payloads):
  `lw7-observe.sh` (the read set, the A.4 fence inputs, the A.5 swap verdict,
  the `anon − 64 MiB` targets and the #701/#713 journal lines), `lw7-memory-max.sh`
  (every write in B, C, D and F), `lw7-cp-vmm-exit.sh` (the CP's
  `machine_vmm_exits` rows, machine state and reservations, read only) and
  `lw7_guest_fill.py` (the B.1 fill and its release as exec-job JSON). Each
  `lw7-memory-max.sh` run refuses unless it is given `BOOT_ID`, the run ID
  `RUN`, the targeted VM's operation ID `VM`, the exact set of leaves `VMS` and
  `LAB_CONFIRM=--lab-confirm=<CASE>:<VM>:<RUN>`; it records the value before
  (`/run/agents-cloud-lab/lw7/<RUN>/<CASE>.lower.json`), writes one value to
  one fixed file, restores the recorded value itself and prints both, and
  `MODE=restore` is the restore path after an interruption. A `SIGHUP`,
  `SIGINT` or `SIGTERM` during a lowering restores the value before the
  payload exits 4, and `MODE=lower` also refuses while any process runs under
  `$H/smoke` (P-3). The original requirement stands: each mutating step must
  be one pinned payload that records the value it changes, makes the one
  write, and prints the value it restored. The [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
  apply: pinned QGA runner, no retry of a mutating payload. The older lab01
  OOM fixtures (`scripts/lab/node_memory_pressure.py`,
  `scripts/lab/node_memory_recovery.py`) are pinned to lab01's SMBIOS UUID and
  the node unit (`scripts/lab/node_memory_pressure.py:16-19`). They are
  precedents, not tools for this window.
- **G2: own-limit injection.** A guest cannot reach its own leaf limit by
  itself. The leaf `memory.max` is `(MemoryMiB + OverheadMiB) MiB`
  (`internal/hostruntime/runtime_profile.go:33-34`). The overhead is at least
  128 MiB (`internal/runtimeprofile/shape.go:27`) and holds only the VMM's own
  memory and reclaimable page cache. So the drill lowers **one** leaf's
  `memory.max` below its current use while the guest holds its memory. This is
  a lab fault injection into a helper-owned file. The report must say so. A
  natural own-limit kill seen elsewhere would be a sizing finding.

## Names and reads

- `$H` = `/sys/fs/cgroup/system.slice/agents-cloud-helper.service`, the
  delegated root (`internal/hostruntime/cgroup.go:3`). Its children are
  `supervisor` (the helper process), `smoke` and `persistent`
  (`internal/hostruntime/cgroup.go:5-6`, `internal/hostruntime/cgroup_linux.go:159-166`).
- `$H/persistent/<OP>`: the leaf of the machine started by operation `OP`
  (`internal/hostruntime/checkpoint_transition_probe_linux.go:20`).
- `VA`, `VB`: two fixture machines in one project. `VA` is the victim. `VB` is
  the co-tenant whose survival is checked.

Read set (the body of `lw7-observe.sh OPS=<OPA>,<OPB> CASE_START='<UTC>'`,
read-only, one JSON document), run before and after every case:

```bash
for d in "$H" "$H/supervisor" "$H/persistent" "$H/smoke" "$H/persistent/$OPA" "$H/persistent/$OPB"; do
  printf '%s ' "$d"; cat "$d/memory.max" "$d/memory.current" "$d/memory.swap.max"; cat "$d/memory.events"
  grep -E '^(anon|file|shmem) ' "$d/memory.stat"
done
cat /proc/swaps
cat /sys/fs/cgroup/system.slice/memory.max
systemctl show agents-cloud-helper.service -p MainPID,ActiveState,SubState,Result,NRestarts,OOMPolicy,MemoryMax,ExecMainCode,ExecMainStatus
systemctl show agents-cloud-node.service   -p MainPID,ActiveState,NRestarts
grep -E '^oom_kill ' /proc/vmstat
journalctl -u agents-cloud-helper.service -o cat --since "$CASE_START" | grep -F '"persistent_vmm_exit"'
journalctl -u agents-cloud-node.service   -o cat --since "$CASE_START" | grep -E 'persistent_vmm_exit_(observed|report)'
journalctl -k --since "$CASE_START" | grep -iE 'oom|killed process'
```

CP side, from the Mac with the fixture account, and from the CP metrics:

```bash
shapebox user machines --project "$P"          # observed_state and the optional vmm_exit {class, reported_at}
# CP metrics: shapebox_capacity_reserved{resource=…}, shapebox_capacity_reserved_machines,
#             shapebox_capacity_allocatable{resource=…}
# Node metrics: shapebox_node_helper_cgroup_oom_kills_total, shapebox_node_host_oom_kills_total
```

The metric names are in `docs/observability.md:80-82` and
`docs/observability.md:254-256`. `vmm_exit` is the optional field
`internal/machines/types.go:123`.

## Expected classes

From `classifyVMMExit` (`internal/hostruntime/vmm_exit.go:96-111`). The class
is computed from the victim leaf's `memory.events` and the reaped status:

| Case | Leaf `memory.events` | Class |
|---|---|---|
| own limit | `oom > 0`, `oom_kill > 0` | `oom_killed_own_limit` |
| ancestor or global | `oom = 0`, `oom_kill > 0` | `oom_killed_ancestor` |

The helper journals one `persistent_vmm_exit` JSON line per new class, with
`oom`, `oom_kill` and `oom_group_kill`
(`internal/localhelper/vmm_exit.go:35-51`). Lookup and inspect answer 409
`runtime ownership uncertain` with the header `X-Shapebox-VMM-Exit`
(`internal/localhelper/vmm_exit.go:17`, `internal/localhelper/runtime.go:353-356`).
The node journals `persistent_vmm_exit_observed` once per operation and
class, posts `/v1/nodes/commands/vmm-exit`, and logs
`persistent_vmm_exit_report` with the outcome
(`internal/nodeclient/vmm_exit.go:65`, `internal/nodeclient/vmm_exit.go:76`,
`internal/nodeclient/vmm_exit.go:103-106`). A transport error, 429 or 5xx is
retried no sooner than every 10 minutes
(`internal/nodeclient/vmm_exit.go:21`).

## A. Pre-checks

1. [M3 fresh cycle §A.1–A.4](m3-lab02-fresh-cycle.md#a-pre-checks-before-each-lab-window)
   with release N's boot ID and node ID. Parent comparison before.
2. P-2 and P-3. Record install A's variant (above).
3. Create and start `VA` and `VB` in project `P`. Record `OPA`, `OPB`, both
   leaves, the read set and the CP metrics. Write down `reserved` and
   `reserved_machines` as **C0**.
4. Check the ancestor fence's inputs: `$H/persistent/memory.max`,
   `$H/smoke/memory.max`, `$H/memory.max` and
   `/sys/fs/cgroup/system.slice/memory.max`. Check that they admit the current
   fleet as `admits` requires (`internal/hostruntime/ancestor_capacity.go:43-55`).
   Record the four values. Every lowered limit below is restored to exactly
   its recorded value.
5. Swap. The helper sets no `memory.swap.max` on a leaf
   (`internal/hostruntime/runtime_profile.go:33-34`). If `/proc/swaps` lists
   an active device and the leaf's `memory.swap.max` is not `0`, a lowered
   `memory.max` makes the kernel swap the guest's memory out instead of
   killing it. Then B and C cannot produce a kill: record them as "not
   reached: swap available" and do not write `memory.swap.max` or run
   `swapoff` to force one. D and F still run. `lw7-observe.sh` prints this as
   `swap.leaves.<OP>.verdict` (`kill_reachable` or `not_reached_swap_available`),
   and `lw7-memory-max.sh CASE=leaf|persistent` refuses on its own when swap
   can take the memory.

### Offline control-plane comparison for B and C

A complete database read alone cannot establish that the current VMM died
or that both reservations stayed held. For each case, retain the two-machine
JSON from the [control-plane observer](lw-format4-observer-pins.md) before
lowering the limit and again after the report. The format 4 observers remain
on hold. This offline check authorizes no dispatch.

Use the database, node, machine IDs and **current** operation IDs recorded
independently for this case. Refresh the baseline and operation IDs after
the restart in C.1. Set `CASE=leaf` for B or `CASE=persistent` for C.

```sh
python3 -IB scripts/lab/lw7_review_exit.py "$CASE" \
  --before "$BEFORE" --after "$AFTER" --database "$DB" --node "$NODE_ID" \
  --victim "$VA" --victim-op "$OPA" --peer "$VB" --peer-op "$OPB"
```

The [comparison](../../scripts/lab/lw7_review_exit.py) requires a new exit
of the expected class for VA, no current exit for VB, both machines still
running in the database, and identical positive, unreleased reservations.
Older exit records may be pruned. The comparison refuses new or changed
records for earlier incarnations and truncated histories (counts above 16).
On refusal, preserve the observations and review the case, including
C.3's alternative victim outcome. Never repeat the injection to resolve a comparison failure.
Keep the separate C0 metrics, journal, kernel, PID and recovery checks.

## B. Own-limit kill (`VA`)

1. In `VA`, as guest root, fill guest memory and hold it (exec job,
   [guest exec jobs](../operator/guest-exec-jobs.md)):
   `mkdir -p /run/lw7 && mount -t tmpfs -o size=<F>m lw7 /run/lw7 && dd if=/dev/urandom of=/run/lw7/fill bs=1M count=<F>`
   with `F` about 80 % of `MemoryMiB`
   (`lw7_guest_fill.py fill --fill-mib F --memory-mib <MemoryMiB> > fill.json`,
   then `exec-job-start --command-stdin --wait < fill.json`; `release` unmounts it). Use an explicit tmpfs: the guest's
   `/dev/shm` is capped at half of guest RAM by default, and `/dev/urandom`
   keeps the host from sharing zero pages. Wait until
   `$H/persistent/$OPA/memory.current` stops growing.
2. Payload `lw7-memory-max.sh CASE=leaf MODE=lower VM=$OPA VMS=$OPA,$OPB`: record `$H/persistent/$OPA/memory.max` and the
   leaf's `memory.stat` `anon`, then write `anon − 64 MiB` (rounded down to a
   page) to that `memory.max` only. Use `anon`, not `memory.current`: the
   overhead holds reclaimable page cache, and a target above the
   unreclaimable part would only reclaim. The payload makes this one write.
   If no kill follows within 30 s, record the leaf's `memory.events` (`high`,
   `max`) and stop the case; do not lower again. Either way the payload then
   writes the recorded value back while the leaf exists and prints it
   (`restore: verified`), so a VM that was not killed is not left lowered.
3. Within 30 s, expect:
   - leaf `memory.events`: `oom` ≥ 1, `oom_kill` ≥ 1;
   - kernel log: one OOM kill in `…/persistent/$OPA`;
   - `VB`'s leaf `memory.events` unchanged, and its VMM PID unchanged;
   - helper `MainPID` and `NRestarts` unchanged (opt-in, or effective
     `continue`).
4. Within one node report pass, expect:
   - helper journal: `persistent_vmm_exit` with `class` `oom_killed_own_limit`;
   - node journal: `persistent_vmm_exit_observed` for `OPA`, then
     `persistent_vmm_exit_report` with `outcome` `recorded`
     (`internal/nodeclient/vmm_exit.go:68`; `not_recorded`, `unsupported`
     or `invalid` is a stop condition);
   - `shapebox user machines`: `VA` still `running`, with
     `vmm_exit.class = oom_killed_own_limit`;
   - CP metrics equal to **C0**: nothing released
     ([INS-40](../security/findings-register.md#ins-40): "Nothing is
     restarted or released").
5. Do not write the leaf limit again: the payload already restored it, and the
   leaf is removed when `VA` is stopped ([§E](#e-recovery-and-capacity-release)).
   After an interrupted send, `MODE=restore` once, never a second `lower`.

## C. Ancestor kill

1. Restart the scene: stop `VA` ([§E](#e-recovery-and-capacity-release)), then
   start a fresh `VA`. Fill it as in B.1. Keep `VB` small (nothing running in
   it), so the kernel's victim choice falls on `VA`, the largest process.
2. Payload `lw7-memory-max.sh CASE=persistent MODE=lower VM=$OPA VMS=$OPA,$OPB`: record `$H/persistent/memory.max` (expected
   `max`), then write `anon(persistent) − 64 MiB` from
   `$H/persistent/memory.stat`, for the reason given in B.2, as one write. This is a
   helper-owned parent inside the delegated subtree. systemd does not manage
   it, and no drop-in is created.
3. Expect within 30 s:
   - `VA`'s leaf: `oom_kill` ≥ 1 and `oom` = 0;
   - `$H/persistent/memory.events`: `oom` ≥ 1;
   - class `oom_killed_ancestor` in the helper journal, then in the CP;
   - `VB` alive; CP metrics equal to **C0**.

   If the kernel chose `VB`, record it as the kernel's choice. It is not a
   product defect. `VB` then joins §E too.
4. The same payload writes the recorded value back after the kill or 30 s and
   prints it (`restored_readback`); `MODE=restore` is only for an interrupted
   send. A mismatch is a stop condition: the fence and every later generation
   observation read this file.

## D. Fence refusal after a lowered limit

Source: the ancestor fence at every fresh admission
([INS-04 map, What this slice changes 1](../ins-04-oom-capacity.md#what-this-slice-changes),
`internal/hostruntime/ancestor_capacity.go:43-55`, read by
`internal/hostruntime/ancestor_capacity_linux.go:21-40`).

1. With `VB` running, payload `lw7-memory-max.sh CASE=helper MODE=lower VM=$OPB
   VMS=$OPB VALUE=<bytes> HOLD_S=<30..300>`: record `$H/memory.max`,
   then write a value **above** `$H/memory.current` (so nothing is killed; the
   payload requires at least 64 MiB above) but
   below `H + T' + Q'` for one more machine of the template's shape. It holds
   the value `HOLD_S`, stops early if `$H`'s `oom_kill` rises, and lists any
   new leaf; step 2 runs while it holds.
2. Start a new machine `VC`. Expect:
   - the helper refuses with `ErrBusy` joined with `ErrAncestorCapacity`
     (`admitted memory exceeds an ancestor cgroup limit`,
     `internal/hostruntime/ancestor_capacity.go:31`);
   - no new leaf under `$H/persistent`, and no `fleet/<OP>.json` route;
   - in the CP, `VC` stays `pending` and its reservation stays held. The CP
     is not told the reason
     ([INS-04 map (c) 3](../ins-04-oom-capacity.md#c-an-ancestor-cgroup-runs-out-helper-unit-systemslice-or-host)).
3. The same payload writes the recorded value back at the end of `HOLD_S`. On the
   opt-in variant that value is `H + R`, which replay compares with the
   systemd property (`internal/serviceinstall/memory.go:249-297`).
4. Expect `VC` to start on the node's next retry once the limit is back.
   If it does not start within two report passes, record that and delete it.

The INS-04 map words this check as
`systemctl set-property agents-cloud-helper.service MemoryMax=`. This page
writes the kernel file instead, because `set-property` leaves a drop-in
(`--runtime` too, under `/run/systemd/system.control`), and the installed
health check and replay refuse a helper unit with any drop-in
(`internal/serviceinstall/replay.go:169`; a fresh install refuses them too,
`internal/serviceinstall/apply.go:192`). The fence reads the kernel file in
either case. This makes D an injected fault in a systemd-managed file, and
the report says so. Between `fence-helper-lower` and `fence-helper-restore`
(the hold of `lw7-memory-max.sh CASE=helper`)
run no `systemctl daemon-reload`, `set-property` or restart of the helper:
systemd may write its own value back, and the restore check would then be
comparing against systemd, not the payload. On the opt-in variant the
install's memory check (`internal/serviceinstall/memory.go:272-278`) fails
while D holds the lowered value; do not run a replay in that time.

## E. Recovery and capacity release

For every VMM killed in B, C or F:

1. `shapebox user stop --project "$P" --machine <M>`. The session sees the exit,
   classifies it once more before it removes the leaf
   (`internal/hostruntime/persistent_linux.go:565-568`) and writes an ordinary
   stopped record ([INS-04 map (a) 6](../ins-04-oom-capacity.md#a-a-guests-firecracker-process-is-oom-killed)).
2. Expect the CP to release compute on the stop proof
   (`internal/machines/stop.go:286`). `shapebox_capacity_reserved` falls by
   the machine's vCPU and memory only. Disk stays charged.
3. Expect `$H/persistent/<OP>` to be gone.
4. `shapebox user start` of the same machine boots from the retained disks.
   Nothing restarts on its own: no `start` before step 4 is expected.

## F. Helper OOM

Run last, and only with P-3 holding. It kills every VMM on the host.

1. With `VA` and `VB` running, payload `lw7-memory-max.sh CASE=supervisor
   MODE=lower VM=$OPA VMS=$OPA,$OPB`: record
   `$H/supervisor/memory.max`, then write `memory.current(supervisor) − 4 MiB`.
   The same payload then waits for the systemd kill proof
   (`ExecMainCode=2`, `ExecMainStatus=9`) and, inside the 10 s `RestartSec`,
   writes the recorded value back if `$H/supervisor` still exists, and prints
   both values, the delay after the proof (`restore_after_proof_s`,
   `restore_within_restart_sec`) and the value read again after the restart
   (`after_restart_value`). Empty owner leaves can keep the unit cgroup, and so
   `supervisor` and its lowered limit, alive across the restart
   ([INS-04 map (b) 2](../ins-04-oom-capacity.md#b-the-helper-itself-is-oom-killed)).
   Without this the restarted helper would be killed again.
   This simulates a helper leak killed in its own leaf: the decision on a
   supervisor bound is [INS-04 option 5](../ins-04-oom-capacity.md#options-for-a-human-not-decided-here),
   and this step only observes what happens.
2. Expect:
   - kernel OOM kill of the helper process;
   - systemd `ExecMainCode`/`ExecMainStatus` for SIGKILL, then a restart
     (`Restart=on-failure`, `RestartSec=10s`,
     `internal/serviceinstall/units.go:80-81`), whatever `OOMPolicy` says;
   - every VMM in the unit stops (no `KillMode`);
   - the node agent restarts with the helper.
3. After the restart, `$H/supervisor/memory.max` must read the recorded value
   (normally `max`), whether systemd recreated the cgroup or the payload
   restored it. **If it holds anything else, stop** and report: the helper
   would be killed again in a loop.
4. Expect every owner fenced: admission refuses until each is retired
   ([INS-04 map (b) 2](../ins-04-oom-capacity.md#b-the-helper-itself-is-oom-killed)).
5. Recover each owner with the explicit operator recovery, as root on lab02:

   ```bash
   shapebox node runtime-recover --helper-config /etc/agents-cloud-services/helper.json \
     --operation "$OP" --command-sha "$CMD_SHA" --recovery-id "$REC_ID"
   ```

   The flags and the root check are in `cmd/shapebox/runtime_recovery.go:21-33`,
   and the dispatch is at `cmd/shapebox/main.go:43-45`. Expect a receipt with
   cause `helper_owner_lost` and retained disks. Then expect compute released
   and the machine `stopped` in the CP. A lost response is retried only with
   the same `--recovery-id`.
6. Read `VA`'s and `VB`'s leaf counters from the receipt or journal, if they
   were read before the leaves were removed. The cause does not say whether
   the VMM was OOM-killed first.

## Stop conditions

The [M3 fresh cycle stop conditions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply. In addition, stop, keep every file and report when:

- a non-fixture machine exists on lab02;
- a restore payload prints a value different from the one it recorded;
- the class differs from the expected one for the case (except a recorded
  kernel victim choice in C);
- the CP releases any reservation before a stop proof or a recovery receipt;
- the helper unit stops on a VMM OOM while `OOMPolicy=continue` is effective;
- `/proc/vmstat` `oom_kill` rises by more than the number of injected kills
  (a global OOM);
- the helper does not come back within 60 s after F, or restarts more than
  once;
- `shapebox node runtime-recover` refuses an owner (keep it fenced; this moves
  LW14 forward, as in the plan).

## Evidence to keep

Per case: the UTC start, the read set before and after, every value a payload
recorded and restored, the kernel OOM lines, the helper `persistent_vmm_exit`
line, the node `persistent_vmm_exit_observed` and `persistent_vmm_exit_report`
lines, the `shapebox user machines` JSON, the CP and node metric samples, and
systemd's unit properties. Once: install A's variant (`helper_memory_limit`,
effective `OOMPolicy`, `systemctl --version`, kernel), and the measured helper
memory (`$H/supervisor/memory.peak` if the kernel provides it, otherwise the
largest `memory.current` seen) as the measured value of H that the plan's LW7
evidence list asks for. Parent comparison before and after.

## Teardown

1. Every lowered limit is back at its recorded value (the read set shows it).
2. Delete every fixture machine through the CP. Check that no leaf is left
   under `$H/persistent`, and that reservations return to the pre-window value.
3. Parent comparison: equal.

## Pins of the LW7 payloads

Checked by `scripts/lab/test_lw_lab02_pins.py`: each row equals the SHA-256
of the file in this checkout. A changed file needs review and a new row before
it is sent or run.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw_lab02/lw7-observe.sh` (read-only) | `7458610232a90624424c68b0cfab3fcb3cc8dff6aba25cdcd2e53838178147bb` |
| `scripts/lab/lw_lab02/lw7-memory-max.sh` (mutating; lab fault injection) | `de6ad48cecfd1e9efae209a0bc09bd3f888d21977b7cbbb97aff202ddb05cb24` |
| `scripts/lab/lw_lab02/lw7-cp-vmm-exit.sh` (read-only SQL) | `30813ccfa9a8ef131ef04199fecfcc3e6180e2f42e44e1904cc26adb0ed83adb` |
| `scripts/lab/lw_lab02/lw7_guest_fill.py` (Mac-side exec-job generator) | `66037b01af5cb1c4216a7d8f681c88895eedce19d40c4c6ad58bd0673a03d8fc` |
| `scripts/lab/test_lw_lab02_payloads.py` (tests) | `d2510431cc9c25d189baee4e3cf29d7f3306b80b2efd93e763a348e4327aed26` |

## Validation of this page

The `path:line` citations were checked with the `internal/docscheck`
citation logic against this branch. Nothing was run on any host. The G1
payloads and their tests ran only on a Mac against a fake cgroup tree
(`scripts/lab/test_lw_lab02_payloads.py`).
