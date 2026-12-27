# INS-04: OOM recovery, helper memory and ancestor capacity (source slice)

Status: **partial**. This is the source-only part of [INS-04](security/findings-register.md#ins-04). It records what happens today when memory runs out, the three source changes in this slice, and the choices left for a human. No installed host has run an OOM drill for any of this. The remainder is that drill (see the end of this document).

Line references are to this branch. Quantities follow [resource envelope](resource-envelope.md): S system reserve, H helper reserve, N node reserve, R runtime budget, T tenant fleet memory, Q qualification reserve.

## Where memory is bounded today

- **One microVM.** Each runtime gets its own leaf `…/shapebox-helper.service/persistent/<id>`. The leaf has `memory.max = (MemoryMiB + OverheadMiB) MiB` (`internal/hostruntime/runtime_profile.go:33`), written before launch (`internal/hostruntime/cgroup_linux.go:279-317`). The process enters the leaf atomically through `CLONE_INTO_CGROUP` (`internal/hostruntime/cgroup_linux.go:319-333`).
- **The fleet.** The helper admits a runtime only if the configured `FleetLimits` hold (`internal/hostruntime/fleet.go:477`) and `MemAvailable` is at least the admitted memory plus 256 MiB (`internal/hostruntime/fleet_linux.go:48`). The admitted memory is the sum of `MemoryBudgetMiB`, which equals the leaf limits. Both checks go through `qualificationResourceCapacity` (`internal/hostruntime/qualification_lane.go:139-169`). The qualification reserve is added there.
- **The node process.** With an opt-in `resource_policy`, the node unit gets `MemoryMax` and zero swap, which are read back (`internal/serviceinstall/units.go:98-100`, `internal/serviceinstall/memory.go:81`).
- **The helper unit and its ancestors.** Before this slice, nothing in the helper unit set a limit. The unit sets `Delegate=`, `Restart=on-failure` and no `KillMode`. It left `OOMPolicy` implicit until the [INS-37 follow-up](#oompolicycontinue-on-every-helper-unit-ins-37), which renders `OOMPolicy=continue` on every helper unit (`internal/serviceinstall/units.go:65-86`). The resource envelope only *checks* the ancestor limits at generation observation: helper ≥ H + R, persistent ≥ T, system.slice ≥ S + H + N + R (`internal/hostruntime/resource_envelope.go:56-63`). It never sets them, and it does not run again at admission.
- **The control plane.** A node is admitted against `node_capacities` minus live reservations (`internal/machines/admission.go:222`). With an envelope, the capacity row must fit the helper's tenant fleet, using the current evidence (`internal/machines/resource_capacity.go:51`). Without one, the administrator's row is not checked against the host. The helper's fleet limit is then the second fence.

## (a) A guest's Firecracker process is OOM-killed

1. The kernel kills the VMM inside its leaf. Two cases are possible:
   - The leaf reached its own `memory.max`. The leaf's `memory.events` then shows `oom > 0` and `oom_kill > 0`.
   - An ancestor limit, or global pressure, chose this victim. Then `oom_kill > 0` and `oom = 0`.

   The counters are hierarchical. The node agent exports only the helper-wide sum (`cmd/node-agent/system.go:97`, `cmd/node-agent/system.go:124`).
2. **systemd.** The helper unit's cgroup sees the same `oom_kill`, because systemd reads the unit's hierarchical `memory.events`. With `OOMPolicy=stop`, systemd would stop the whole helper unit, and with no `KillMode` that kills every other tenant's VMM (`internal/serviceinstall/node_upgrade_facts_test.go:10-23`). This is [INS-37](security/findings-register.md#ins-37). Every helper unit now sets `OOMPolicy=continue`, so systemd only logs the kill. Before that, the policy was implicit. systemd 243 and later resolve an implicit policy to `continue` for a unit with `Delegate=`, and to `DefaultOOMPolicy=` (`stop` by default) only for other units. So the earlier unit was already `continue` on supported hosts (see [below](#oompolicycontinue-on-every-helper-unit-ins-37)). On an installed host this needs the drill.
3. **Helper.** If the helper survives, the session still holds the dead pidfd. `Inspect` sees it readable and fails closed (`internal/hostruntime/persistent_linux.go:539-546`, `internal/hostruntime/persistent_linux.go:558-562`). Lookup and inspect return 409 (`internal/localhelper/runtime.go:353-356`, `internal/localhelper/runtime.go:374-378`). Before this slice, nothing recorded *why* the VMM was gone: a dead VMM and an OOM kill gave the same `ErrRecoveryRequired` ([INS-39](security/findings-register.md#ins-39)).
4. **Surviving records.** The leaf cgroup and its `memory.events` survive until `Stop` removes the leaf (`internal/hostruntime/persistent_linux.go:651`). The `.started.json`, ownership and disk records survive too. No stopped record exists yet.
5. **Node and CP.** The node's report pass gets the 409 and records a failure. It sends no runtime observation (`internal/nodeclient/runtime_reports.go:268-277`). The CP therefore keeps the last `running` observation, and the machine's compute and disk reservations stay held. Capacity is pinned, not leaked: there is no over-admission. Since INS-40 the node also reports the 409's class once, and the machine list shows it as `vmm_exit` next to `running` (see [CP visibility](#cp-visibility-of-a-dead-vmm-ins-40) below). The reservations stay held until someone stops or deletes the machine ([INS-40](security/findings-register.md#ins-40)).
6. **Restart.** Nothing restarts the VM, and nothing silently relaunches it. A CP stop reaches `stopLocked` (`internal/hostruntime/persistent.go:346-389`). The session observes the exit, cleans up, and writes an ordinary `.stopped.json`. The CP then releases compute on the stopped proof (`internal/machines/stop.go:309`). Disks stay retained.

## (b) The helper itself is OOM-killed

1. The helper's main process dies. Since there is no `KillMode`, systemd kills every process in the unit cgroup, so every VMM dies too. `Restart=on-failure` then restarts the helper. The node unit `Requires=` the helper, so it restarts as well (`internal/serviceinstall/node_upgrade_facts_test.go:10-23`).
2. **Surviving records.** Every owner's `.started.json`, prepared/launched ownership, disks, network claims and empty leaf cgroups survive. The new helper does not adopt them. Admission is fenced until each one is retired.
3. **Recovery.** Recovery is only the explicit operator `RecoverStopped` on the root recovery socket (`internal/localhelper/operator_recovery.go:93-129`). It requires an exactly identified dead owner and no live session (`internal/hostruntime/persistent_recovery.go:128`). If the same start has an authorized shutdown record, recovery refuses before repair or cleanup. Preserve the records and reservation for [LNX-24](security/findings-register.md#lnx-24). For a started owner with no such record it records the fixed cause `helper_owner_lost`; `create_interrupted` is the [LNX-01](security/findings-register.md#lnx-01) case for an interrupted create (`internal/hostruntime/persistent_recovery.go:278`), retains the disks, and releases compute only after it succeeds (`internal/hostruntime/fleet_recovery.go:24-29`). The cause does not say whether the VMM itself was OOM-killed first. The VM leaf's own counters are what tell you that.
4. **CP.** The CP sees `running` (or nothing, while the node restarts) until the owner is recovered and reported stopped. Reservations stay held.
5. **Helper memory.** No helper memory bound existed before this slice. A helper leak could only be stopped by the host's global OOM. That kill can choose a VMM as easily as the helper.

## (c) An ancestor cgroup runs out (helper unit, system.slice or host)

1. **Ancestor limit hit.** If the helper unit, or `system.slice`, has a `memory.max` below the sum of its children's demand, the kernel OOM-kills inside that ancestor. It can pick any tenant's VMM, or the helper itself. The victim's leaf then shows `oom_kill > 0`, `oom = 0`.
2. **Admission before this slice.** Admission never re-read the ancestor limits. Two things could lower them after the last generation observation: an administrator's `systemctl set-property`, or a drop-in. In that window the helper admitted beyond what the ancestor could hold ([INS-38](security/findings-register.md#ins-38)). The CP's evidence check uses the last accepted generation, and a fresh observation would have refused. The window lasts until the next observation ([resource envelope](resource-envelope.md): "does not claim … immediate CP invalidation of unreported drift").
3. **Can the CP over-admit?** With an envelope, no, as long as the evidence is current: capacity ≤ T, and helper ≥ H + R ≥ H + T + Q. Without an envelope, the CP capacity row is unchecked against the host, but the helper's `FleetLimits` and `MemAvailable` checks refuse it (ErrBusy). The CP reservation then stays held, the machine stays `pending`, and the CP is not told the reason. Nothing reserves `system.slice` memory against unrelated host services (see the options below).
4. **Global host OOM.** The kernel's victim selection is outside every helper rule. The envelope's MemTotal check, and the `MemAvailable` check at admission, are only accounting.

## What this slice changes

1. **Ancestor fence at every fresh admission** (`internal/hostruntime/ancestor_capacity.go:43-55`). The helper re-reads `memory.max` of the `persistent` and `smoke` parents, the helper unit and `system.slice` (`internal/hostruntime/ancestor_capacity_linux.go:14-41`) before the host check in `qualificationResourceCapacity` (`internal/hostruntime/qualification_lane.go:158-161`). Every fresh start, restart, checkpoint resume, snapshot restore and transition launch goes through that function. With tenant memory T' (the admitted persistent runtimes) and the qualification reserve Q' (only when the lane is enabled; its runtimes live under `smoke`), it requires:
   - persistent ≥ T'
   - smoke ≥ Q'
   - helper ≥ H + T' + Q'
   - system.slice ≥ H + N + T' + Q'

   This matches the envelope, which allows `persistent` to equal T alone. A review on PR #701 caught the first version charging Q' to `persistent` as well.
   H and N come from the installed policy (`internal/localhelper/server.go:110-114`). Legacy installations use H = N = 0. A shortfall returns `ErrBusy` joined with `ErrAncestorCapacity`. A read failure refuses. The fence runs only on the explicit delegated cgroup root (`internal/hostruntime/ancestor_capacity.go:59-64`). It never writes a limit. Historical stop, drain, recovery and release are not gated.
2. **Typed VMM exit class** (`internal/hostruntime/vmm_exit.go:14-29`). When the owner is gone, the session reads its own leaf's `memory.events`, combines it with the reaped status, and applies one fixed rule (`internal/hostruntime/vmm_exit.go:96-111`):

   | Evidence | Class |
   |---|---|
   | `oom_kill > 0` and `oom > 0` | `oom_killed_own_limit` |
   | `oom_kill > 0` only | `oom_killed_ancestor` |
   | the helper asked the VMM to stop | `requested_stop` |
   | reaped by a signal | `signaled` |
   | reaped with an exit status | `exited` |
   | none of the above | `unknown` |

   OOM evidence wins over a racing stop request.
   - **Inspect** returns `VMMExitError`, which unwraps to `ErrRecoveryRequired`, so every caller still fails closed.
   - **Stop** classifies the exit once the process is reaped, before it removes the leaf (`internal/hostruntime/persistent_linux.go:590-593`).
   - The helper journals one `persistent_vmm_exit` event per new class, with the counters (`internal/localhelper/vmm_exit.go:36-52`).
   - A runtime 409 whose error carries a class adds the optional `X-Shapebox-VMM-Exit` header. That covers lookup and inspect, and also, for example, a start whose admission inspected the same owner's exited VMM. The node-side `HelperRejection` decodes it (`internal/localhelper/rejection.go:44-51`).

   Status, body, error text and every wire struct are unchanged. REV_S3 nodes ignore the header, and REV_S3 helpers never send it. A class never authorizes a restart, an adoption or a release.
3. **Opt-in helper unit bound** `helper_memory_limit` (requires `resource_envelope`). It renders `MemoryMax = H + R` on the helper unit, next to the `OOMPolicy=continue` every helper unit now has (`internal/serviceinstall/units.go:93-97`, `internal/serviceinstall/units.go:109-123`). Fresh completion and replay check both systemd properties, the kernel `memory.max` and the helper MainPID's unified cgroup membership ([verifier](../internal/serviceinstall/memory.go)). The helper completes delegation before signaling readiness. Only `/system.slice/shapebox-helper.service/supervisor` is valid at that point.
   - H + R is exactly the helper branch the envelope already requires, so an opted-in host still produces valid evidence.
   - Bounding the whole delegated tree in the kernel turns an ancestor overflow into an OOM inside the helper unit, instead of a host-wide one.
   - Without the flag, the unit has no `MemoryMax` and the plan has no `helper_memory_limit` key. An opted-in plan keeps its exact bytes across the INS-37 change, because it already rendered `OOMPolicy=continue` in the same place.
   - Sizing risk (review on PR #701): with a full fleet the only headroom left in the unit is H. The helper's children (for example `mkfs.ext4`, `e2fsck` and compression) and unreclaimable kernel memory count against it. An overrun makes the kernel pick the largest process in the unit, which is normally a tenant VMM, reported as `oom_killed_ancestor`, not the helper. H must come from the installed-host drill before this is enabled outside a lab.

This slice has no migration and no CP change; the INS-40 follow-up above adds migration 0077. The frozen `m5-*.md` documents and pinned hashes are untouched.

## CP visibility of a dead VMM (INS-40)

This follow-up implements the visibility half of option 3 below, without the state change or the release.

- **Node.** When a runtime lookup fails with a valid class from the optional header, the node sends `{version, operation_id, command_sha256, class}` to the optional `/v1/nodes/commands/vmm-exit` route (`internal/nodeclient/vmm_exit.go:34-107`). Both lookup paths do this and share one record: the report pass (`internal/nodeclient/runtime_reports.go:268-277`) and lifecycle reconciliation, the installed configuration (`internal/nodeclient/lifecycle.go:322-330`). The lookup failure still fails the pass, except that lifecycle reconciliation settles an op the CP answers `superseded` after a 409 lookup ([CKP-113](security/findings-register.md#ckp-113)).
  - It journals `persistent_vmm_exit_observed` once per operation and class, and sends that report once.
  - Every non-retryable answer is logged once (`persistent_vmm_exit_report` with outcome and status) and never retried. That includes a REV_S3 control plane's `403 invalid_origin` for the unrouted path, a `404`, a `400` and a `409`.
  - A transport error, `429` or `5xx` is retried no sooner than every 10 minutes.
  - The memory of what was sent is per process and drops operations that leave the command inbox. After a node restart the CP answers the report as a replay.
- **What is sent.** Only identifiers, the command digest and the fixed enum. Neither the helper's error text nor anything from the guest is sent.
- **CP binding** (`internal/machines/vmm_exit.go:61-127`). `loadCommand` reads the operation from the node's own incarnations without a lock. Another node, a never-enrolled certificate or an unknown operation therefore gets the same `403 unauthorized` before the identity lock or any machine lock. Then:
  - the CP requires this command digest, the node's receipt and that the operation is still the machine's current one;
  - it refuses a deleted machine, and a reboot-fenced machine (`rebootUnfenced`);
  - the same class again is a replay; another class replaces the stored one.
- **Storage and display.** Migration 0077 adds `machine_vmm_exits`: the operation, machine, node, class and times. A CHECK restricts the class to the fixed enum. The tenant machine list shows `vmm_exit {class, reported_at}` while that incarnation is current (`internal/machines/admission.go:22-29`).
- **Dashboard.** The [machine card](../internal/httpapi/assets.go) shows the process exit reason and the time the control plane recorded the report. That time may differ from when the process exited. If the last observation is `running`, the card warns that the VM process exited even while the observation counts as current. An exit report alone leaves lifecycle actions and reservations unchanged.
- **Retention.** Each accepted report deletes up to 64 rows whose incarnation is no longer current or whose machine is deleted.
- **No new authority.** `observed_state`, the operation, every reservation and the node capacity are unchanged. Nothing restarts the VM. Compute is still released only by the stop proof (`internal/machines/stop.go:309`), delete or recovery.

The [dashboard tests](../internal/httpapi/assets_test.mjs) reproduced the
missing warning with a synthetic `running` observation and a reported
memory-limit exit. They now cover fresh and stale observations, a refresh
to a new generation without an exit report, read-only viewers and all six
exit classes. The tests use simulated inventory responses. They provide
no evidence of an installed OOM event.

The U4 decision below rules out releasing compute or setting `runtime_lost` on this report alone. While no stop proof exists, the helper still holds the VM's leaf cgroup, disks and network claims, and they are released only by `Stop` or `RecoverStopped`. If the CP released compute on the report alone, it could admit a new runtime that the helper's fleet still charges.

## Options for a human (not decided here)

Options 1 to 4 were decided on 2026-12-05 (U4); option 4 records the answers.

1. **Overcommit ratio.** Today the fence and the CP both use a ratio of 1.0: the sum of leaf `memory.max` must fit every ancestor. Firecracker allocates guest memory lazily, so a ratio above 1 would admit more VMs. It would also make an ancestor OOM normal, rather than a sign of a defect. Options:
   - keep 1.0;
   - allow a per-pool ratio, with `oom_killed_ancestor` treated as an expected outcome;
   - admit by measured resident memory, which needs natural-sizing evidence.
2. **Auto-restart after a VMM OOM.** Today nothing restarts. Options:
   - keep manual stop/start;
   - automatic cold restart from retained disks after `oom_killed_own_limit`, with a bounded count per window;
   - automatic restart only after `oom_killed_ancestor`, because the guest was not at fault.

   The CP-visible class now exists (INS-40, above). Each option still needs a policy for repeated kills, and it needs the dead VM's helper resources released first.
3. **CP visibility of the cause** ([INS-40](security/findings-register.md#ins-40)). Since INS-40 the CP records the class and shows it as `vmm_exit` (above). What remains open is whether it may go further. Options:
   - a CP `runtime_lost` observed state, still releasing compute only on a later stopped proof;
   - releasing compute on the report itself, which first needs a helper-side release of the dead VM's leaf, disks and claims;
   - keep today's evidence-only `vmm_exit` and let operators stop the machine.
4. **Existing installations' helper unit.** **Decided 2026-12-05 (U4): render `OOMPolicy=continue` by default.** Implemented by the [INS-37 follow-up](#oompolicycontinue-on-every-helper-unit-ins-37). The other U4 answers: overcommit stays 1.0 (option 1), restart stays manual (option 2), there is no compute release and no `runtime_lost` before a stop proof (option 3), and H is sized from the drill before `helper_memory_limit` leaves the lab.
5. **Helper supervisor bound.** Whether the helper should write `memory.max = H` on its own `supervisor` leaf, inside its delegation, so that a helper leak is killed in its own leaf rather than competing with tenants. This trades a helper self-kill, which ends every VMM, against tenant OOMs.
6. **System reserve at `system.slice`.** The fence charges H and N there but not S. S currently stands for kernel and other non-cgroup memory. Exclusive reservation against other services (for example `MemoryLow`/`MemoryMin` on the helper unit) is a product decision.
7. **Swap for guests.** `MemorySwapMax` for the helper unit is deliberately not set.

## `OOMPolicy=continue` on every helper unit (INS-37)

Owner decision U4 (2026-12-05) made `OOMPolicy=continue` the default, not an opt-in. The installer now renders it on every helper unit, in `[Service]` right after `TimeoutStopSec=40s` (`internal/serviceinstall/units.go:57-86`). Only the helper unit gets it. The node and network units host no VMM and keep the host default. Nothing else changes: no `KillMode`, no restart policy change, no auto-restart and no compute release.

**What systemd does on an OOM kill in the unit.** systemd checks the unit cgroup's hierarchical `memory.events` `oom_kill` counter. Every VMM leaf (`persistent/<id>`, `smoke/…`) and the helper's own `supervisor` leaf are below that cgroup, so a kill in any of them raises it. On a rise, the policy decides:

| `OOMPolicy` | Unit running, one VMM killed | Co-tenant VMMs | `memory.oom.group` on the unit |
|---|---|---|---|
| `stop` | systemd stops the unit, result `oom-kill`. With the default `KillMode=control-group` it sends SIGTERM to every process in the cgroup, then SIGKILL after `TimeoutStopSec=40s`. `Restart=on-failure` restarts the helper after 10 s, and the node unit (`Requires=`) goes down with it | all die; each owner is a dead owner that needs `RecoverStopped` ([(b)](#b-the-helper-itself-is-oom-killed)) | 0 |
| `kill` | as `stop`, but with SIGKILL at once | all die | 1: the kernel may kill the whole unit itself on an OOM whose domain is the unit or an ancestor |
| `continue` | systemd logs the kill and leaves the unit active | survive, unless the kernel chose them too | 0 |

With `continue`, the dead VMM is handled only by the helper. Its session classifies the exit ([INS-39](security/findings-register.md#ins-39)), lookup returns 409 with the class, and the CP shows `vmm_exit` ([INS-40](security/findings-register.md#ins-40)). Nothing restarts it, and its compute stays held until a stop.

**What `continue` does not change.**
- **An OOM kill of the helper's main process.** The kernel sends SIGKILL. systemd treats the main process's death as a failure, independent of `OOMPolicy`. It then kills the rest of the cgroup and restarts the unit, exactly as in [(b)](#b-the-helper-itself-is-oom-killed). Every VMM dies.
- **Which process the kernel kills.** The kernel chooses the victim in the OOM domain: the VMM's own leaf, the helper unit (with `helper_memory_limit`), `system.slice` or the host. With the unit bound, an overrun normally kills the largest process, which is a tenant VMM ([sizing risk](#what-this-slice-changes)).
- **The helper's children.** A killed `mkfs.ext4`, `e2fsck` or compression child fails its own operation, and the helper handles that as an ordinary error.
- **systemd-oomd.** A kill by systemd-oomd goes through the same policy, so `continue` also ignores it. The units set no `ManagedOOM*=`, so oomd only acts on them if the host enables it for `system.slice`.

**How large the change is in practice.** systemd 243 introduced `OOMPolicy=`. From that version, an implicit policy resolves to `continue` for any unit with `Delegate=` and to `DefaultOOMPolicy=` only otherwise (`src/core/service.c`, `service_add_extras`, checked in the v243, v249, v252, v255 and v257 sources). The earlier helper unit has `Delegate=cpu memory pids`, so its effective policy was already `continue` on every systemd that knows the setting. In systemd 255 test mode (`systemd --test --system`, Ubuntu 24.04, lab02's major) the effective `OOMPolicy` was:
- `continue` for the explicit line;
- `continue` for the earlier implicit unit;
- `stop` for the same unit without `Delegate=`;
- `stop` for an explicit `OOMPolicy=stop` (the control).

The explicit setting protects against changes in the manager default. Fresh completion and replay now read the effective helper policy, main PID and control group from systemd even without a memory limit. Upgrade observations require `OOMPolicy=continue` while the helper activates and while it runs. The optional limit still requires separate kernel and supervisor checks. The [OOM drill](runbooks/lw7-oom-drill.md) still has to observe the unit surviving a real VMM OOM kill.

**Parsing.** `systemd-analyze verify` of the rendered helper units (minimal, M5-shaped with forwarding, and opted in with `MemoryMax`) printed nothing on systemd 255.4 (Ubuntu 24.04) and 257.13 (Debian trixie). As a control, `OOMPolicy=contine` and `OOMPolicy=Continue` each printed `Failed to parse`.

**Plans.** The helper unit bytes are part of the plan. So, as with any other unit template change, every plan made by an earlier installer without `helper_memory_limit` fails `ValidatePlan` with `unit template mismatch`. That includes `LoadPlan`, `service-apply` replay and the teardown planner's `invalid_install_plan`. A completed earlier install's helper unit file no longer matches a new plan's record (`TestOOMPolicyDefaultInvalidatesEarlierPlans`). Opted-in plans keep their exact bytes and digest (`TestOOMPolicyDefaultKeepsOptedInPlans`). The operator consequences are in [upgrade](operator/upgrade.md#node-services).

## Remaining (installed host only)

The remaining work is an installed-host OOM drill. On an authorized lab host with the opt-in units:
- force a guest past its leaf limit;
- force an ancestor-limit kill;
- force a helper OOM.

For each, record the kernel records, the journal `persistent_vmm_exit` class, the header, the systemd unit result and the unchanged co-tenant VMMs (or, for the helper, recovery through `RecoverStopped`). Then confirm that the fence refuses admission after `systemctl set-property shapebox-helper.service MemoryMax=` is lowered. Natural-workload sizing and publication interruption under pressure remain separate gates.

## Exit report presentation on 14 December 2026

At `ab8d17fad`, a Chromium 159.0.8154.6 run used the embedded page,
styles and script with simulated HTTP replies and optional browser
modules disabled. At 390 and 1440 pixels wide a viewer saw both the
last running observation and a reported memory limit exit. The Stop
button stayed disabled. A refresh to a new generation without an exit
report removed the warning. Neither width had horizontal overflow.

The five `TestRecordVMMExit` tests in `internal/machines` and
`TestVMMExitRouteBodyBound` in `internal/httpapi` each passed twice
under the Go race detector against disposable PostgreSQL 16.16. They
checked reporting, preservation of capacity and the current incarnation
separately from rendering. A reported class records the helper's
diagnosis. The tests did not kill a running guest.
