# CKP-22: installed host-stack guard drill on lab02

Status: **NOT DRILLED.** Source-reviewed procedure only. No step here has run
on any host, and this page credits no register row. It is slice **C6** of the
[M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md) ("CKP-22
drill runbook and a pinned read-only observer (sanction, change, refusal,
`--disarm`, cold restart)"; I4, "Write and review it now. Run it after LW1").
A row closes only when a merged report from this drill cites it.

The guard is fixed in source by [#664](https://github.com/Shapehost/shapebox/pull/664)
([register, CKP-22](../security/findings-register.md#ckp-22)). The operator
procedure it adds is [host package upgrades and the host-stack guard](host-stack-upgrades.md).
This page does not repeat that procedure. It drives it once on an installed
node, with a real host-stack change, and records what the guard decides.

Do not edit the frozen `m5-*.md` runbooks. lab02 must not reboot before W6
([M5 runbook](m5-lab02-installed-transition.md#why-lab02-must-not-reboot)); this
drill runs only on install A (release N), after LW1.

## What this drill supplies, and what it does not

From the [CKP-22 row](../security/findings-register.md#ckp-22), "Remaining":
"Installed-node drill (out-of-band microcode/kernel change, held resume,
restore)". From the audit, I4: "A real stack change on an installed node (the
CKP-22 drill)".

| Supplies, if it passes | Does not supply |
|---|---|
| Arming on an installed node (`host-stack-sanction`: `armed`, then `unchanged`), with the drain check | The installer-driven replacement path for a Firecracker/jailer change (a release change; INS-01 U2–U5 are not built) |
| A held resume: the CP refuses a RAM-checkpoint resume with `409` `host_stack_changed` or `host_stack_unverified`, and the machine stays `suspended`, not `resume_refused` | The register's other "Remaining" items: an already admitted transition resume, a suspension or resume inside one heartbeat of a change, idle and max-runtime suspension while the guard holds |
| The suspension refusal while the guard holds | A microcode change (see [Variants](#variants)) |
| Variant F: restore of the sanctioned stack, then the held resume completes with its RAM state | Any cross-host case (I6, M5-06) |
| Variant K: a real kernel change (`changed_fields` `["kernel"]`), `--disarm` (`disarmed` receipt, then `unbaselined` observation), then the CP's generation refusal of the stranded resume (`409` `no_capacity`, `VA` stays `suspended`), then the typed deletion of the stranded checkpoint (K.5b) | The explicit cold restart of the held machine. After a reboot none exists: the resume stays refused and nothing is recorded, so cold recovery cannot start (see [K.5](#k-variant-k-kernel-two-reboots)). The same-boot cold restart (a CPU identity change without a reboot) is source-tested only (`TestCheckpointResumeAfterSameBootGenerationChangeRecoversCold`) and not drillable here (see [Variants](#variants)). Old-boot checkpoint recovery after a reboot (the [multi-generation reboot contract](../design/multi-generation-reboot-contract.md), steps 3+) |

## Variants

lab02 is a nested VM on the LAN parent. Each change of the guarded fields
(`internal/hoststack/hoststack.go`, `Stack`) is reachable differently:

| Field | Change on lab02 | Reboot | Guard state | Used here |
|---|---|---|---|---|
| `kernel` | boot once into a second installed kernel | **yes** | `changed`, `["kernel"]` | **Variant K** |
| `firecracker`, `jailer` | a different file at the pinned path. The helper's artifact verification then fails, so the stack is not observed ([host-stack upgrades](host-stack-upgrades.md#what-the-guard-does): "It therefore shows as `unverified`, not as a changed field") | no | `unverified` | **Variant F** |
| `cpu` (model, flags, every processor's microcode) | the CPU identity lab02 sees is what the parent's hypervisor presents. Changing it means changing lab02's VM definition on the parent and power-cycling lab02 (H-PWR and a boot change) | yes | `changed`, `["cpu"]` | no. The pre-launch refusal report covered a microcode change synthetically ([report](../reports/m5-prelaunch-refusal-2026-11-15.md); "**synthetic**" in the audit, I4) |
| `host_id` (`/etc/machine-id`) | rewriting the machine ID of a running Ubuntu host | no | `changed`, `["host_id"]` | no: not a package change, and the machine ID also feeds systemd, journald and DHCP identity |

**Variant F** keeps the boot, so the held RAM checkpoint stays resumable after
the restore. It shows the hold and the restore. **Variant K** is a real stack
change. The reboot it needs also strands every RAM checkpoint through the boot
binding (`host_boot_id` in `checkpoint.Compatibility`,
`internal/checkpoint/manifest.go`). So it cannot show a restore that keeps RAM
([host-stack upgrades](host-stack-upgrades.md#recovering-after-an-unsanctioned-upgrade):
"a reboot strands RAM checkpoints anyway"). It shows the typed reason the CP
gives first (the guard runs before the generation check:
`internal/machines/checkpoint_resume.go:17-27`), then `--disarm` and the cold
restart attempt. Run F, then K. Together they cover sanction, change,
refusal and `--disarm` from the audit's list. The cold restart is reachable
only on the checkpoint's boot. After K's reboot it is not (K.5), so the drill
records the CP's refusal and then the one typed route that remains, deletion
(K.5b).

## Prerequisites

| ID | Prerequisite | Who | Notes |
|---|---|---|---|
| P-1 | LW1 passed: release N on lab02, node Ready, automatic qualification | delegate | Release N must contain #664 (`ba12c58f`) and the [conditional sanction CLI](ckp22-sanction-review.md). `REV_S4` (`1931f0d5`) lacks the guard, so the step-5 installation cannot run this drill |
| P-2 | The protected concrete plan install A was applied from, with its path and SHA-256 from the LW1 D receipt | delegate | `host-stack-sanction --plan` takes "the same protected plan as service-apply" (`cmd/shapebox/host_stack.go`) |
| P-3 | Only fixture machines exist on lab02 for the whole drill | delegate | F makes the node unverified for every machine; K reboots lab02 |
| P-4 | Legacy observer pinned. Format 4 on hold ([pins](#pins-of-the-ckp-22-payloads)) | delegate drafts, independent review | require a merged pins PR and matching observer and test hashes |
| P-5 | **Gaps G2 and G3 closed** ([Gaps](#gaps-before-this-drill-can-run)) | delegate drafts, independent review | G2 unpinned and G3 missing |
| P-6 | **H-C22**: the variant(s), the staged replacement file (F) and the second kernel (K) | human | see [Human inputs](#human-inputs) |
| P-7 | Variant K only: install A's reboot behaviour is known. LW13 passed, or the H-N2 answers (1) to (3) of the [release-N install](release-n-lab02-install.md#c1-install-shape-decisions-h-n2) are recorded and the coordinator accepts a guest reboot | coordinator | with `ENABLE_SERVICE = false` the units stay down after the reboot, and the drill would measure the operator's start |

The standing operator rule applies (Mac on AC power, lid open). The lab gate
must be open, as for every lab window.

### Human inputs

- **H-C22 (variant F).** Authorize one lab-owned file, staged under
  `/opt/agents-cloud-lab/`, to be bind-mounted read-only over the installed
  Firecracker path for the change, and unmounted for the restore. The
  installed file is never written. The coordinator's written run scope is
  enough if the owner has delegated lab02 scopes (as in the
  [lab evidence plan, assumptions](../lab-evidence-plan.md#inputs-and-assumptions)).
- **H-C22 (variant K).** Authorize installing a second kernel package from
  Ubuntu's archive (or a verified package cache), a one-time boot into it, and
  a second reboot back to the sanctioned kernel. This changes lab02's
  package set and boots it twice. It is not H-PWR: the guest reboots itself,
  and no hypervisor power control is used.

## Names and reads

- `NODE`: install A's node ID (32 hex). `STATE`: `<installer data_dir>/service-agent`,
  `/var/lib/agents-cloud/service-agent` for the H-N2 `data-xfs` shape. `PLAN`:
  the P-2 plan path on lab02. `P`: the fixture project.
- `VA`: the fixture machine whose RAM checkpoint the guard holds. `VB`: the
  running fixture machine used for the suspension refusal (variant F). `VC`:
  a fresh machine started after K's reboot, for the same purpose.
- Every root command on lab02 goes through the pinned QGA runner, as in the
  [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
  (`compose`, then one `send` per payload). No mutating payload is retried.

**Observer** (`scripts/lab/ckp22_lab02/ckp22-observe.sh NODE=… STATE=… [DB=…]`,
read-only, one JSON document; [README](../../scripts/lab/ckp22_lab02/README.md)).
It prints the guard's inputs and two decisions:

- `inputs`: the machine ID's SHA-256, the CPU identity digest computed as
  `cpuIdentity` does (`internal/hostruntime/generation_linux.go:37`) with the
  microcode revisions, the smoke profile's Firecracker/jailer pins, and each
  pinned file's on-disk SHA-256, mount-point status and namespace trust (the
  `trusted` check `ObserveHostStack` applies);
- `current`: the recomputed stack and its `Stack.SHA256`, or the reasons it is
  unverified;
- `baseline`: `host-stack-baseline.json`'s identity and fields;
- `decision.observer`: the state the inputs give under `Evaluate`
  (`internal/hoststack/hoststack.go:317`);
- `decision.cp`: the node's last reported `host_stack` capability from the
  CP; `decision.agree` compares the two;
- `machines`: every machine on `NODE` with its newest live checkpoint.

The observer and the node read the same host inputs, but not the same way:
the node uses the helper's verified generation observation, while the
observer reads the files itself. `agree=false` right after a change is normal
until the next heartbeat. It is a stop only if it persists past two
heartbeats.

**CP**, from the Mac with the fixture and admin accounts:

```bash
shapebox user node-maintenance-plan --node "$NODE"   # host_stack: state, changed_fields, resume_refusal, affected_machines, choices
shapebox user machines --project "$P"               # observed_state of VA, VB, VC
```

The choices are listed at `internal/machines/node_maintenance.go:516-522`.

## Expected results

| Step | `decision.observer` / `decision.cp` | Plan `choices` | `VA` resume | New suspension |
|---|---|---|---|---|
| A (after LW1) | `unbaselined` / `unbaselined` | none | admitted | admitted |
| B (armed) | `sanctioned` / `sanctioned` | none | admitted | admitted |
| F.2 (bind mount) | `unverified` / `unverified`, `current` null with `firecracker file does not verify against its pin` | restore, drain, disarm, cold restart, requalify | `409` `host_stack_unverified`; `VA` stays `suspended` | `409` `host_stack_unverified` |
| F.4 (unmounted) | `sanctioned` / `sanctioned` | none | admitted; completes with RAM state | admitted |
| K.2 (second kernel) | `changed`, `["kernel"]` / the same | restore, drain, disarm, cold restart, requalify | `409` `host_stack_changed` | `409` `host_stack_changed` |
| K.4 (disarmed) | `unbaselined` / `unbaselined` | none | `409` `{"error":"no_capacity"}` from the generation binding; `VA` stays `suspended`, never `resuming` or `resume_refused` (see K.5); then `checkpoint-delete` accepted and `VA` `deleted` (K.5b) | admitted |

## A. Pre-checks

1. Lab gate open, parent comparison captured, P-1 to P-7 recorded.
2. Check `shasum -a 256` of the QGA runner and of every payload under
   `scripts/lab/ckp22_lab02/` against the [pins](#pins-of-the-ckp-22-payloads).
   Require separate, independently reviewed pins for the selected G1
   layout, [G2](ckp22-sanction-review.md) and G3. A missing pin,
   mismatch or `<pinned at merge>` row stops the drill.
3. Observer. Expect `observation: complete`, `decision.observer.state` and
   `decision.cp.state` both `unbaselined`, `agree: true`,
   `host.running_kernel_installed: true`, both artifacts `matches_pin: true`
   and `mount_point: false`, and only fixture machines (none yet).
4. Record `host.kernel`, `host.installed_kernels` and
   `inputs.cpu.microcode`. For K, the second kernel must not be the running
   one.

## B. Arm the guard (sanction)

Arming runs the installer's upgrade preflight first, and is refused while any
suspended RAM checkpoint or undrained state remains
([host-stack upgrades, arming](host-stack-upgrades.md#arming-a-node)). So arm
before any fixture machine exists.

1. Use the G2 `arm` phase with expected status `armed` and A’s observed digest.
   Expect `"status":"armed"`, `stack_sha256` equal to the observer's
   `current.sha256`, and `changed_fields` `[]`.
2. Use a separate G2 `unchanged` phase with expected status `unchanged` and the same digest. Expect `"status":"unchanged"` and the same `stack_sha256`;
   nothing is written (`sanctionHostStack`,
   `internal/serviceinstall/host_stack.go:85`).
3. Wait one heartbeat. Observer: `sanctioned` on both sides, `agree: true`,
   `baseline.lstat` mode `0400`, owner `61002`, `baseline.stack_sha256` equal
   to the receipt's.

## C. Fixtures

1. Create `VA` and `VB` in `P` on the minimal template. Start both.
2. In `VA`, record the guest continuity markers the M5 runbook uses (boot ID,
   a PID with its start ticks, a nonce, a counter and a disk marker file).
3. Suspend `VA`. Expect `suspended` with a checkpoint. Observer: `VA`
   `observed_state` `suspended`, its checkpoint `suspended`.

## F. Variant F: Firecracker, no reboot

1. Stage the H-C22 file under `/opt/agents-cloud-lab/ckp22-<RUN>/` (G3, F
   mode). Its SHA-256 must differ from the Firecracker pin.
2. Bind-mount it read-only over the profile's Firecracker path (G3). Wait for
   two heartbeats. Observer: `inputs.artifacts.firecracker` `mount_point: true`,
   `matches_pin: false`; `decision.observer.state` and `decision.cp.state`
   `unverified`; `agree: true`. The plan shows `resume_refusal`
   `host_stack_unverified`, `VA` in `affected_machines`, and the five choices.
   Record whether the node stays `Ready` and the helper unit's `NRestarts`
   (observer `units`).
3. Refusals, each recorded with its status code and body:
   - `shapebox user resume` of `VA`: expect `409`
     `{"error":"conflict","reason":"host_stack_unverified"}`;
   - `shapebox user suspend` of `VB`: expect the same `409`
     (`internal/machines/checkpoint.go:182-189`);
   - observer and `shapebox user machines`: `VA` still `suspended` (never
     `resuming` or `resume_refused`); `VB` still `running`.
4. Restore: unmount (G3, restore mode). Wait for two heartbeats. Observer:
   `mount_point: false`, `matches_pin: true`, `sanctioned` on both sides.
   The plan shows no `resume_refusal` and no choices.
5. Resume `VA`. Expect `running`, and every continuity marker from C.2 equal
   (RAM state kept).
6. Suspend and resume `VB` once (the suspension is admitted again).

Stop F (and skip K until reviewed) if a step's result differs from the
[expected results](#expected-results).

## K. Variant K: kernel, two reboots

1. Suspend `VA` again (a new RAM checkpoint on the sanctioned stack). Stop
   `VB`. Record the plan.
2. One-time boot into the second kernel (G3, K mode). After lab02 is back,
   check that the helper and node units are active (observer `units`) and
   wait for two heartbeats. Observer: `host.kernel` is the second kernel,
   `decision.observer` `changed` with `changed_fields` `["kernel"]`, the same
   on the CP side, `agree: true`. The plan shows `VA` in `affected_machines`.
   Record whether the plan marks `VA`'s checkpoint `stranded` (it was captured
   on the previous boot).
3. Refusals:
   - `shapebox user resume` of `VA`: expect `409`
     `{"error":"conflict","reason":"host_stack_changed"}`, not a capacity or
     generation refusal;
   - create and start `VC`, then `shapebox user suspend` of `VC`: expect the same
     `409`;
   - `VA` still `suspended`.
4. Use the G2 `disarm` phase with expected status `disarmed` and B’s baseline digest.
   Expect `"status":"disarmed"` and `previous_stack_sha256` equal to B's
   `stack_sha256`. Wait one heartbeat. Observer: `baseline.present: false`,
   `unbaselined` on both sides; the plan shows no `resume_refusal`.
5. Resume `VA` once. Expect the CP to refuse it with `409`
   `{"error":"no_capacity"}` and `VA` to stay `suspended` (never `resuming`
   or `resume_refused`), and record the request and body. From source: with
   the guard disarmed, `checkpointResumeEligible` passes the host-stack check
   (`internal/machines/checkpoint_resume.go:23`,
   `internal/machines/host_stack.go:62-66`) and then compares the node's
   reported generation with the generation the resume command carries, which
   is copied from `VA`'s last command (`c := old`,
   `internal/machines/checkpoint_resume.go:230`). The new kernel and the new
   boot ID are both part of the host generation
   (`internal/hostruntime/generation_linux.go:139`), so the check fails with
   `ErrNoCapacity` (`internal/machines/checkpoint_resume.go:41-42`). An
   explicit resume refused that way is admitted for its refusal probe alone
   only when the node's current qualification keeps the checkpoint's host
   boot, host identity and architecture and changes its CPU identity
   (`internal/machines/checkpoint_resume.go:258-271`,
   `internal/machines/checkpoint_resume_generation.go:45`). Here the boot
   changed, so the refusal stands: the API returns `409` `no_capacity`
   (`internal/httpapi/machines.go:235-236`) before any operation row is
   written (`internal/machines/checkpoint_resume.go:272`). The helper is never
   asked and no refusal probe or `resume_refused` is recorded. That is
   deliberate: the helper's refusal probe and abort prove the source exit
   only on the checkpoint's boot
   (`internal/hostruntime/checkpoint_prelaunch.go:103`,
   `internal/hostruntime/checkpoint_abort_manager.go:230`), so an admitted
   attempt could never reach `resume_refused` and would stay `resuming`.
   Cold recovery starts only from `resume_refused`
   (`internal/machines/checkpoint_cold.go:160`), so `checkpoint-abort` and
   `checkpoint-cold-recover` cannot run after a reboot, and this drill does
   not attempt them. This matches the
   [upgrade runbook](host-stack-upgrades.md#recovering-after-an-unsanctioned-upgrade)
   ("After a reboot ... The routes are deletion ... or the reboot retirement
   and typed collection").
   **If the resume is admitted instead** (`VA` `resuming`, or `resume_refused`
   after a probe), stop K here, keep every file, and report it: the source
   above says it cannot happen.

   **K.5b. Delete the stranded checkpoint** (plan choice `delete`), the
   recovery route that exists after a reboot. Read the plan first: `VA` keeps
   the refusal `checkpoint_incompatible_with_current_node_generation` and
   offers `delete` alone: once the node has requalified on the new boot, the
   plan no longer lists `explicit_checkpoint_recovery`, which after a reboot
   is not reachable, as K.5 shows
   (`internal/machines/node_maintenance.go:374`, `:427-431`). If it still
   lists it, the drilled release predates that plan fix (#873): record it,
   it is not a stop. Then `shapebox user
   checkpoint-delete` of `VA` once, and record the request and body. Expect
   it accepted, then `VA` `deleted` within two heartbeats, its checkpoint
   `retired` and its reservations released (observer and `shapebox user
   machines`). From source: the cleanup
   of a `suspended` machine needs no disarm and no `resume_refused`
   (`internal/machines/checkpoint_cleanup.go:103-107`). It binds `VA`'s last
   command's generation, not the current one
   (`internal/machines/checkpoint_cleanup.go:218`), and the helper checks
   that historical generation against the checkpoint's source
   (`internal/hostruntime/checkpoint_cleanup_manager.go:120-131`), not the
   current boot. This discards the disks: no typed route keeps them across a
   boot. A refusal here is a stop: keep every file and report it, since it
   would leave a stranded checkpoint with no typed way out. `VA` is then not
   part of the teardown.
6. Suspend `VC` once: admitted (the guard is disarmed).
7. Return: stop or delete every fixture, reboot into the sanctioned kernel
   (G3, K mode, back), wait for two heartbeats, then use the separate G2
   `rearm` phase on the drained node with B’s digest and expected status `armed`. Expect `armed`, then `sanctioned`, with
   the same `stack_sha256` as B.

## Stop conditions

The [M3 fresh cycle stop conditions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply. In addition, stop, keep every file and report when:

- a non-fixture machine exists on lab02;
- the sanction writes a baseline while a RAM checkpoint exists, or the K.4
  receipt fails to show `disarmed` with B’s digest in `previous_stack_sha256`.
  The observer should report `unbaselined` after the next heartbeat.
- `decision.agree` stays `false` for more than two heartbeats;
- a refused resume leaves `VA` `resuming` or `resume_refused` while the guard
  holds, or any checkpoint is deleted, moved or altered by the guard;
- after `--disarm` (K.5), the CP admits `VA`'s resume (`VA` `resuming` or
  `resume_refused`). A refusal with another code is not a stop: record it and
  report it as a difference from K.5;
- K.5b's `checkpoint-delete` is refused, or `VA` is not `deleted` with its
  reservations released within two heartbeats;
- the CP admits a resume or a suspension while the plan shows a
  `resume_refusal`;
- the node is revoked, or the helper restarts, during F;
- after K.2 a unit is not active within 5 minutes of the boot;
- the restore in F.4 does not bring `sanctioned` back within two heartbeats.

## Evidence to keep

For each step, keep the UTC time, observer JSON, plan JSON, `shapebox user
machines` JSON and each refused request's status code and body.

- Keep the H-C22 authorization and the parent comparison before and after
  the drill. Retain the G2 `arm` and `unchanged` receipts from B and all
  [attempt markers](ckp22-sanction-review.md) through handback. Account
  for every marker in the cleanup review.
- For F, keep the staged file's SHA-256 and the continuity markers before
  and after F.5.
- For K, keep the K.4 `disarm` and K.7 `rearm` receipts, both kernels'
  package versions and `/boot` names, and the boot IDs before K, on the
  alternate kernel and after returning to the sanctioned kernel. Keep the
  K.5 refusal's status code and body and the K.5b deletion request,
  response body and final `VA` state.

## Teardown

1. Every fixture machine deleted through the CP (`VA` by K.5b if K ran); no leaf left under the
   helper's `persistent` cgroup, and reservations back to the pre-drill value.
2. F: no bind mount left on the Firecracker path (observer `mount_point:
   false`), the staged file removed. K: lab02 on the sanctioned kernel.
3. The guard armed and `sanctioned` (K.7), or, if K was not run, as B left it.
4. Parent comparison: equal.
5. Requalify the installation before sharing it with another run.

## Gaps before this drill can run

- **G1: read-only observer.** Committed with this page:
  [`scripts/lab/ckp22_lab02/ckp22-observe.sh`](../../scripts/lab/ckp22_lab02/README.md)
  and `scripts/lab/test_ckp22_lab02_observe.py`. The pins below take effect
  only after independent review and merge of the pins PR. For format 4,
  the [two observer hashes](ckp22-format4-observer-pins.md) cover offline
  comparison only. Keep P-4 on hold for that layout. G2 and G3 still
  block the drill.
- **G2 sanction payload remains unpinned.** The [offline candidate](ckp22-sanction-review.md)
  binds the mode, node and run to the confirmation. It checks the P-2 file
  digest and invokes the conditional command once per phase. After the
  source merges, independently review and publish hashes for
  `scripts/lab/ckp22_sanction.sh`, `scripts/lab/test_ckp22_sanction.py`
  and `scripts/lab/test_ckp22_sanction_run.py`. Installed proof remains open.
- **G3: stack-change payloads. MISSING.** F mode: stage the H-C22 file, then
  one read-only bind mount over the profile's Firecracker path, recorded with
  `O_EXCL` before the mount; a restore mode that unmounts once and checks the
  pin again. K mode: select a named installed kernel for the next boot only
  and reboot; and the same for the way back. Each refuses while a
  non-fixture machine exists, and prints what it changed.

## Pins of the CKP-22 payloads

The hashes below come from merge `fec02d80751941f5ba0ff022734545b9dc7211bc`.
Run `python3 -I scripts/lab/test_ckp22_lab02_pins.py` on the merged checkout
and verify `AWAITING = False`. Placeholder mode also passes the test.
A changed file needs review and a new pin before it is sent.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/ckp22_lab02/ckp22-observe.sh` (read-only) | `9f970fdcecac21efe84e0118aa3f208c886b8be792ae34187be7253ebb422de0` |
| `scripts/lab/test_ckp22_lab02_observe.py` (tests) | `def37458fa860def093a6c49140de8169d7e1230bdf23d3a7a6986aca4b1837d` |

## Validation of this page

The `path:line` citations were checked against `codex/network-retention-integration`
at `b70c904d`; the K.5 citations at `3cfda9f0` (that base merged into this
page's branch). The K.5 and K.5b citations were re-checked for the CKP-109
fix ([#873](https://github.com/Shapehost/shapebox/pull/873)) at its head. Nothing was run on any host. The observer and its tests ran
only on a Mac and in a container, against a fake tree
(`scripts/lab/test_ckp22_lab02_observe.py`); its `Stack.SHA256` and
`cpuIdentity` recomputations are checked against Go vectors in
`internal/hoststack/observer_vector_test.go` and
`internal/hostruntime/cpu_identity_vector_linux_test.go`.
