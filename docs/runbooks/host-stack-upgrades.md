# Host package upgrades and the host-stack guard (CKP-22)

A suspended RAM checkpoint can only be resumed on the host stack that captured
it. Its manifest binds the architecture, host identity, kernel, CPU model and
flags with every processor's microcode revision, and the Firecracker/jailer
binaries (`checkpoint.Compatibility`). The installer refuses to install a new
runtime stack over a workspace that still holds such a checkpoint (M5-06).
But kernel, microcode and Firecracker packages can also change outside the
installer: unattended upgrades, a late microcode load, or an operator's
`apt upgrade`. This runbook covers doing those upgrades safely and recovering
after one was done without the procedure.

## What the guard does

- **Baseline.** `shapebox node host-stack-sanction` (root, on the node host)
  records the host stack that the installed qualification profile observes now
  as the sanctioned baseline. The file is
  `$DATA/service-agent/host-stack-baseline.json`, owned by the node agent
  account with mode `0400` (the agent must read it, and the r4 teardown
  inventory admits only owner-only entries in that directory). Only this
  command writes it, and only its `--disarm` form removes it. The directory
  belongs to the node agent, so the node agent account could also replace
  or remove the file. The guard is the agent's own heartbeat report, so this
  adds nothing to a compromised agent's power. No other account can reach the
  `0700` directory.
- **Detection.** On every heartbeat, including the first one after a start,
  the node agent derives the current stack from the helper's verified
  generation observation. It uses the same fields the checkpoint binding uses:
  architecture, machine ID hash, kernel release and version, the CPU identity
  digest (which includes the microcode revision of every processor), and the
  pinned Firecracker/jailer hashes. It then compares that stack with the
  baseline and reports one of four states in the optional heartbeat capability
  `host_stack`:

  | state | meaning | RAM-checkpoint resume |
  |---|---|---|
  | `unbaselined` | no baseline was ever sanctioned (fresh install, REV_S3) | admitted |
  | `sanctioned` | the stack equals the baseline | admitted |
  | `changed` | the stack differs; `changed_fields` names which | refused `host_stack_changed` |
  | `unverified` | the stack could not be observed and verified, or the baseline is unreadable or unsafe | refused `host_stack_unverified` |

  Use the exact field names. A baseline with duplicate names, incorrect
  field casing or malformed UTF-8 produces `unverified`. An ambiguous
  heartbeat receives HTTP 400 and leaves the previous report and sequence
  in place. Check the last accepted heartbeat time before relying on the
  maintenance plan. Send a corrected report with the next valid sequence.
  A legacy node may still omit `host_stack` entirely.

  A replaced pinned Firecracker or jailer binary fails the helper's artifact
  verification. It therefore shows as `unverified`, not as a changed field.
  A reboot is not a stack change: it strands RAM checkpoints through the boot
  binding and has its own recovery contract.
- **Refusal.** While the state is `changed` or `unverified`:
  - the CP refuses resume admission, resume authorization, transition-resume
    admission and the prelaunch refusal probe with HTTP 409
    `{"error":"conflict","reason":"host_stack_changed"}` (or
    `host_stack_unverified`);
  - the node agent itself refuses a resume before it asks for authority;
  - the CP refuses a new suspension (user or idle) with the same 409, because
    a RAM checkpoint captured on an unsanctioned stack would be held too and
    would block the drain that re-qualification needs. Idle and max-runtime
    suspension is deferred until the stack is sanctioned again; stop stays
    available.

  Nothing durable changes: the machine stays `suspended`, and an admitted
  resume stays `resuming`. No refusal observation is recorded, so restoring
  the sanctioned stack makes the checkpoint resumable again.
- **Visibility.** `shapebox user node-maintenance-plan --node N` shows
  `host_stack` with the state, the digests, the changed fields,
  `resume_refusal`, the `affected_machines` and the node-level `choices`. Each
  held machine carries the refusal reason.
- **Never automatic.** The guard does not delete, move, alter or cold-start
  any checkpoint. Every way out is an existing explicit operation.

The guard runs only on installations with automatic qualification, because
that is where the helper's generation observation comes from. A node that does
not report `host_stack` is not refused by the guard. For such a node, the
existing generation binding and the helper's exact compatibility check still
refuse incompatible resumes. A REV_S3 CP stores the new capability unread,
and a REV_S3 node does not send it.

## Arming a node

After `shapebox node service-apply` (or on an existing installation), run once,
as root on the node host:

```sh
shapebox node host-stack-sanction --plan /path/to/applied-plan.json
```

For an operation that must match an independent observation, supply both
`--expect-status` and `--expect-stack-sha256` with a 64-digit lowercase
hexadecimal digest. The installer checks the expectation under its lock.

| Expected status | Required observation |
| --- | --- |
| `armed` | Current stack matches the digest and the baseline is absent before and after the drain check |
| `unchanged` | Current stack and readable baseline both match the digest |
| `disarmed` | With `--disarm`, the readable baseline matches the digest even if the current kernel has changed |

An expected first arm publishes the synced file with Linux
`RENAME_NOREPLACE`. If another entry appears before publication or the
filesystem lacks this operation, the command fails. It compares the
entire baseline on readback, including the sanction time. Expected
disarm fails if the entry disappears before unlink. The installer lock
serializes cooperating commands. Keep other writers out of the service
state directory during review and disarm.

Without these flags the ordinary
replacement and recovery behavior remains available. The expectation does
not verify the plan file digest or identify the physical host. Check these
separately. If a command loses its response, inspect the baseline before
deciding how to recover.

The command:

1. takes the installer lock;
2. checks that the installed qualification profile equals the plan's pin;
3. verifies the pinned Firecracker/jailer files;
4. observes the stack.

If the baseline already equals the observed stack, it writes nothing
(`"status":"unchanged"`) and needs no drain. Every write, including the first
one (`"status":"armed"`), first runs the installer's upgrade preflight on the
runtime workspace and is refused while any suspended RAM checkpoint or
undrained state remains. Before a baseline exists nothing records which stack
captured a checkpoint: one captured before an unrecorded out-of-band change
would be blessed by the new baseline, and its resume would then end
`resume_refused` exactly as without the guard. Arm right after
`service-apply`, while the node is still drained for the install, or drain it
first (steps 1–2 below). The stack is observed again after the preflight and
must be unchanged, or nothing is written.

## Doing a host package upgrade safely

1. Read the plan: `shapebox user node-maintenance-plan --node N`.
2. Drain the node:
   - `shapebox user node-maintenance-set --node N --from active --to draining`;
   - resume-then-stop or stop every machine (the plan's choices);
   - then `--from draining --to cordoned`.

   Continue only when `upgrade.allowed` is `true`. No RAM checkpoint may
   depend on the host.
3. Upgrade the packages (kernel, microcode, Firecracker/jailer), then reboot
   if needed.
4. Wait for the node to heartbeat. The plan now shows `host_stack.state`
   `changed` (or `unverified` until the helper verifies again) with the
   expected `changed_fields`.
5. Re-qualify: run `shapebox node host-stack-sanction --plan …` as root. Because
   the baseline changes, it first runs the installer's upgrade preflight on the
   runtime workspace. It refuses (`upgrade refused: …`) while any suspended RAM
   checkpoint or undrained state remains. On success it reports
   `"status":"replaced"` with the previous digest and the changed fields.
6. Wait for the next heartbeat (`host_stack.state` `sanctioned`). Then
   uncordon with `node-capacity-set` as usual. The node re-qualifies its
   generation automatically.

A Firecracker/jailer change is a release change: the pins come from the
installed profile, so it goes through the installer, not only this procedure.

## Recovering after an unsanctioned upgrade

The plan shows `host_stack.state` `changed` or `unverified` and lists the
held machines. Running machines are not affected. Choose one of these:

- `restore_sanctioned_host_stack` keeps every RAM checkpoint. Boot back into
  the sanctioned kernel, or reinstall the sanctioned packages. On the next
  heartbeat the state returns to `sanctioned`, and the held machines resume
  normally (`resume_same_host_then_stop` becomes available again). This is the
  only choice that keeps RAM state. A late-loaded microcode revision cannot be
  unloaded without a reboot, and a reboot strands RAM checkpoints anyway (see
  the reboot recovery contract).
- `drain_node` stops running machines as in step 2 above. Suspension is
  refused while the guard holds (a new RAM checkpoint on the changed stack
  would be held too), so the plan offers only `stop` for running machines.
- `disarm_host_stack_guard` is the way out when the sanctioned stack cannot
  be restored (a firmware microcode update, a replaced CPU or machine ID, a
  kernel that cannot be booted again). Run, as root on the node host:

  ```sh
  shapebox node host-stack-sanction --plan /path/to/applied-plan.json --disarm
  ```

  It takes the installer lock, checks the node agent state directory, and
  removes the baseline (`"status":"disarmed"`, or `"unbaselined"` if none
  existed). It blesses no stack and needs no drain. On the next heartbeat
  the node reports `unbaselined` and the guard refuses nothing. Every
  resume, including one already admitted and held (`resuming`), is then
  decided by the generation binding and the helper's exact compatibility
  check alone, exactly as on a node without the guard. On the checkpoint's
  boot, a checkpoint that is incompatible with the new stack ends
  `resume_refused` through the ordinary refusal probe. After a reboot its
  resume is refused (`409` `no_capacity`) and nothing is recorded (see the
  next choice). Re-arming later is a first arming and needs the drain check
  (see "Arming a node").
- `cold_restart_affected_machines` handles each affected machine with its
  explicit checkpoint recovery (the cold restart from the checkpoint's disks,
  `explicit_checkpoint_recovery`), or deletes it. This discards the RAM state.
  The explicit recovery starts from `resume_refused`: an aborted resume with
  a refusal observation. While the guard holds, no resume is admitted or
  probed, so the explicit recovery is reachable only after
  `disarm_host_stack_guard` (or after the stack is restored, where the
  checkpoint resumes normally). Which route exists depends on whether the
  change kept the boot the checkpoint was captured on:
  - **Same boot** (a late-loaded microcode revision, or another change of
    the CPU identity without a reboot). The order is: disarm; wait until the
    node has requalified on the new generation by itself (until then the
    resume is refused `409` `no_capacity`, with nothing recorded); `shapebox
    user resume` the machine; wait for `resume_refused`; then `shapebox user
    checkpoint-abort` and `checkpoint-cold-recover`. The CP admits that
    resume only for its refusal probe. The attempt still names the
    checkpoint's source generation, so its launch authorization fails the
    generation check and the RAM state is never restored. The node agent then asks for the
    refusal probe, and the helper records `resume_refused` with the changed
    CPU fingerprint. Cold recovery then boots the retained disks on the new
    generation. The CP admits this probe-only resume only when the node's
    current accepted qualification has the checkpoint's host boot, host
    identity and architecture, a different CPU identity, and otherwise meets
    every launch condition. Otherwise it refuses `409` `no_capacity` and
    records nothing. An idle wake never takes this route, and neither does
    a retry of a retired attempt (`resume_retryable`); both keep the
    refusal.
  - **After a reboot** (every kernel change; a firmware microcode update).
    The boot binding strands the checkpoint. Its resume is refused `409`
    `no_capacity` and nothing is recorded. No cold restart keeps its disks:
    the helper's refusal probe and abort prove the source runtime's exit
    only on the checkpoint's boot. The routes are deletion
    (`shapebox user checkpoint-delete`) or the reboot retirement and typed
    collection ([CKP-06](../checkpoint-reboot-retirement.md)), and both
    discard the disks. Once the node has requalified on the new boot, the
    maintenance plan offers such a machine `delete` alone.

  Deleting a `suspended` machine needs no disarm. Admission rechecks every
  precondition. A machine whose resume was already admitted (`resuming`,
  plan choice `wait`) gets no launch authority and no refusal probe while
  the guard holds. After a disarm on the same boot, it continues as an
  ordinary admitted resume: if the generation changed, its authorization is
  refused and its refusal probe records `resume_refused`.
- `requalify_host_stack` applies once the node is drained and
  `upgrade.allowed` is `true`. Run `shapebox node host-stack-sanction` to accept
  the new stack, as in step 5 above. It is refused while a RAM checkpoint
  remains.

No new destructive operation is introduced. The recovery choices are the
existing typed operations, with their own safety rules. The only change to
admission after a disarm is the probe-only resume above, which can record
`resume_refused` but never launches. Re-qualification only
writes the baseline, and only after the installer's own drain check. A
disarm only removes it and returns the node to the behaviour it had before
the guard was armed.
