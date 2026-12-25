# Checkpoint fault gates on an installed host (LW5, LW8)

Status: **NOT DRILLED.** Reviewed source and plan only. No step here has run
on an installed host, and this page credits no register row. It is the
"one procedure for these four fault gates under the default unit policy" that
the [lab evidence plan](../lab-evidence-plan.md) lists as missing for **LW5**.
It also covers the disk half of **LW8** (the release-N 100-cycle run) and the
installed remainders of CKP-03 and CKP-04. The network half of LW8 keeps the
[network checkpoint witness controller](network-checkpoint-witness-controller.md#separate-100-cycle-acceptance)
runbook. Power loss and real reboots are LW13 and are out of scope here.

## Source matrices this page draws from

The installed gates pick their boundaries from the source-level matrices. They
do not repeat them.

| Matrix | What it proved at source | What it left for the lab |
| --- | --- | --- |
| PR #331 process-death matrix at checkpoint-store boundaries; PR #439 fsync-error injection and power-loss model; the ownership-transfer journal matrices (`docs/reports/hostruntime-transfer-journal-faults-2026-11-19.md:5`) | replays never report success on a record a power cut could remove (D1–D6) | "Helper and VMM boundaries under load, and real power cuts, remain lab items" (`docs/reports/hostruntime-transfer-journal-faults-2026-11-19.md:198`) |
| M5 resume-ACK recovery (lost ACK plus node crash) | one boundary, on the lab01 smoke installation | helper interruption at capture, exit, claim, load and readiness; active disk-I/O crash consistency (`docs/reports/m5-checkpoint-resume-ack-recovery-2026-11-15.md:27`) |
| M5 contained cold-launch recovery | recovery with **lab-only** `KillMode=process` and `DelegateSubgroup=supervisor` overrides (`docs/checkpoint-cold-contained-recovery.md:31`) | the same fault under the default unit (CKP-32) |
| M5 prelaunch refusal | refusal and retained holds; the stale-grant race only at source (`docs/reports/m5-prelaunch-refusal-2026-11-15.md:19`) | a live stale-grant injection (CKP-35) |
| M5 warm file cleanup | partial upload across suspend and resume, exact release | lost-response injection and live helper-busy (`docs/reports/m5-warm-file-cleanup-2026-11-15.md:23`) (CKP-36) |

## Rows

| Row | Window | Gates | Closes when |
| --- | --- | --- | --- |
| CKP-32 | LW5 | K1 | K1 passes under the default helper unit, with no drop-in present |
| CKP-35 | LW5 | K2 | K2 passes |
| CKP-36 | LW5 | K3, K4 | both pass |
| CKP-33 part (helper and ownership interruption; the active-I/O power-loss case is LW13) | LW5 | K5, K6 | both pass |
| CKP-30, CKP-31 | LW8 disk half | D100 | D100 passes with retention and cleanup observed; a failed D100 keeps its machine through the harness's `preserve_on_failure` |
| CKP-34 | LW8 network half | the witness runbook | not this page; needs H-WIT |
| CKP-03 remainder ("lab fault injection under disk/network load") | LW5 | K5, K6 under the I/O writer | part only: the fsync-error target exists ([`lw5-dm-fsync.sh`](../../scripts/lab/lw5_lab02/README.md#lw5-dm-fsyncsh-ckp-03), not run on lab02) but what is placed on it is not decided, and power loss is LW13 |
| CKP-04 remainder (product-path Linux 100 cycles) | LW8 | D100 | part only: the managed network run is CKP-34 |

## Why the earlier tools do not apply as they are

- Every M5 gate above ran through `scripts/lab/service_split_smoke.py`
  (flags `scripts/lab/service_split_smoke.py:388-401`). That tool builds its
  own disposable installation on lab01, not the installed release
  ([fault matrix, why](m3-installed-fault-matrix.md#why-a-separate-installed-matrix-is-needed)).
- The contained-recovery fault writes the override drop-in itself
  (`scripts/lab/cold_contained_fault.py:38`), so it cannot test the default
  policy. Under the default unit (`internal/serviceinstall/units.go:65-86`:
  `Restart=on-failure`, `RestartSec=10s`, default `KillMode`), the 15 Nov
  maintenance observed what CKP-32 is about. A default automatic restart
  killed the retained Firecracker process and removed its leaf before typed
  recovery, leaving no receipt and unresolved holds
  (`docs/checkpoint-cold-contained-recovery.md:19`).
- A guest exec **job** blocks suspend (`409 exec_job_active`,
  `docs/operator/guest-exec-jobs.md:127-131`). Sustained guest I/O during a
  checkpoint therefore uses a guest-side transient unit started by one plain
  exec, as the I/O reliability fixture does.

## What exists and what is missing

| Need | Status |
| --- | --- |
| Suspend, resume, cold recovery, collect and delete | exist: `shapebox user suspend`, `resume`, `checkpoint-*` (`cmd/shapebox/user.go:68`) |
| Sustained two-disk writer, probe and continuity check | the reviewed texts exist: `WRITER_SCRIPT` (`scripts/lab/checkpoint_io_reliability_fixture.py:20-40`), started in the guest as a transient unit (`scripts/lab/checkpoint_io_reliability_fixture.py:160`), `PROBE_SCRIPT` (`scripts/lab/checkpoint_io_reliability_fixture.py:42-58`), `expected_digest` (`scripts/lab/checkpoint_io_reliability_fixture.py:80`) and `continuity` (`scripts/lab/checkpoint_io_reliability_fixture.py:111`). The adapter exists, not run on any host: [`lw5_io_writer.py`](../../scripts/lab/lw5_lab02/README.md#lw5_io_writerpy-g1) imports these and sends them through `shapebox user exec` for an installed host (pinned). Never hand-copy the texts |
| Node-agent restart with a live VMM | exists: `scripts/lab/m3_lab02_qga/m1-restart-node.sh:10-12` restarts only the node unit when a VMM runs. Re-pin for release N |
| Holds and ownership observation | exist for the M5 install: `scripts/lab/m5_lab02/observe-holds.sh`, `observe-ownership.sh`. Re-pin for release N's paths and database |
| Helper death at a chosen boundary, default unit | exists, not run: [`lw5-helper-kill.sh`](../../scripts/lab/lw5_lab02/README.md#lw5-helper-killsh-k1-k5) (no drop-in; one gdb boundary per run; refuses without gdb on the host); needs CF-H1 |
| Stale still-valid Resume grant after an abort fence | presenter exists, not run: [`lw5-stale-grant.sh`](../../scripts/lab/lw5_lab02/README.md#lw5-stale-grantsh-k2); **MISSING:** the capture of a still-valid pre-fence grant (an owner decision) |
| Helper busy during a file transfer | exists, not run: [`lw5_helper_busy.py`](../../scripts/lab/lw5_lab02/README.md#lw5_helper_busypy-k4) |
| fsync errors on a real disk | target exists, not run on lab02: [`lw5-dm-fsync.sh`](../../scripts/lab/lw5_lab02/README.md#lw5-dm-fsyncsh-ckp-03) (tested on a real kernel in a privileged container only) |
| 100-cycle product-path driver | exists: `soak-harness` with a checkpoint-only mix and `preserve_on_failure` (below), which keeps the first failed machine out of the drain and writes `preserved.json` (`internal/soak/preserve.go:93-111`; [soak runbook](soak.md#preserving-a-failed-machine)) |

## Prerequisites

| Item | Requirement |
| --- | --- |
| Window | LW1 passed; LW2 W1 passed (a workflow defect voids these gates). D100 also needs LW5 passed or its failures understood (the plan's LW8 prerequisite) |
| Install | Release N; the default helper unit exactly as rendered by the installer: `systemctl show agents-cloud-helper.service -p DropInPaths` empty, `KillMode=control-group`. Any drop-in is a stop |
| Disk | at least 40 GiB free on the helper's checkpoint filesystem at the start of D100 |
| Human inputs | **CF-H1:** authorize killing the helper while a VMM runs (K1, K5), knowing the default unit's restart may kill that VMM. Without CF-H1, K1 and K5 do not run. **H-WIT** for CKP-34 only |

## Conventions

As in the [M3 fresh cycle](m3-lab02-fresh-cycle.md#conventions-for-every-phase):
QGA `send`, pinned payloads, `/bin/bash`, the general stop conditions.
Evidence directory `$TOOLS/lw5-checkpoint-gates-$DAY/`, one subdirectory per
gate. Each gate uses a **fresh** fixture machine, and a failed gate's machine
is kept for typed recovery, never deleted ad hoc.

## Gates

### K1 (CKP-32): helper loss during a contained cold launch, default unit

Inject (`lw5-helper-kill.sh` `GATE=k1 BOUNDARY=contained-launch`; needs CF-H1): kill the helper's main process
after the contained execution started and before the durable launched-process
record. That is the same boundary as the M5 acceptance, without the override.

Expected safe behaviour, which is the pass rule:

- no silent cold boot and no second runtime;
- the restarted helper never removes the original leaf or its process
  **without** a typed receipt. If the default restart killed the VMM, the
  attempt stays held (source checkpoint and logical-machine holds retained)
  and the next action is the operator's
  `shapebox user checkpoint-cold-recover-contained`;
- that command either completes with a typed receipt (kill, drain, removal
  times) followed by source collection, or refuses with a typed reason and
  leaves the holds in place.

A run that ends like the 15 Nov observation (leaf gone, no receipt, holds
unresolved) **fails** K1. The finding then goes to the product owner: either
the helper unit's default changes, which is a reviewed install change, or
CKP-32 is re-scoped. This page does not choose.

Evidence: helper `MainPID`, `NRestarts` and `DropInPaths` before and after;
the leaf's cgroup device and inode before; the VMM list; the CLI answer;
`observe-holds.sh` before and after; the receipt, if any.

### K2 (CKP-35): stale still-valid Resume grant after the abort fence

Inject (`lw5-stale-grant.sh`; capturing the grant is **MISSING**): after `checkpoint-abort` fences a suspended
checkpoint, present a Resume grant that was issued before the fence and has
not expired.

Expected: the helper refuses before any claim or launch; the checkpoint's
artifacts and ownership record are unchanged; the CP shows a typed refusal;
the holds stay.

### K3 (CKP-36): lost reply on a partial transfer across suspend

Inject: an upload whose Commit reply is lost (`scripts/lab/file-stream-fault-client`,
which uploads, sends Commit and never reads the reply, with `--origin`,
`--ca-file`, `--state-dir`, `--project`, `--machine`, `--request`, `--input`,
`--name`). After `commit_sent`, independently confirm the committed transfer
as in L2, send the exact line `close\n` on stdin and require
`closed_without_reply` for that transfer and exit 0. EOF alone fails.
Then suspend and resume, and
replay once with `shapebox user file-upload` and the same `--state-dir`,
`--request`, `--input` and `--name`. Read the exact transfer with
`shapebox user file-transfer --transfer-id <ID>`, as in
[fault matrix L2](m3-installed-fault-matrix.md#crash-lost-response-and-unknown).
(`shapebox user file-result` is the `file-put`/`file-get` path and does not apply.)
The genuinely partial upload across suspend (stopped before Commit) has no
installed driver: **MISSING**.

Expected: an exact replay of the committed result, or the transfer's typed
terminal state; stale data tickets denied; staging released exactly once; a
new transfer with the same basename is unaffected.

### K4 (CKP-36): helper busy during a transfer

Inject: `lw5_helper_busy.py` holds the machine's one file-stream slot with its own transfer; send the target transfer after `busy_held` and retry after `busy_released`. Expected: a typed busy refusal, no partial state
adopted, and a retry with the same request succeeds once the helper is free.

### K5 (CKP-33): helper loss at resume boundaries, under the I/O writer

For each boundary (capture, VMM exit, claim, snapshot load, guest readiness),
one fresh machine with the writer running (`lw5_io_writer.py`). Inject:
`lw5-helper-kill.sh` `GATE=k5` with that `BOUNDARY`; needs CF-H1.

Expected: the resume completes exactly once, or the checkpoint stays held
with a typed cause (`checkpoint_resume_failures_recent` and the node journal
cause, as in [checkpoint resume diagnostics](checkpoint-resume-diagnostics.md#the-typed-cause)).
Never a cold boot. After a completed resume, `PROBE_SCRIPT` shows the writer
PID and boot ID unchanged, and both log digests match `expected_digest` for
the acknowledged count.

### K6 (CKP-33): node-agent loss during resume, under the I/O writer

Inject: `shapebox user resume`, then at once `m1-restart-node.sh` (node unit only,
because a VMM runs).

Expected: one resume. The lost acknowledgement is replayed after the node
returns, with no second launch. The writer continuity holds as in K5. This is
the lab01 lost-ACK boundary, now on the installed release.

## D100: release-N 100-cycle disk run (CKP-30, CKP-31, CKP-04 part)

Driver: `soak-harness` on lab02, built and placed as in the
[load test](lab-load-test.md#conventions), with one dedicated tenant and this
configuration change from the soak example:

```json
"duration": "<1.3 × 100 × 20 min ÷ completed cycles in the 20-minute smoke below>",
"workers": 1, "session_workers": 1, "max_machines": 1,
"mix": {"create": 1, "stop_start": 0, "delete": 0, "snapshot": 0, "checkpoint_cycle": 1, "storage_pressure": 1},
"session_argv": ["/bin/sh", "-c", "cat /proc/sys/kernel/random/boot_id"],
"preserve_on_failure": true
```

Build the harness from a revision that has `preserve_on_failure`. An older
build refuses this configuration as an unknown field, so `check-config`
catches a wrong build before the run.

With `max_machines` 1, the one machine is long-lived: once it exists, a
`create` pick does nothing (it has no fallback action,
`internal/soak/runner.go:572-578`), so about a third of the picks are idle,
a third are a checkpoint cycle and a third are `storage_pressure`
(`dd … conv=fsync`, 256 MiB), each followed by the 5 s think time. One cycle
therefore costs far more than one suspend plus one resume. A cycle has no
event of its own: the harness records it as a `suspend` event followed, only
if that succeeded, by a `resume` event on the same machine
(`internal/soak/runner.go:686-697`). A **completed cycle** is such a pair with
both outcomes `success`. Run a 20-minute
smoke with the same config first, check that pattern in its `events.jsonl`,
and set `duration` from its measured cycle rate (formula above). The
session worker adds exec traffic between cycles. That is the long-running
pattern in which CKP-30's retained-request budget ran out.

Pass:

- at least 100 completed cycles (`suspend` then `resume` successes on the
  machine) and **zero** failures of any action in the steady phase (count in
  `events.jsonl`);
- no budget refusal from the CLI, CP or node in any event's error category or
  the journals (CKP-30). An installed observer of the retained-request counts
  against the 1,024 bound is **MISSING**, so the report records the refusals
  only;
- the drain deletes the machine, and `observe-holds.sh` then shows zero open
  holds for it, with the CP checkpoint and resume-copy holds released (CKP-31,
  PR #161 cleanup priority);
- the report's `drain_complete`, `leak_checks` and `holds_*` checks pass,
  `preserved_on_failure` passes, and the output directory has no
  `preserved.json`.

If D100 fails, the machine and its checkpoints must be kept for typed
recovery. Per the plan, a failed run is preserved and ends install A early
(CKP-02). `preserve_on_failure` does that. The first failed action of any
kind ends the steady phase. The harness then sends that machine nothing more:
no resume, stop or delete, in the steady phase or the drain, and also not
after a SIGINT or SIGTERM. Any other harness machine is still drained
([soak runbook](soak.md#preserving-a-failed-machine)). With `max_machines` 1,
the failed machine is the only one, so the drain has nothing to do.

On a failure:

1. Wait for the harness to exit (code 1). Do not send a second signal: that
   aborts without the final record.
2. Read `preserved.json` in the output directory: `drain_finished` must be
   true. `kept[0].machine_id`, `label`, `state`, `last_success` and
   `failure` say which machine stopped where. If `kept` is empty, the failure
   was a `create` the API refused, and nothing was kept.
3. Check that `events.jsonl` has no event for that label after the
   `failure` event, and that `observe-holds.sh` still shows its holds.
4. Hand the machine to typed recovery (CKP-02). Do not delete it through
   `shapebox user delete` until the recovery step has finished with it.
5. The report records the failure, the `preserved.json` contents with the
   label in place of the platform ID, and the hold observation.

The option has so far been exercised only against the harness's in-memory
fakes (`internal/soak/preserve_test.go`), not on an installed host. Run the
20-minute smoke with the same configuration first. Its machine is
throwaway: if the smoke fails, the machine is kept the same way, and its
recovery or removal is decided before D100 starts.

## Stop conditions

The general M3 stop conditions, and:

- any drop-in on `agents-cloud-helper.service` other than one a gate's
  reviewed tool wrote and removed;
- a second VMM for one machine, or a resume that cold-booted (guest boot ID
  changed);
- a hold released without a typed receipt;
- a K-gate's writer probe digest mismatch (record it; it is the finding);
- free space under 10 GiB on the checkpoint filesystem.

### Blocked checkpoint I/O (CKP-24)

Stop the gate if a checkpoint request times out while a read, clone or
sync may still be pending. [Cancellation checks](../reports/checkpoint-exit-proof-2026-12-14.md#late-reads-and-artifact-syncs)
take effect after control returns to the helper. A timeout gives no proof
of process exit, publication or cleanup.

1. Pause new injections and retries. Preserve the affected machine, its
   holds, intent and staging files. Skip teardown for that machine. Do
   not restart the helper, kill the VMM or remove files to clear the wait.
2. Record the operation and checkpoint IDs, command digest, host boot ID,
   last observed stage, deadline and elapsed time. Use available journal
   and control-plane observations. If a probe would wait on the same
   filesystem or lock, record the state as unknown and escalate to the
   storage operator.
3. When I/O resumes, reconcile the original operation with its durable
   receipt, ownership and holds. For an unsettled suspend, use the
   [residue classification](../design/checkpoint-post-pause-recovery.md#2-residue-classes)
   to identify the applicable recovery procedure. If the evidence is
   missing or inconsistent, keep the machine held and escalate. Record
   the final outcome even if the request returned after the deadline.

## Teardown

Stop each writer through exec (`systemctl stop agents-cloud-checkpoint-io` in
the guest), then delete each passed gate's machine through `shapebox user
delete`. Failed gates keep their machines. `observe-settled.sh` and
`observe-holds.sh` show what remains, and the report lists it. Parent
comparison.

## Evidence and report

`docs/reports/lw5-checkpoint-gates-<DAY>.md` and
`docs/reports/lw8-disk-100-cycle-<DAY>.md`, one PR each, against
integration. Per gate: injection time, payload or command hash, the helper and
node unit state, the CLI answers, typed causes, the holds before and after,
writer probe results and the receipts. **MISSING** gates are listed as not
run. D100 adds the harness report, the cycle count, the drain and the hold
observation. Each report says what it does not establish: one nested host, no
power loss, no fsync-error injection, a test signing key.

## Pins of the LW5 tools

Checked by `scripts/lab/test_lw5_lab02_pins.py`: each row equals the SHA-256
of the file in this checkout. A changed file needs review and a new row before
it is sent or run. The tools and their owner questions are described in the
[LW5 tool README](../../scripts/lab/lw5_lab02/README.md).

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw5_lab02/lw5_io_writer.py` (Mac; G1 exec adapter) | `d644de3d59a74c41dae73ceb99f4082cff6172a03bb96ae913b1678e09027702` |
| `scripts/lab/lw5_lab02/lw5-helper-kill.sh` (mutating; lab fault injection; CF-H1) | `d05a56ea096e6c78ef0a8ee8a4b8b12070d6ab8093217a02b5911c468274ceb2` |
| `scripts/lab/lw5_lab02/lw5-stale-grant.sh` (mutating; lab fault injection) | `9a9c88a6dabec87f423c0f82371306a9924a25d582143d3887c0946cf8d3d7e2` |
| `scripts/lab/lw5_lab02/lw5_helper_busy.py` (Mac; lab fault injection) | `b84b06302fef413ab56d039923ad700494560339b88344c3b1a7ec3a9b42afdd` |
| `scripts/lab/lw5_lab02/lw5-dm-fsync.sh` (mutating; lab fault injection) | `4d8e7476ee300a95ddcd3f5dfbe7f8a046c6118630d90425ac94c58b7439c7c4` |
| `scripts/lab/test_lw5_lab02_payloads.py` (tests) | `3d70b965ef5ccbbe022ee203829499f20561de85b2d8be66dc9231f30e4ba54f` |
| `scripts/lab/test_lw5_dm_fsync_kernel.py` (privileged real-kernel test) | `5956678c2e742990207fbfe0911a1d54ef26b921dcf6da4385e2232b7c02a17a` |
