# The 30 s suspend grant against snapshot-create time (decision note, C5)

Status: **Proposed. The owner decides (§5).** This note goes with the C5 change, which records
snapshot-create timing. That change logs one helper-local journal event per suspend, and the
managed-checkpoint harness reads it once per cycle. This note changes no grant, bound, wire format or
migration.

Base: `codex/network-retention-integration` at `65500b6f`. Sources:
- [M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md), §1 ("CKP-105 bears on I5") and C5;
- [CKP-105](../security/findings-register.md#ckp-105);
- [post-Pause recovery design](checkpoint-post-pause-recovery.md) (#791).

## 1. What bounds a suspend today

- **The grant.** The CP signs the suspend grant for 30 s from its own clock when the node asks for
  it (`internal/machines/checkpoint_delivery.go:182`). That is also the most any checkpoint grant may
  last (`executiongrant.CheckpointMaxLifetime`, `internal/executiongrant/checkpoint.go:106`). The node
  refuses a longer grant (`internal/nodeclient/checkpoint.go:957`), and so does the signer
  (`SignCheckpoint`). The helper runs the whole suspend under a context whose deadline is the grant
  expiry (`internal/localhelper/runtime_checkpoint.go`, case `"suspend"`).
- **The snapshot create.** Since #784, `PUT /snapshot/create` has its own bound,
  `SnapshotCreateTimeout` (60 s, `internal/vmm/firecracker/client.go:55`). Before #784 it shared the
  2 s per-call bound of every persistent session (`internal/hostruntime/persistent_linux.go:324`,
  in place since `44513466`, 7 November). The caller's context still applies, so the 30 s grant is
  the bound that binds.
- **Everything else in the grant.** The same 30 s also covers:
  - the network and queue delay between grant issue and the helper call;
  - fleet admission and the manager lock;
  - admission (journal reads, compatibility, network equality);
  - capture preparation (guest clock readiness, network state);
  - Pause and the paused check;
  - the capture copy (disk reflinks, then a full copy and hash of the memory file);
  - publication (`store.Publish`), the source exit proof and the receipt.

A suspend that runs out of grant **after Pause** is the CKP-105 class. The guest stays paused, the
intent is retained, and until #791 lands there is no typed recovery.

## 2. What is measured today

| Source | Snapshot create | What it says about the 30 s grant |
| --- | --- | --- |
| M0 raw cycles `cycles-3757170da2f6` (1 vCPU / 256 MiB, idle, [report](../reports/m0-baseline-and-compatibility-2026-11-17.md) "Checkpoint create") | p50 0.189 s, max 0.235 s (n = 100). Later single runs: 0.212 s and 0.436 s | Idle, small guest, no product path. Far under any bound |
| Product runs 7–26 November (I/O reliability 29, 77 and 100 writer cycles; managed, dead-resume, cold and integrity fixtures) | **Under 2 s in every completed suspend.** The 2 s per-call bound applied to the create, and every completed cycle passed it. No exact value was recorded | Each of those suspends finished its create in under 2 s, including under the reviewed disk writer. It does not show how close to 2 s they came |
| W3″ on lab02, 27 November (release A3, 512 MiB guest; [report](../reports/m5-lab02-w3pp-2026-11-27.md), observation table) | **Over 2 s.** The full 512 MiB memory file and the state file were in the jail, but the client had cut the call | One installed create took longer than 2 s. Its duration is unknown |
| Harness `timing_seconds.suspend` in the 15 November I/O diagnostic (`docs/reports/evidence/m5-checkpoint-io-reliability/diagnostic-result.json`) | Not measured: 30.7–39.9 s from admission to the CP state `suspended` | This includes CP dispatch, node polling and receipt delivery, so it **cannot** be compared with the grant. It is above 30 s only because the grant starts when the node fetches it, not at admission |

**Conclusion.** No measurement yet shows how long a snapshot create takes under sustained I/O, or
how much of the 30 s grant the other stages use. The evidence is consistent with headroom of 15× or
more in most runs. W3″ shows that a single installed create can exceed 2 s. Nothing shows whether it
can come near 30 s.

## 3. What C5 adds

- **Helper.** One `checkpoint_suspend_timing` v1 journal line per suspend that reached the manager.
  It carries the IDs of the validated command, then:
  - `outcome` (`completed`, `replayed` or `failed`);
  - the stage it ended in;
  - `grant_budget_ms`, the grant time left when the helper began;
  - `total_ms`;
  - `stages_ms`, with one integer per stage entered.

  The stages are `dispatch`, `lock_wait`, `admission`, `capture_prepare`, `pause`, `snapshot_create`,
  `capture_copy`, `publish`, `source_exit` and `receipt`. They sum to the total. A failed suspend ends
  in the stage that failed, with the time it spent there, so a cut snapshot create shows up as
  `stage: snapshot_create` with its duration. The event is diagnostic only. It is not sent to the
  node or the CP, it is not persisted, and it authorizes nothing (`logCheckpointSuspendTiming`,
  `internal/localhelper/checkpoint_resume_diagnostic.go`; `SuspendTiming`,
  `internal/hostruntime/checkpoint_suspend_timing.go`).
- **Harness.** Each I5 cycle (`collect_historical`) gets a `suspend_timing` record from one read-only
  journal read (`helper_suspend_timing`, `scripts/lab/managed_checkpoint_fixture.py`). The run gets a
  `suspend_timing_summary` with:
  - min, median and max `snapshot_create_ms`;
  - `max_total_ms`;
  - `min_grant_headroom_ms`, the smallest `grant_budget_ms - total_ms`.

  If the event is missing or the journal cannot be read, the cycle records `available: false` with a
  reason. The cycle does not fail: timing is evidence, not a pass condition.
- **Compatibility.** No wire, on-disk or migration change. A CP or node of any version sees the same
  bytes. A helper without the event produces `available: false, reason: no_event`.

## 4. Proposed rule

Use the first I5 run that carries timing. That is the LW8 disk half on release N if C5 is in release
N (C9), and otherwise the next release.

| Observation over all cycles | Proposed action |
| --- | --- |
| max `snapshot_create_ms` ≤ 10 000 **and** `min_grant_headroom_ms` ≥ 10 000 | Keep 30 s. Record the numbers in the I5 report |
| max `snapshot_create_ms` > 10 000, **or** `min_grant_headroom_ms` < 10 000 | Before the next 100-cycle attempt, either land #791 S1–S3, so that running out of grant after Pause becomes typed and recoverable, or raise the suspend grant (below). Do not rerun on the same release and hope |
| any cycle `failed` in `snapshot_create`, `capture_copy` or `publish` | That is the CKP-105 stop (S3 in the M5 runbook): abandon teardown. The timing line gives the stage and its duration for the report |

**Raising the grant is a three-part change, ordered node first.**
1. Add a separate maximum for `linux_checkpoint_suspend` in `executiongrant` (for example 60 s, to
   match `SnapshotCreateTimeout`). Do not raise `CheckpointMaxLifetime`, which every other
   checkpoint scope shares.
2. Make the node's binding check (`internal/nodeclient/checkpoint.go:957`) use the per-scope maximum.
3. Then change the CP's signing call (`checkpoint_delivery.go:182`).

Under version skew this fails closed. A raised CP with an older node has its grant refused before
the helper is called, so no Pause happens. The suspend stays `suspending` with no host effect, and
an older CP with a newer node behaves as today. A longer grant also keeps a suspend authority valid
for longer. A stale-grant review (CKP-35, K2) would need to cover the new value.

## 5. Questions for the owner

1. **Threshold.** Are 10 s of snapshot create and 10 s of grant headroom the right trigger, or should
   the trigger be a fraction of the grant (for example ⅓)?
2. **Order.** If the trigger fires, is #791 S1–S3 (a typed failure after Pause) the preferred fix,
   or a longer suspend grant first? #791 changes the consequence of a timeout. A longer grant only
   makes a timeout less likely.
3. **Evidence.** Does an I5 report without timing on some cycles (`available: false`) still count,
   or must every cycle carry timing for the 100-cycle credit?
