# Interrupted checkpoint observations, 14 December 2026

The [disk observer](../../scripts/lab/checkpoint_disk_progress.py) correctly
requires a terminal result for its history check. Neither November hang
produced one. The new [offline diagnostic](../../scripts/lab/checkpoint_interrupted_progress.py)
summarizes saved progress without requiring a terminal record. Its only
successful status is `samples_only`. It changes no qualification or cleanup
decision and cannot establish a root cause.

## LAB-05, peer stop

The [interruption receipt](evidence/m5-managed-checkpoint/vertical/vertical-attempt4-interruption.json)
records a deleted primary, two retired checkpoints and a peer still observed
running despite the requested stop. Libvirt reported running while QGA,
ping and serial access failed. There is no terminal report or verified normal
cleanup. The receipt contains no thread evidence linking it to LAB-06.

The [current fixture](../../scripts/lab/managed_checkpoint_fixture.py) writes
`stop_and_checkpoint_delete` before primary cleanup and keeps that stage
through peer stop and deletion. An earlier sample at that stage cannot
locate the exact outstanding operation. A synthetic replay at 100 cycles
showed that even an inner `complete` observation leaves teardown unconfirmed.
Preserve separate machine-state evidence when available.

## LAB-06, asynchronous page-fault wait

The last two of three [monitor samples](evidence/m5-checkpoint-io-reliability/continuous-observations-excerpt.jsonl)
reported `resume_30` with 29 cycles, 365.434087 seconds apart by wall clock.
This is the interval between samples. Activity between them is unknown.
The later [kernel observation](evidence/m5-checkpoint-io-reliability/continuous-kernel-stall-observation.json)
recorded the workload layer at `suspend_30`, also with 29 cycles. A zombie
CLI leader coexisted with a thread in uninterruptible sleep waiting in
`kvm_async_pf_task_wait_schedule`. The [same-boot maintenance observation](evidence/m5-checkpoint-io-reliability/continuous-pre-maintenance.json)
recorded that wait in both CLI and node-agent tasks. Neither observation
proves which transition completed, why the wait occurred or whether a
kernel setting would prevent recurrence.

## Offline use

Keep successful live progress JSON lines for one run and boot in a separate
file. Exclude terminal rows. Preserve the originals for the
[normal history check](../runbooks/release-n-linux-100-cycle.md#e2-progress-observation-read-only).
From the repository root, an operator can summarize these samples and
replay the archived monitor excerpt with the commands below.

```sh
python3 -IB scripts/lab/checkpoint_interrupted_progress.py < progress.jsonl
python3 -IB scripts/lab/checkpoint_interrupted_progress.py --legacy-monitor \
  < docs/reports/evidence/m5-checkpoint-io-reliability/continuous-observations-excerpt.jsonl
python3 -IB scripts/lab/test_checkpoint_interrupted_progress.py
python3 -IB scripts/lab/test_checkpoint_disk_progress.py
```

The current format uses monotonic timestamps. The diagnostic reports the
largest gap and the span of trailing observations with matching stage,
writer count and verified count. A new writer sample can advance during
the same resume stage. The legacy option covers the November suspend and
resume excerpt only. It has no boot binding or writer counts. Neither
format measures elapsed time after the last observation.

Five [interruption checks](../../scripts/lab/test_checkpoint_interrupted_progress.py)
and ten existing observer checks passed with Python 3.11. The existing
suite uses `unittest.TestCase.enterContext`, absent in Python 3.9. No live
host was queried or fault injected. Both findings remain open.
