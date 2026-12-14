# Suspend transaction review, 14 December 2026

**M5-01 remains in progress.** The [November audit](m5-exit-gate-audit-2026-11-30.md)
predates the successful disk run and the typed failure, probe and abort
paths. Its remaining power-loss and network-load evidence cannot be
inferred from a successful disk run. [CKP-105](../security/findings-register.md#ckp-105)
covers the former two-second create timeout. Its follow-up concerns what
happens after a pause when the snapshot still exceeds the grant.

## Transaction boundaries

The [manager](../../internal/hostruntime/persistent_checkpoint_manager.go)
serializes suspend, writes the suspend intent and fences ordinary guest
work. The [backend](../../internal/hostruntime/checkpoint_backend_linux.go)
pauses the source and captures the VM and its writable disks. The manager
publishes the local manifest before requesting source exit. It binds the
manifest, runtime identity and exit time to the exit proof and records
ownership before writing a successful suspend receipt. A resumed source
also needs the earlier resume or transition exit recorded.

[CompleteSuspend](../../internal/machines/checkpoint_delivery.go)
validates the receipt against the stored command and current machine
state. It releases compute in the same transaction that records the
suspended state. An earlier publication alone cannot authorize release.
The [abort commit tests](s27-suspend-abort-commit-2026-12-14.md) distinguish
a committed refusal from a lost reply. Failed or ambiguous cases retain
their holds until the corresponding protocol settles them.

## Installed timing recheck

The [second full run](release-n-lw8-disk-2026-12-13.md#terminal-verification)
used release `185d6fd5f0e49f94813b20533da592c8b0037548` and harness
`3e72b3cffd17be98806017b5fdeb8f321805fb88`. This review used only the
[100 consecutive rows](evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv)
of `service-split-42deeea7e95b`. The CSV SHA-256 was
`a7c7ff9b1bc646d5f5864b87e1c870f4f3a2870b9c6d8e352efe4ce2bac57b21`.

Each row recorded 1 GiB of checkpoint memory, a nonempty state file
and zero failed timing events. For every cycle, grant budget minus
helper duration equaled recorded headroom. Times are milliseconds.

| Measurement | Minimum | Lower median | Nearest-rank p95 | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Snapshot create | 303 | 560 | 818 | 859 |
| Helper duration | 10,858 | 13,880 | 15,129 | 15,426 |
| Grant budget | 27,500 | 28,531 | 28,555 | 28,560 |
| Remaining grant | 13,125 | 14,619 | 15,496 | 17,641 |

Cycle 18 had the slowest create. Cycle 97 had the least headroom.
Both stayed within the [proposed timing rule](../design/checkpoint-suspend-grant-timing.md#4-proposed-rule)
for retaining the 30-second grant on this profile. These observations
cannot establish the outcome after a failed pause or a cut snapshot.

## Current source checks

At `c5abbf9f7b65e5d3549eb806e3892a985190de46` on macOS ARM64 with
Go 1.27.3, the first command passed 39 top-level race tests across
the Firecracker client (5), host runtime (18) and helper (16).
The second passed two more, checking the source pin and the default-off
abort setting. No selected native test skipped. Python 3.12.13 passed
nine timing-reader tests. The macOS runs exclude Linux-only tests.

```sh
go test -p 1 -race -v -count=1 \
  -run '^Test(SnapshotCreate|Suspend(Abort|Residue|Recovery|Failure|Receipt|Unsettled)|CheckpointSuspend(Failure|Timing))' \
  ./internal/vmm/firecracker ./internal/hostruntime ./internal/localhelper
go test -p 1 -race -v -count=1 \
  -run '^Test(FirecrackerAPISerializationPin|CheckpointSuspendAbortDefaultOff)$' \
  ./internal/hostruntime ./internal/config
python3.12 -B -W error -m unittest discover -s scripts/lab -p test_managed_checkpoint_suspend_timing.py
```

At `d5202abc6dc1870a55a61b47de7870419c157451` only a terminal
controller test had changed. The coordinator ran the selection below
on macOS ARM64 with Go 1.27.3 and disposable PostgreSQL 16.16. All
24 top-level tests passed without skips in 26.166 seconds. They
include reservation accounting, report replay, refusal holds, concurrent
aborts, stale probes and disposal restrictions. The coordinator stopped
and removed the cluster. Reproduction requires a private test database
configured via `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=1 -tags integration \
  -run '^Test(ManagedCheckpointSuspend.*|CheckpointSuspend(Failure|Recovery|Abort|ResidueDisposal).*)$' \
  ./internal/machines
```

## Remaining proof

1. **S0(a) and S0(b) [passed separately on lab02](firecracker-cut-2026-12-14.md).** Repeat in the S4 window. The [source pin](../../internal/hostruntime/testdata/firecracker-api-serialization.json)
   names Firecracker v1.16.0. The separate [real KVM test](../../internal/hostruntime/firecracker_api_serialization_linux_test.go)
   must observe a cut snapshot, completion before the subsequent Inspect,
   stable output sizes and modification times, and the same running VMM
   identity after both resumes. A skip or an inconclusive cut gives no
   credit. The test launches Firecracker directly, requires a read-only
   ext4 guest root, an uncompressed kernel, 1 GiB guest RAM and scratch
   for two full memory files plus state and logs. Keep all outputs local
   and private. No actual VMM ran in these source checks.
2. **S0(c) and installed S1–S5.** Follow the [owner decisions](../design/checkpoint-post-pause-recovery.md#8-owner-decisions-2026-12-05)
   for a separate approved fault window on a frozen build. Confirm timeout,
   one typed report, the read-only probe, permitted abort, continuity,
   re-suspend and cleanup. The fallback fault build can establish S0 only.
   Keep the [abort option](../../internal/config/config.go) disabled pending
   the required evidence.
3. **S6 and wider gates.** Keep publication-traced and exited-source
   residues held. [Version 1 ownership](checkpoint-rollforward-eligibility-2026-12-13.md)
   cannot reconstruct an exact lost receipt. Independent sustained
   network activity and an explicitly authorized power-loss drill still
   require separate runs.
