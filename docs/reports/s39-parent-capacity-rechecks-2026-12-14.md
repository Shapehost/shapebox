# S39 parent capacity rechecks, 14 December 2026

[LAB-07](../security/findings-register.md#lab-07) remains open. A new
[parent-local library](../../scripts/lab/m5_parent_capacity/recheck.py)
can stop a serialized queue when a fresh check fails. This work used
synthetic inputs only. No installed launcher or lab resource changed.

## Contract for a future coordinator

After separately checking authorization, host identity, tool pins, job
budget and cleanup time, the coordinator can create one `CapacityWindow`
for the queue. Supply the reviewed CI UUID, a positive memory floor in
bytes, an absolute UTC cutoff in Unix seconds and a maximum check gap of
1–300 seconds. The 300-second limit and 48-hour maximum time to cutoff
are implementation caps. Use shorter bounds as required by the job.
The [fresh M0 admission](fresh-m0-lab-02-2026-11-16.md) used 32 GiB of
available parent memory for its particular 16 GiB VM. That number is
only a fixture value here.

Pass bounded callbacks to `run_units`. It checks before each callback,
passes it the sample and checks again at settlement. Each callback must
raise on failure. Long operations need internal `check()` calls early
enough to finish the next observation within the gap. A missed or stale
reading, expiry by either UTC or monotonic time, unavailable observer,
failed check or callback exception stops further admissions on that
window. Preserve evidence and reconcile the job separately. There is no
background monitor, termination of active work, retry or automatic cleanup.
Changes between samples can go unseen.

The library requires exactly the two known lab guests and the reviewed
CI guest. Lab01 must be off with autostart disabled. Lab02 and CI must be
running. It compares guest state, runtime IDs and autostart before and
after the [M5 observer](../../scripts/lab/m5_parent_capacity/observe.py),
and checks for changed writable disk identities between samples. Only a
single fully allocated regular raw CI disk on an observed filesystem is
supported. Confirm the real layout before considering deployment.

Every sample requires a positive M5 verdict, at least 100 GiB available
and 30 GiB after remaining lab disk growth on each observed filesystem,
and the supplied memory floor. The [LW8 exception](release-n-lw8-disk-2026-12-13.md#capacity-during-the-linux-window)
was limited to that Linux window through 15 December 2026 at 16:36 UTC,
including cleanup. This library counts lab01 growth and would refuse the
recorded unreadable block-error result. It grants no exception.

## One-shot coordination and cleanup handoff

The [short-job coordinator](../../scripts/lab/m5_parent_capacity/coordinator.py)
uses a fresh window and a fixed sequence of named synchronous units. The
historical [disk](../../scripts/lab/checkpoint_disk_cycle_launcher.py) and
[network](../../scripts/lab/checkpoint_network_two_cycle_launcher.py)
launchers each own a pinned attempt. Wrapping a whole sustained launch as
one short callback would leave the interior cycles unchecked. Both launchers
remain unchanged.

The caller supplies a trusted, private evidence directory, exclusive job lock,
approved callbacks, cleanup reserve and a permission check. The check must
explicitly approve each unit before observation and again before dispatch.
Settlement observation needs its own permission. Each admission budgets a
full sampling interval, the declared unit duration and cleanup. After
sampling, the remaining interval must still accommodate the unit. Callbacks
must enforce their own wall-time limits and acknowledge success with
`True`. The wrapper detects an overrun when control returns. A hung callback
or observer can consume the reserve, so independent supervision remains
necessary.

The exclusive journal records the plan, then flushes and syncs each intent
with its measured headroom before invoking the callback. A completion record
acknowledges the callback. A successful final check adds a settlement record.
On normal return or a catchable interruption, the wrapper attempts a cleanup
handoff naming completed units and any uncertain unit. The coordinator must
reconcile these against independent job receipts and follow the authorized
cleanup procedure. A missing handoff, truncated journal or unmatched intent
also requires reconciliation. Never replay a unit from the journal or infer
cleanup from settlement. An existing journal blocks reuse of that path.

## Local verification

All 14 [capacity tests](../../scripts/lab/test_parent_capacity_recheck.py)
and 13 [queue tests](../../scripts/lab/test_parent_capacity_coordinator.py) passed
on macOS ARM64 with Python 3.9.6 and in an offline Linux ARM64 container
with Python 3.12. The suite uses fake commands, temporary sparse files,
synthetic memory and controlled clock readings. It exercises declining
capacity, failed settlement, guest changes, disk replacement at the same
path, block errors, missed checks, expiry and refusal after recovery.
Lowering the fake parent's available space after the first callback made
the unchanged observer reject the second unit. Interrupting the second
callback marked it uncertain and skipped the third. A child process
exiting immediately inside its second callback left the synced intent
and no handoff. Reopening its journal for another queue failed before
sampling. A failed completion write also left the unit uncertain.

```sh
python3 -B -m unittest discover -s scripts/lab -p 'test_parent_capacity_*.py' -v
```

Installed acceptance still requires a reviewed coordinator integration,
evidence of repeated successful measurements during an authorized run
and confirmation that a failed measurement prevents the next unit.

## Fixed read-only pressure measurement

The [measurement command](../../scripts/lab/parent_pressure.py) runs two
short jobs through the coordinator. It reads Linux pressure stall information
from `/proc/pressure/memory` and `/proc/pressure/io`, with a fresh M5
observation before each read and a third at settlement. The two samples are
sequential. The output includes the `some` and `full` 10-, 60- and 300-second
averages in basis points and cumulative stall times in microseconds. There
is no pressure threshold or automatic action. These are host observations
that include other workloads. The command accepts no shell or guest command.

The default mode prints the fixed plan and the four local source digests.
It reads no host metrics and creates no evidence directory.

```sh
python3 -I -B scripts/lab/parent_pressure.py
```

### Execution contract for independent review

A future run requires explicit authorization to observe the parent and to
store a one-shot journal in an approved evidence directory. If the parent
cannot accept an evidence write, keep the command in plan mode. No directory
is provisioned here. Hold the exclusive lab allocation, verify the trusted
interpreter, deployed sources and system tools separately, and arrange
independent supervision. The source checks detect drift after deployment.
They cannot authenticate the interpreter or code already loaded.

The Linux-only execution interface requires isolated Python with bytecode
writes disabled, then the explicit `--approved-measurement` argument, the
absolute private directory and an independently supplied SHA-256 pin for
its existing `approval.json`. The directory must be owned by the caller
and mode 0700. The regular, single-link approval file must be mode 0600,
ASCII JSON ending in a newline and at most 4,096 bytes. No fields are
optional.

| Fields | Reviewed value |
| --- | --- |
| `scope`, `directory` | `s39-parent-pressure-v1` and the exact canonical directory path |
| `sources` | Independently verified digest map for the four files listed in plan mode |
| `machine_id`, `boot_id`, `ci_uuid` | Expected parent machine ID, current boot UUID and CI domain UUID |
| `not_before`, `expires_at` | Authorized UTC Unix seconds including cleanup, no longer than 48 hours |
| `memory_floor_bytes`, `max_gap_seconds`, `cleanup_seconds` | Positive integer floor, gap greater than the two-second unit budget and no more than 300 seconds, and positive cleanup reserve |

The local directory lock only serializes that request. Each authorization
rechecks the approval pin, source hashes, time, machine and boot. The only
new file is the coordinator's exclusive `queue.jsonl` in the approved
directory. Retain the journal for cleanup review. A failed measurement
or failed settlement withholds the pressure result. A successful result
contains the request digest and fixed numeric readings. The operator must
keep the evidence private and check both the exit status and the journal.
A window reservation or plan digest alone confers no authority.

### Measurement verification

The 10 [command tests](../../scripts/lab/test_parent_pressure.py) and the
27 prior tests passed together on macOS ARM64 with Python 3.9.6 and in the
offline Linux ARM64 Python 3.12 container. The end-to-end fixture executed
the M5 program using fake tools and supplied synthetic host identity,
memory and pressure files. Tests covered refusal on a locked or reused
request, expired or changed scope, changed source, withdrawn approval,
invalid pressure data, declining capacity and unsuccessful settlement.
No live measurement or deployment occurred. LAB-07 remains open.

```sh
python3 -B -m unittest discover -s scripts/lab -p 'test_parent_*.py' -v
```

## Revocation and cleanup timing

At `c470d0ddd` the queue checks permission again after syncing each intent,
after observing final capacity and after persisting the handoff. The final
result also requires a fresh sample and the full cleanup reserve after
the journal closes. A journal can therefore contain both settlement and
handoff even when the command refuses to return a result. Require the
successful return as well as independent evidence before relying on it.

Three regressions failed before the change. Approval could disappear
during intent sync and the callback still ran. Withdrawal during the final
observation still yielded settlement. A slow handoff could consume the
cleanup reserve and still return success. The expanded final-sync test
also covers withdrawn permission and a stale observation. All 40 tests
passed on macOS and Linux ARM64, including 16 coordinator tests. Linux
used Python 3.12 without network access or capabilities. The first
container extraction tried to restore host ownership and failed before
testing. Repeating with `tar --no-same-owner` allowed the private fixture
to run. No host allocation or approval was exercised. The source change
requires a new reviewed plan digest before any use.

## Suspended parent and interrupted journal

At `21e3704dc` the [capacity window](../../scripts/lab/m5_parent_capacity/recheck.py)
uses `CLOCK_BOOTTIME` when Python exposes it. On Linux this clock includes
time spent suspended. Freshness, unit duration, expiry and cleanup checks
now use the same elapsed clock. UTC expiry still applies independently.
Other environments fall back to `time.monotonic()`, which may pause
during sleep. Check clock support on the intended parent before relying
on suspend accounting.

Six [fixture cases](../../scripts/lab/test_parent_capacity_coordinator.py)
failed before the change. A synthetic 61-second sleep during intent sync
left the ordinary monotonic clock unchanged. The callback ran despite
the 60-second gap limit. It now stays undispatched. An interruption
during the first directory sync could also leave a new empty journal
and permit a second attempt on that window under a different name.
The original window now remains stopped.

The [queue](../../scripts/lab/m5_parent_capacity/coordinator.py) checks
the journal's file identity, ownership, private mode, link count and
length around writes, before dispatch and before returning success.
Moving the file and substituting an older attempt after intent,
completion or handoff stopped the queue without changing the substitute.
An interrupted callback that moved the file left the synced intent as
the last record. Truncation, an additional hard link or changed mode
before dispatch also prevented the callback.

Keep all attempts and reconcile missing handoffs independently. These
checks assume trusted storage and exclusive scheduling. At `21e3704dc`
they could miss an equal-length rewrite of the same file. The next
section covers the additional check. A new review of the pressure command's source pins
is required before use. No new permission, host observation, deployment
or cleanup is implied.

From a clean archive, all 45 parent tests passed on macOS ARM64 with
Python 3.9.6 and in a Linux ARM64 container with Python 3.12.16,
networking disabled and all capabilities dropped.

```sh
python3 -B -W error -m unittest discover -s scripts/lab -p 'test_parent_*.py'
```

## Same-size journal rewrites

Three synthetic cases on `866902c00` changed a unit name in the plan
without changing file length or identity. Rewriting it after intent,
completion or cleanup handoff let the queue return success in all three
cases. The [coordinator](../../scripts/lab/m5_parent_capacity/coordinator.py)
now stops at the first observed mismatch. In the first case no callback
ran. In the second only the first callback ran. In the third both callbacks
had already run, but the queue refused to return a result.

The queue tracks the SHA-256 of the ASCII records it synced and checks
the whole attempt at each journal check, including after final permission
review. It reads through a duplicate of the original descriptor in blocks
of at most 64 KiB, up to the coordinator's own byte count. A read error,
early end or mismatched content stops further appends and prevents success.
Repeated scans cost more as the journal grows. Keep these queues short
and include verification time in the cleanup budget.

All 56 parent tests passed from a clean export on macOS ARM64 with
Python 3.9.6 using the discovery command above. The 25 coordinator tests
include short reads, a transient read failure before handoff and a rewrite
during final permission review. No lab host was contacted.

The digest lives only in the active process. It cannot detect a change
reversed between checks, authenticate a saved journal or establish cleanup.
Exclusive scheduling, trusted storage and independent reconciliation
remain necessary. Review the changed source pins before any deployment.
LAB-07 still needs installed verification.

## Linux journal verification

All 56 parent tests passed at `9a5910ef0` on Linux ARM64 with Python
3.12.16 and Docker 29.2.1 in Colima. The first export included only
`scripts/lab`, so three parent drift tests lacked archived JSON files.
The repeat included those fixtures. Neither run contacted the lab.
The container used a cached image, a read-only root filesystem and
temporary memory storage without network access, capabilities or host
directory mounts.

A separate synthetic queue completed 220 callbacks in each of two runs.
Both journals had 443 records. The unchanged 105,201-byte journal
returned success. In the 105,195-byte journal, changing one byte beyond
offset 65,536 in the final handoff during the last authorization check
produced `journal_changed`. Both sizes can vary with timestamp rendering.
This exercises the second block of the actual queue scan.

To repeat with the cached image, run in Bash from the repository root.

```bash
set -euo pipefail
git archive 9a5910ef0 scripts/lab 'docs/reports/evidence/*/parent-*.json' | docker --context colima run --pull=never --rm -i \
  --network none --read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=128m \
  --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --cpus=1 --pids-limit=64 \
  python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 \
  sh -ec 'cd /tmp; tar --no-same-owner -xf -; uname -sm; python3 -V
python3 -B -W error -m unittest discover -s scripts/lab -p "test_parent_*.py"
cd scripts/lab; python3 -B -W error -c "$1"' check 'from pathlib import Path
import tempfile
from unittest.mock import patch
from m5_parent_capacity import coordinator as c, recheck
from test_parent_capacity_recheck import SAMPLE, window
from test_parent_capacity_coordinator import records

with tempfile.TemporaryDirectory() as tmp, patch.object(recheck, "read_sample", return_value=SAMPLE):
    for mutate in (False, True):
        journal = Path(tmp) / str(mutate)
        names = [f"u{i:03d}" + "x"*58 for i in range(220)]
        done = []
        units = [c.Unit(name, 1, lambda _, n=name: done.append(n) or True) for name in names]
        def approve(unit):
            if unit is None and records(journal)[-1]["event"] == "cleanup_handoff":
                with journal.open("r+b") as out:
                    pos = out.read().rindex(names[-1].encode())
                    assert pos > 65536
                    if mutate:
                        out.seek(pos)
                        out.write(b"v")
            return True
        try:
            assert c.run_queue(window(), units, authorize=approve, cleanup_seconds=60, journal=journal) == SAMPLE
            assert not mutate
        except recheck.StopWork as error:
            assert mutate and str(error) == "journal_changed"
        rows = records(journal)
        assert done == names and len(rows) == 443
        assert rows[-1]["completed"][-1][0] == ("v" if mutate else "u")
        print("mutated", mutate, "bytes", journal.stat().st_size, "lines", len(rows), "PASS")'
```
