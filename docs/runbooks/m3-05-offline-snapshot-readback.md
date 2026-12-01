# M3-05 installed offline snapshot and fork readback

Status: **NOT DRILLED.** This page and its driver fill the M3-05 gap named in
the M3 exit-gate audit (PR #832, item (a)3). The audit found that no lab window
covers an installed offline snapshot, and that "visible
consistency/durability" has no concrete acceptance test. The driver has run
only against a fake `vmctl`. Nothing here has run on lab02. The definition
below is **Proposed** and waits for the owner.

## Proposed definition: visible consistency/durability (M3-05)

> **Proposed, for the owner (not accepted).** For one machine of an installed
> release, stopped through the ordinary user stop:
>
> 1. **Visible.** Every write to the machine's root or data filesystem that
>    had completed by the time the stop was requested is part of the stopped
>    disks. "Completed" means the write call returned to the guest process,
>    with or without an explicit fsync. The stop's unforced
>    `guest_shutdown_observed` proof, which covers both filesystems, is what
>    makes this hold.
> 2. **Consistent.** An offline snapshot of that stopped machine (manifest
>    `consistency: offline`) captures root and data together, from the one
>    stop, byte for byte. Every fork restored from it starts with exactly
>    those bytes.
> 3. **Durable.** The snapshot is `durability: local_ready`. Its bytes
>    survive on the node that took it, independently of the source machine.
>    Neither the snapshot nor the fork changes or restarts the source.
>
> It does **not** claim any of these:
>
> - consistency of a running machine (no online snapshot exists);
> - application-level consistency for data a process still held in memory;
> - durability beyond the local node (remote publication is M4);
> - survival of a host power loss or a forced stop.

The check that proves it on an installed host is the readback below. It
writes known content on both disks: a file that is fsynced, and a file
written last with no fsync. It then stops the machine cleanly, snapshots it
and forks it. Every hash and the marker must read back equal from the fork,
the fork must boot as a new guest, and the source must stay stopped.

## Why the clean stop is proven without host access

The control plane admits a snapshot only for a machine whose desired and
observed state are both `stopped` (`internal/machines/snapshot.go:207`). Its
stop receipt must also carry an unforced `guest_shutdown_observed` proof that
covers the root and data filesystems (`internal/machines/snapshot.go:147`,
via `snapshotStopped` at `:217`). A snapshot that reaches `ready` is
therefore the clean-shutdown proof, and the driver records it as such. A
forced or unproven stop makes `snapshot-create` fail. The driver then stops
with `step_FAILED` at stage `snapshot`.

## Driver

`scripts/lab/m3_05_snapshot_readback.py` (Mac, Python 3.9, standard library)
uses only `vmctl user …` through the tunnel, as the operator account of the
target project. It never runs SQL, controls a service or touches a host. Its
steps are:

1. **Write.** One guest exec writes `marker`, then `durable.bin` (4 MiB,
   fsynced), then `visible.bin` (1 MiB, written last, no fsync). It writes
   them in `/data/m305-<RUN>` on the data disk and in
   `/var/lib/agents-cloud-m305/<RUN>` on the root disk, and refuses if either
   directory exists. The guest's SHA-256 of each file is the expected value.
   The marker holds a random nonce that only the driver knows.
2. **Stop.** `vmctl user stop`, then the driver waits for observed
   `stopped`.
3. **Snapshot.** `vmctl user snapshot-create`, then the driver waits for
   `ready`. The manifest must be `offline` / `local_ready` and must name the
   source machine.
4. **Fork.** `vmctl user snapshot-restore` admits a new machine
   (`internal/machines/snapshot_restore.go:17`). The driver waits until it
   runs.
5. **Read back.** One exec on the fork prints every hash, both markers and
   the fork's boot ID.
6. **Record.** `receipt.json` holds every expected and fork hash with
   `equal`, the snapshot and manifest digests, the stop operation, the fork
   ID, the two guest boot IDs and the source's state afterwards.

The driver refuses (exit 2) unless all of these hold:

- the confirmation is exactly `--lab-confirm=m305:<machine>:<run>`;
- the run (`lw2-…`) and boot IDs have their forms;
- `vmctl` has the pinned SHA-256;
- the CA, the state directory and `session.json` are protected;
- the work directory is a new, empty `0700` directory;
- the source machine runs.

Every mutating step uses one request name derived from the run, so a rerun of
a step is an exact replay and never a second operation. It cleans nothing up.
The exit codes are:

- 0: `readback_equal`;
- 3: `readback_DIFFERS`, where the comparison names each path;
- 4: `step_FAILED`, with the stage recorded.

### Procedure (inside LW2, after W1)

Use a fresh fixture machine created from the qualified template. It must be
running, with nothing else on it.

```bash
mkdir -m 700 "$E/m305"
/usr/bin/python3 -I "$K/scripts/lab/m3_05_snapshot_readback.py" \
  --origin=https://127.0.0.1:18443 --ca-file="$P/server-ca.pem" --state-dir="$P/state-operator" \
  --vmctl="$T/vmctl" --vmctl-sha256=<release N vmctl SHA-256> --project=<target project> --machine=<fixture> \
  --run=$RUN --boot-id=$BOOT --lab-confirm=m305:<fixture>:$RUN --work="$E/m305"
```

**Pass.** All of these must hold:

- exit 0 with `readback_equal`;
- every one of the eight comparisons is `equal`;
- `fork_boot_differs` is true;
- `source_after.observed_state` is `stopped`;
- the manifest reads `offline` / `local_ready`.

`readback_DIFFERS` is an M3-05 finding: stop and report, and do not rerun.

**Teardown.** Delete the fork and the source with `vmctl user delete`, and
the snapshot with `vmctl user snapshot-delete`, each with a new request name.
Wait for `deleted`, then run `observe-settled.sh`.

## Pins

Checked by `scripts/lab/test_m3_fault_psvn_pins.py`, with the same `AWAITING`
rule as the [P1/S1/V1/N1 pins](m3-fault-drivers-p1-s1-v1-n1.md#pins).

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_05_snapshot_readback.py` (M3-05) | `<pinned at merge>` |
| `scripts/lab/test_m3_05_snapshot_readback.py` (tests) | `<pinned at merge>` |

## What this page does not establish

- One machine, one node, a nested VM and the lab signing key.
- Not a power-loss or forced-stop durability claim.
- Not the 13 November local paired run: that was old source on a disposable
  installation. Whether M3-05 may rely on it instead is the owner's choice
  (audit (a)3).
