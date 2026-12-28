# M3-05 installed offline snapshot and fork readback

**13 December 2026** · [Installed readback passed](../reports/r8-fresh-install-drill-2026-12-13.md#restore-profile)
on a disposable nested KVM host for both an ordinary source and a source
that had completed one direct warm resume. In each run all eight comparisons
matched, the fork had a different boot ID and the source remained stopped. The driver
used the released `shapebox` executable via its historical `--vmctl` option.
The result covers one Linux image and local storage. The separate lab02
procedure and the broader guarantee for every completed write remain
pending. The [beta scope](../design/snapshot-portability.md#capture-and-restore-boundaries)
allows paired local disks from a cleanly stopped machine. It excludes
memory, live capture and application consistency.

Before creating the source, include the same immutable initramfs in both
the smoke profile and the registered artifact policy. Without this pin
an offline snapshot can become ready but restore admission returns
`no_capacity`. Allow at least two machines in the project and reserve disk
for the source, the snapshot pair, the fork and qualification.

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

The readback below samples this behavior on an installed host. It
writes known content on both disks: a file that is fsynced, and a file
written last with no fsync. It then stops the machine cleanly, snapshots it
and forks it. Every hash and the marker must read back equal from the fork,
the fork must boot as a new guest, and the source must stay stopped.

## Why the clean stop is proven without host access

The control plane requires both desired and observed state to be
`stopped`. For a new capture, [snapshotStopped](../../internal/machines/snapshot.go)
checks the source generation and assignment against the acknowledged
command and its successful operation in the project. Database timestamps
must put the stop operation, request, applied observation receipt and
completion in that order. Equal timestamps are allowed. The applied stop
observation must match the runtime profile and network mode. A warm
resume must also identify the resumed guest. The unforced
`guest_shutdown_observed` receipt must cover both filesystems.

The source machine must still hold the disk reservation recorded in its
start command. Compute can be released at stop. A separate disk release
or a changed disk charge blocks capture even when the machine reservation
row still exists. Each transaction locks that charge while checking the
source. The snapshot pair has its own reservation.

These checks run again before dispatch, authorization and first completion.
If the evidence conflicts before admission, the driver records
`step_FAILED` at stage `snapshot`. A conflict after admission leaves the
capture pending and its disk reservation held. An idempotent replay of
the original request can still return that pending capture. Require
`ready` before proceeding. Preserve the records for review.

The [PostgreSQL regressions](../../internal/machines/snapshot_stop_evidence_integration_test.go)
exercise contradictory start and stop records, including a changed command
acknowledgement after admission. They also cover source disk release and
charge changes before and after admission. A second connection checks
that the source charge stays locked until commit. A
[concurrency test](../../internal/machines/snapshot_charge_race_integration_test.go)
holds a disk release open and observes the capture grant waiting in
PostgreSQL. Rolling back lets the grant proceed. Committing refuses the
grant. A queued start in the first case and a queued delete in the second
both refuse while capture remains pending.
The installed readback below separately
checks both disks on the fork.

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
   Before writing, the driver uses GNU `stat` to check that `/` and `/data`
   use distinct whole devices `/dev/vda` and `/dev/vdb` respectively.
   It verifies each directory and file against the expected device before
   hashing. This catches a missing data mount even if all files survive
   on the root disk.
2. **Stop.** `vmctl user stop`, then the driver waits for observed
   `stopped` on the same node, in the same project and generation.
3. **Snapshot.** `vmctl user snapshot-create`, then the driver waits for
   `ready`. The manifest must be `offline` / `local_ready` and must name the
   same project, snapshot, source machine, node, generation and stop
   operation. The driver records these manifest fields in `manifest_source`
   before requesting a restore. The admission and manifest commands must
   agree with the source assignment, current start, command hash and stop.
   Each disk must have a positive byte count.
4. **Fork.** `vmctl user snapshot-restore` admits a new machine
   (`internal/machines/snapshot_restore.go:17`). The driver waits until it
   runs and checks placement in the original project on the source node.
   Require a fresh first generation with a distinct assignment and the
   original template. This drill requires the same node generation throughout.
   Recheck the running fork identity after reading its files.
5. **Read back.** One exec on the fork prints every hash, both markers and
   the fork's boot ID. It repeats the same device checks on that boot.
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
- `source_devices` and `fork_devices` each record two distinct nonzero
  device numbers for `root` and `data`. The numbers may change across boots.
  Earlier December receipts predate these checks.
- `fork_boot_differs` is true;
- `source_after.observed_state` is `stopped` and `source_after.same_identity` is true;
- the manifest reads `offline` / `local_ready`.

`readback_DIFFERS` is an M3-05 finding: stop and report, and do not rerun.

**Teardown.** Delete the fork and the source with `vmctl user delete`, and
the snapshot with `vmctl user snapshot-delete`, each with a new request name.
Wait for `deleted`, then run `observe-settled.sh`.

## Pins

**Awaiting merge and new pins.** Do not send this revision to a lab
host. Compute both hashes from the merged files before enabling use.

Previous source merge: `c7d17fc83f9d50cd6c2dce5be01371d0ba34d20d` (PR #1123).

The earlier
[December receipts](../reports/s22-snapshot-browser-2026-12-14.md#historical-durability-and-local-availability)
used the previous driver.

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

## Independent capture and restore refusal

Run these additional checks only in the approved disposable installation
and fault window for each assignment. Keep the normal paired readbacks
above on their pinned profile. Do not edit an installed policy, journal
or retained disk to induce a failure.

**SNP-59 in L02 and L09.** Cleanly stop two independent sources on the
same node. Record each source, operation, command hash and held disk MiB
privately. Interrupt delivery of the first helper reply using the approved
fault mechanism. Keep its exact intent pending while the second capture
is eligible. Verify from the helper and control plane that the second
source progresses before clearing the first fault. If lookup already
resolved the first capture, record replay separately and leave independent
progress unproven. Check both charges throughout. After recovery, match
each completion to its original command and one manifest per operation.
Repeat across worker restart and a lost completion reply. Stop on identity
drift, a duplicate charge or an invalid receipt. Record the observed poll
order, elapsed times, recovery and cleanup for each case.

**SNP-60 in L02.** Use a separately approved no-initramfs fixture in a
fresh isolated project with no prior restores. Skip this case if that
profile is unavailable. Verify eligibility, active policy, quota and spare
capacity independently. Capture a cleanly stopped source and check its
ready manifest against the helper receipt.

1. On the authorized primary, use a fresh private `psql -X -qAt` session
   with read access to the public schema for each observation. Supply
   `project_id`, `snapshot_id`, `node_id`, `manifest_sha256`, `request_key`
   (fresh 32 lowercase hex characters) and `baseline` as psql variables.
   Run [the read-only query](../../scripts/lab/r8_restore_refusal.sql)
   with `-f scripts/lab/r8_restore_refusal.sql`. Use `new` once for the
   baseline. Require exit zero and one 64-character lowercase hex digest.
2. With the normal authenticated session, origin and CSRF controls, POST
   `{"key":"<request_key>"}` to
   `/v1/projects/{project_id}/snapshots/{snapshot_id}/restore`.
   Expect a viewer to receive 403 without placement details. Expect the
   project administrator to receive 409 with only `error=no_capacity` and
   `reason=snapshot_initramfs_required` twice on identical requests.
   Require `Cache-Control: no-store` every time.
3. Immediately after **each** response, repeat the query with the original
   digest as `baseline`. Require the same output before continuing. Stop
   on any discrepancy and reconcile unexpected work before cleanup.

Keep request keys, sessions, raw database output and identifiers private.
Report statuses, reason visibility, equal digest checks, held MiB, zero
references and zero project restore operations. Review the audit trail
for intervening writes. The query compares committed observations and
cannot prove the HTTP response or independently authenticate disk bytes.
