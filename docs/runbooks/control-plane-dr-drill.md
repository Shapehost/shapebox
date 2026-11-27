# Installed control-plane DR drill (OPS-03, OPS-19)

This is the procedure for a disaster-recovery drill on an **installed**
control plane with at least one enrolled node, using a backup the
[scheduled job](control-plane-backup-schedule.md) produced. It is the
installed counterpart of the local drill
(`scripts/lab/control_plane_dr_drill.sh`, [report](../reports/m7-disaster-recovery-local-drill-2026-11-17.md)).
The restore itself follows the [disaster-recovery runbook](disaster-recovery.md);
this page adds what to prepare, what to measure and when the drill passes.

**Status:** procedure only. It has not been run. Running it on the lab is a
lab window of its own (the lab gate and run order apply), and its report is
the evidence that closes the installed-drill part of
[OPS-03](../security/findings-register.md#ops-03) and
[OPS-19](../security/findings-register.md#ops-19).

## Rules

- The drill restores into a **separate target**: a second PostgreSQL
  database (on another host if one is available) and a second control-plane
  configuration with its own `external_origin`, TLS and receipt path. The
  original installation keeps running and stays authoritative.
- Use **fenced** mode. Never use `takeover` in a drill: the original is not
  fenced.
- The target gets its own fresh CA and execution keys (OPS-05 K1); the key
  bundle and wrapping key stay in custody and are not copied to the recovery
  host. The target still holds the original's metadata, so keep it running
  only for the drill, on a loopback or isolated listener, and destroy it at
  the end (D-04).
- Do not re-enroll the original's nodes into the target. Re-enrollment
  consumes a host; in a drill, enroll a separate scratch host only if the
  re-enrollment step is in scope.
- Never print or copy URLs, keys, tokens or row data into the drill record.

## Before the drill

1. Record the release (commit, archive SHA-256) of the installed control
   plane and use the same release's `control-plane-recovery`.
2. Confirm the scheduled job is healthy: `status.json` `success: true`, no
   backup alert firing, and at least one verified entry.
3. Prepare in custody: the key bundle (`export-keys`) and its wrapping key,
   the backup encryption key if entries are sealed, and the publication
   backend file if publications exist.
4. Provision the target database (same encoding and collation, a role that
   can create the schema) and the target `server.json` exactly as in the
   [restore procedure](disaster-recovery.md#restore-procedure), step 3.
5. Write down the realistic-volume figures from the entry's record:
   tables, rows, `metadata.dump` bytes (or `backup.sealed` bytes), and the
   referenced artifact count and logical MiB from `manifest.json`.

## Drill steps

Record every time in UTC from a clock, not an estimate.

1. **Marker.** Pick the entry to restore (normally the newest verified one)
   and note its `snapshot_at`. Then create a marker on the original that the
   backup cannot contain, for example a project named
   `dr-drill-marker-<date>`, and note its creation time.
2. **`t0`.** Declare the simulated disaster: record `t0`. Do not stop the
   original; the drill simulates its loss.
3. **Copy.** Copy the entry to the recovery host as an off-site copy would
   arrive (a sealed entry is safe to move). Record the copy duration.
4. **Unseal** (sealed entries): `control-plane-recovery decrypt-backup` into
   a new private directory. Record duration.
5. **Restore check**: `control-plane-recovery verify-restore` against a
   scratch server. Record duration and the table/row counts.
6. **Restore**: inside custody, `control-plane-recovery verify-key-bundle`
   with the entry, the key bundle and the wrapping key, to prove the bundle
   could still serve a takeover. Then, on the recovery host,
   `control-plane-recovery restore --mode fenced` with the publication
   backend and **no** key bundle or wrapping key (the restore refuses them).
   Keep the receipt; record its per-stage `duration_ms` and `total_ms`, and
   that its `keys` differ from its `source_keys`.
7. **Start** the target control plane with the target configuration and
   record `t_serving` when it reports serving.
8. **Check the restored state** on the target, by count only:
   - the marker from step 1 is **absent** and the projects older than
     `snapshot_at` are present;
   - every node is `Revoked` and every session revoked (fencing);
   - the restorable publication count equals the manifest's reference count.
9. **Check the startup gate refusals** as the local drill does: an
   impersonating origin, a wrong execution key, the original's keys, a
   tampered receipt and a missing receipt must each refuse to start.
10. **Optional re-enrollment**: enroll a scratch host into the target with a
    fresh ticket and restore one referenced publication onto it.

## Measurements to report

| Value | How |
|---|---|
| RPO of the drill | `t0 − snapshot_at` of the entry used |
| Worst-case RPO of the schedule | timer interval + backup duration (from `status.json` stages) |
| RTO | `t_serving − t0`, split into copy, unseal, restore check, restore stages and start-up |
| Data volume | tables, rows, dump bytes, referenced artifacts and logical MiB |
| Environment | hosts, PostgreSQL and tool versions, release commit |

Repeat at least three times, from at least two different entries, and
report every run.

## Pass criteria

- Every run restores, the marker is absent and older data is present,
  fencing is complete and all four startup refusals hold.
- No credential, key or row data appears in the drill record.
- The original installation's backup alerts stayed quiet and its schedule
  kept running during the drill.

## Cleanup

1. Stop the target control plane and remove its unit if one was created.
2. Drop the target database and any scratch database left by an interrupted
   check (`ac_backup_verify_…`, created only by `verify-restore`).
3. Remove the target's restored key files, receipt and the unsealed copy;
   keep the receipt digest and the drill record.
4. Revoke the scratch host's identity on the target before destroying it,
   if step 10 ran.
