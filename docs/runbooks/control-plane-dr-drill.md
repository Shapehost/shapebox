# Installed control-plane DR drill (OPS-03, OPS-19)

**The historical LW12a payloads remain on hold.** They refer to
`agents-cloud` units, `/etc/agents-cloud` and `vmctl`. The current
[backup schedule](control-plane-backup-schedule.md) uses Shapebox
units and `/etc/shapebox`. Do not run these payloads on a current
installation. The [format-4 comparison](../reports/s32-current-dr-identity-2026-12-14.md)
checks only program identity. A current restore procedure, release pins
and an approved drill window are still required. Offline evaluator results do not qualify
an installation.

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
[OPS-19](../security/findings-register.md#ops-19). The release-N tooling for
that window is in [LW12a on release N](#lw12a-on-release-n) below
(**NOT DRILLED**: no payload there has run on any host), and the proposed
split of plan window LW12 is in [Proposal: split LW12](#proposal-split-lw12-into-lw12a-and-lw12b).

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
   and note its `snapshot_at`. Retrieve the independently retained
   `manifest_sha256` for that entry. Pass it as `--backup-manifest-sha256`
   to `decrypt-backup`, `verify-restore` and `restore` below.
   Then create a marker on the original that the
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
   with the entry, the independent `--backup-manifest-sha256` pin,
   the key bundle and the wrapping key, to prove the bundle
   could still serve a takeover. Then, on the recovery host,
   `control-plane-recovery restore --mode fenced --source-execution-key
   retained` (required since OPS-05 K5; a drill's source key is not
   compromised) with the publication backend and **no** key bundle or
   wrapping key (the restore refuses them).
   Compare the exact successful CLI output with the installed receipt,
   including the final newline. Stop if output is incomplete, differs, or
   warns of a cleanup sync failure. Restore may have committed. Preserve
   the evidence and reconcile the outcome before another attempt.
   Record the receipt’s per-stage `duration_ms` and `total_ms`, and
   that its `keys` differ from its `source_keys`.
7. **Start** the target control plane using a separate configuration with
   `recovery_receipt_sha256` set to the SHA-256 of the verified CLI bytes and
   record `t_serving` when it reports serving.
8. **Check the restored state** on the target, by count only:
   - the marker from step 1 is **absent** and the projects older than
     `snapshot_at` are present;
   - every node is `Revoked` and every session revoked (fencing);
   - the restorable publication count equals the manifest's reference count.
9. **Check the startup gate refusals** as the local drill does: an
   impersonating origin, a wrong execution key, the original's keys, a
   tampered receipt, a missing receipt and a whitespace-only change to the
   pinned receipt must each refuse to start.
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
  fencing is complete and all six startup refusals of step 9 hold
  (impersonating origin, wrong execution key, the original's keys, tampered
  receipt, missing receipt and changed receipt bytes).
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

## Proposal: split LW12 into LW12a and LW12b

**Proposal for the coordinator; it changes no plan row by itself.** The
[lab plan](../lab-evidence-plan.md) has one window, LW12, for two drills:
this DR drill and the
[node CA replacement drill](node-ca-replacement.md#lab-drill-checklist). The
CA drill needs at least two nodes (H-VM2) because every node is re-enrolled
under the new CA. The DR drill does not: it restores into a separate target
and never re-enrolls the original's nodes (see [Rules](#rules)). In one window, the DR
drill waits for a second VM it does not use. Proposed split:

| Window | Scope | Rows | Needs | Hosts | Duration | Destructive |
|---|---|---|---|---|---|---|
| **LW12a** DR drill only | This page: three fenced restores from at least two scheduled entries, the RPO and RTO split, restored-state checks, the six startup refusals, cleanup | OPS-19 part (installed drill), OPS-03 part (installed drill), OPS-09 (non-superuser restore on a separate PostgreSQL server) | LW11 (the backup job healthy for days, at least two verified entries); H-KEY (KEY_CUSTODY and CUSTODY_DIR below); the scheduled job configured on install A (gap G-DR1) | lab02 only; the scratch PostgreSQL is a second cluster on lab02 | 1 day | No for install A: the target is a separate cluster and is destroyed at the end |
| **LW12b** CA replacement drill | The [node CA replacement lab checklist](node-ca-replacement.md#lab-drill-checklist) | OPS-36 part (interim procedure) | LW12a not needed; H-KEY; H-VM2 (≥2 nodes) | lab02 + lab03 | 0.5–1 day | **Yes**: every node is re-enrolled under the new CA |

What changes: LW12a no longer waits for H-VM2, so the M7 path becomes
LW11 → LW12a → LW13 without a second VM. The DR objectives (D-05/D-06) are
still proposed from LW12a's measurements. LW12b stays on M1's path (LW1 →
LW12b → LW14) and keeps its H-VM2 dependency. Optional re-enrollment (drill
step 10) needs a scratch node and moves to LW12b, or is left out.

What LW12a gives up: the scratch PostgreSQL is on lab02, the same host as the
original. It is a separate server (its own cluster, port, data directory and
non-superuser role), but not a separate host or a managed service. The
managed-service remainder of OPS-19 stays open either way.

## LW12a on release N

Status: **NOT DRILLED.** Source-reviewed tooling only. No payload here has
run on any host. This section credits no register row.

The payloads are in [`scripts/lab/lw12_dr/`](../../scripts/lab/lw12_dr/README.md).
Each is sent once through the UUID-pinned QGA runner (`compose`, then `send`,
as in the [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)),
and only while its bytes equal the [pin rows](#pins-of-the-lw12a-payloads).
Save each payload's JSON output in the evidence directory under the name
given below; `lw12_dr_record.py evaluate` reads them and scans every file
under that directory, subdirectories included, for credential-like text.

### Named inputs (no defaults)

| Input | Decision | Used as | Effect |
|---|---|---|---|
| `KEY_CUSTODY` | **H-KEY** (brief #2; K2, D-04): where the key bundle and wrapping key live | `onhost` or `offhost` on every restore run; `--key-custody` on `evaluate` | `onhost`: the restore payload runs `verify-key-bundle` on lab02 with `CUSTODY_DIR/keys.bundle` and `wrapping.key`. `offhost`: the check runs wherever custody is, and its JSON output is saved as `key-bundle-r<N>.json`. The fenced restore never receives either file |
| `CUSTODY_DIR` | **H-KEY**: the directory on lab02 that holds what the restore needs from custody for this window | `CUSTODY_DIR=` on every restore run | A real `agents-cloud-cp` `0700` directory with `backup.key` (sealed entries), `publication-backend.json` (if publications exist) and, for `onhost`, `keys.bundle` and `wrapping.key`; each file `agents-cloud-cp` `0600`. How the material reaches lab02 and when it leaves is the H-KEY answer |
| RPO and RTO objectives | **D-05/D-06** (brief #3 and #7) | `--objectives FILE` (`{"rpo_s", "rto_s", "decided_by"}`) or `--objectives-undecided` on `evaluate` | Undecided objectives are reported as "not judged"; the drill result does not depend on them. Retention is not measured here |

The tooling has no value for any of them; every payload and `evaluate` refuse
without them.

### Prerequisites

| ID | Prerequisite | Who |
|---|---|---|
| P-1 | LW1 passed: release N on lab02 as install A, and the release-N pins PR merged (`lw12_dr_record.py pins` prints both hashes instead of refusing) | delegate |
| P-2 | **Gap G-DR1:** the scheduled job is configured on install A ([backup schedule](control-plane-backup-schedule.md#configure): scratch role, optional encryption key, `/etc/agents-cloud/backup.json`, units) and has produced **at least two verified entries** on different runs. No pinned payload installs it yet; it needs its own reviewed payload and pins | delegate drafts, independent review |
| P-3 | LW11 passed (the job ran for days and its alerts stayed quiet), or the coordinator accepts fewer days for LW12a | coordinator |
| P-4 | H-KEY answered: `KEY_CUSTODY` and `CUSTODY_DIR` | owner |
| P-5 | The lab gate is open, the Mac is on AC power with the lid open, and no other lab02 window runs | operator |

### Steps

`RUN` is `lw12-<YYYYMMDD>-<suffix>`, one per window. `E` is the evidence
directory. Every step with a `LAB_CONFIRM` names exactly what it changes.

1. **O.1 Read before.** `lw12-dr-observe.sh RUN=…` → `observe-before.json`.
   Check: the release hashes equal `pins`; the timer and the control plane are
   active; `status.json` reports `success: true`; at least two entries are
   `verified`. Pick the entries: `ENTRY_A` (newest verified) and `ENTRY_B` (an
   older verified one). Record each entry's `snapshot_at`.
2. **P.1 Scratch server.** `lw12-dr-scratch-pg.sh MODE=provision
   LAB_CONFIRM=--lab-confirm=scratch-pg:provision:<RUN>` →
   `scratch-provision.json`. Check `role_attributes`: `super` false, `createdb`
   true.
3. For each run `N` = 1, 2, 3, with entries `ENTRY_A`, `ENTRY_B`, `ENTRY_A`
   (three runs from two entries; more runs are allowed):
   1. **R.1 Marker.** Through the product (the window's lab user, as LW1's
      smoke does), create a project named `dr-drill-marker-<YYYYMMDD>-r<N>`
      on the original. It is created after both entries' `snapshot_at`, so
      no entry can contain it.
   2. **R.2 Restore run.** `lw12-dr-restore.sh` with `N`, `ENTRY`,
      `MARKER=dr-drill-marker-<YYYYMMDD>-r<N>`, `CUSTODY_DIR`, `KEY_CUSTODY`,
      `MANIFEST_SHA256` from independent custody for that entry,
      the two binary hashes from `pins`, and
      `LAB_CONFIRM=--lab-confirm=restore:<RUN>:<N>:<ENTRY>` → `r<N>.json`.
      `offhost`: also save the custody-side `verify-key-bundle` output for
      that entry as `key-bundle-r<N>.json`. Pass the independently retained
      digest with `--backup-manifest-sha256` and save stdout directly as one
      JSON document. The evaluator checks the returned manifest digest
      and requires the public CA certificate hash and execution identity.
      An unpinned success cannot identify this recovery point. Keep the
      bundle and wrapping key inside custody.
      Exit 0 is a passing run; 5 is a run whose checks failed; 4 is a stop
      condition (a step failed or a signal came; the target is stopped).
   3. **R.3 Read after.** `lw12-dr-observe.sh` → `observe-after-r<N>.json`:
      the original's control plane and timer are still active and its last
      scheduled run succeeded. `evaluate` requires this file for every run, so
      a failure during a run cannot be hidden by a recovery before O.3.
   4. **C.1 Clean the run.** `lw12-dr-cleanup.sh N=<N>
      LAB_CONFIRM=--lab-confirm=cleanup:<RUN>:<N>` → `cleanup-r<N>.json`. Run it
      after every run, including a failed one, before the next run.
4. **C.3 Scratch server.** `lw12-dr-scratch-pg.sh MODE=destroy
   LAB_CONFIRM=--lab-confirm=scratch-pg:destroy:<RUN>` → `scratch-destroy.json`.
5. **O.3 Read final.** `lw12-dr-observe.sh` → `observe-final.json`. No scratch
   cluster is listed, and the schedule's last run succeeded.
6. **E.1 Record.** On the Mac:
   `python3 -I scripts/lab/lw12_dr/lw12_dr_record.py evaluate "$E" --key-custody <KEY_CUSTODY> (--objectives FILE | --objectives-undecided) --markdown "$E/lw12a.md"`.
   Exit 0 means every [pass criterion](#pass-criteria) holds; 1 lists what
   failed. The JSON summary and the markdown table are the report's
   measurements.

What `lw12-dr-restore.sh` does, in order, with every change journalled first
in `/var/lib/agents-cloud-lab-dr/<RUN>/journal.jsonl`:

| Stage | Timed (in RTO) | What |
|---|---|---|
| `t0` | — | the declared disaster; the drill RPO is `t0 − snapshot_at` |
| `copy` | yes | `cp -a` of the entry as `agents-cloud-cp` into `r<N>/copy`, as an off-site copy would arrive |
| `unseal` | yes | sealed entries: `decrypt-backup` with `CUSTODY_DIR/backup.key`; the manifest digest must match both `MANIFEST_SHA256` and `verification.json` |
| `key_bundle_check` | yes (`onhost`) | `verify-key-bundle` with `keys.bundle` and `wrapping.key` |
| `verify_restore` | yes | `verify-restore` against the scratch cluster as `ac_dr_restore` |
| `provision_target` | yes | `CREATE DATABASE ac_dr_<date>_<suffix>_r<N> OWNER ac_dr_restore` with the backup's encoding and collation; TLS; `server.json` (listen `127.0.0.1:18544`, origin `https://lw12-dr-target.invalid:18544`) |
| `restore` | yes | `restore --mode fenced`, with `publication-backend.json` if present and never a key bundle |
| `startup` | yes | the target control plane with `server-pinned.json` as `agents-cloud-cp`, until "is serving" (`t_serving`); RTO is `t_serving − t0` |
| restored state | no | counts only, `READ ONLY`: marker rows (target 0; original 1, created after `snapshot_at`), projects at `snapshot_at` missing in the target (0), nodes not `Revoked` (0), unrevoked sessions (0), restorable publications (= the manifest's references, counted with the manifest's own predicate: verified or released, dispatched, reservation held, not cancelled, not tombstoned) |
| stop, refusals | no | the target is stopped; then all six step-9 probes must exit 1 within 20 s with the expected key or receipt error and without serving |

Keep all five publication counts in each run. The evaluator compares
the volume and restored-state copies of the manifest count with the
receipt's reference and verification counts and the target query.
All must agree, including when there are no publications. Preserve
the receipt's logical MiB and duration in milliseconds even when zero.
Missing or inconsistent publication evidence excludes the run's RPO
and RTO and prevents an objective judgment for the drill.

The original's database is read in one `READ ONLY` transaction and its
project IDs are compared in memory only. The output carries counts, times,
digests and the receipt's public key identities, never a URL, password, key
or row.

### Measurements this produces

| Value | Field |
|---|---|
| Drill RPO | `rpo_s` per run (`t0 − snapshot_at`) |
| Schedule RPO estimate | `measured.schedule_worst_case_rpo_s` = timer interval (24 h for the shipped daily calendar) + `RandomizedDelaySec` + the last backup's stage durations |
| RTO and its split | `durations_s.rto_total` and `copy`, `unseal`, `key_bundle_check`, `verify_restore`, `provision_target`, `restore`, `startup`; the receipt's own `stages` and `total_ms` |
| Data volume | `volume` (tables, rows, dump bytes, sealed bytes, artifact references) and the receipt's `logical_mib` |
| Environment | release hashes, `source.server_version`, `pg_dump_version`, the scratch cluster's `server_version` |

The evaluator checks service and timer activity and backup success before
and after the drill. Both observations must be complete and identify the
same run. The final observation must explicitly report a null
`scratch_cluster`. The final backup completion time must equal or follow
the initial one. Each restore must match one verified entry in the initial
inventory by name, manifest digest, encryption flag and snapshot instant.
The operator chooses the newest and older verified backups and confirms
the newest, older, newest sequence. The evaluator checks the minimum run
and backup counts and leaves that ordering to the operator.

Automatic scoring requires one daily UTC trigger with a valid clock
time and a readable `RandomizedDelayUSec` time span. The observer
records repeated or overlong calendar and delay properties as `null`.
Earlier observations cannot establish that a second calendar was absent.
Local clock times can skip a day at a daylight saving transition. For
other calendars or unreadable delays the estimate is `null` and cannot meet an objective.
Record a separate estimate by hand in those cases. The calculation
preserves microseconds when comparing the delay against the objective.
For a seven-second backup and a 30-minute delay, the estimate is 88,207
seconds. One additional microsecond exceeds an objective of 88,207 seconds.

The [shipped timer](../../packaging/systemd/shapebox-control-plane-backup.timer)
also allows one minute of scheduling tolerance through `AccuracySec`.
The estimate excludes this tolerance, missed triggers and host downtime.
Account for them separately when assessing actual recovery coverage.

The schedule RPO calculation uses the last backup in the initial
observation. Its stage list must be nonempty and every stage must report
`duration_ms` as a nonnegative integer in the signed 64-bit range.
Zero is valid for a step shorter than a millisecond. Missing or malformed
durations fail the drill and withhold the schedule RPO and objective
judgment. Valid restore measurements remain visible.

Each successful observation must match the [scheduled backup sequence](../../internal/cprecovery/schedule.go)
in order, with each required stage appearing once. The sequence starts
with `configuration`, `backup`, `verify_files` and `verify_restore`.
Encrypted backups add `seal` before `record`. A configured custody
identity adds `key_identity` after `record`. A configured offsite hook requires
sealing. The scheduler records `offsite` followed by `recheck_seal` even
if the hook fails or times out. Both durations count toward the estimate.
The recheck verifies the local seal and cannot establish that the copy succeeded.
`retention` must come last. An incomplete sequence at any observation
withholds the schedule estimate and objective judgment. The observer
reads current settings separately from the last backup status. After
a configuration change, collect fresh observations once a successful
backup reflects the new settings. Stage presence alone cannot prove
that a key identity check passed.

The evaluator compares the supplied manifest pin with the observed entry
and the restore receipt. It requires successful byte comparison, pinned
startup and a matching receipt digest at cleanup. All six refusal probes
must report the expected diagnostic and exit code. Failed evidence leaves
objectives unjudged. The record cannot prove independent custody. Obtain
the pin separately before the run and preserve its provenance.

The [offline timing check](../reports/s32-recovery-timing-2026-12-14.md)
matches the selected backup's snapshot to the restore receipt and checks
both elapsed times against the recorded instants. It allows one millisecond
for independent rounding. All seven duration fields must be present. With
off-host custody, `key_bundle_check` must be null. A completed fenced
receipt must contain all eight stages in the order emitted by
[restore](../../internal/cprecovery/restore.go). Artifact verification
must fit its stage and the sum of stage durations must fit `total_ms`.
The wrapper measures the restore separately. Allow one millisecond
between the outer duration and the receipt for rounding. A failed timing check
disqualifies the run, excludes it from measured ranges and leaves objectives
unjudged. Preserve the original records when a discrepancy needs review.

### Gaps before LW12a can run

- **G-DR1** (P-2): no pinned payload configures the scheduled job on install A.
- **G-DR2**: the marker (R.1) is created through the product by hand; no
  payload writes to the original.
- **G-DR3** (`offhost` only): no tool runs `verify-key-bundle` at the
  custody location; its output is attached by hand.
- The release-N pins (P-1) are `<pinned at merge>` today, so
  `lw12_dr_record.py pins` refuses and the mutating payloads cannot be
  composed.
- **G-DR4** (closed): `lw12-dr-restore.sh` runs `restore --mode fenced
  --source-execution-key retained`, which a fenced restore requires since
  OPS-05 K5 Q5a ([upgrade note](../operator/upgrade.md)): the drill is planned
  and models no compromise (step 6). Its `receipt_complete_fenced` check also
  needs the receipt to record `retained`; its pin row below is renewed.

### Pins of the LW12a payloads

Checked by `scripts/lab/test_lw12_dr_pins.py`: each row equals the SHA-256
of the file in this checkout. A changed file needs review and a new row before
it is sent or run.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw12_dr/lw12-dr-observe.sh` (read-only) | `a39baa8cee6f026085eab2d9a49a43e721e4d3a6c105f4643acb7c51b47c98d8` |
| `scripts/lab/lw12_dr/lw12-dr-scratch-pg.sh` (mutating) | `1430852ace66b70ed9b77f869860bb1300ca7c7e314dd3826e4f0aaa0d33d689` |
| `scripts/lab/lw12_dr/lw12-dr-restore.sh` (mutating) | `831e59f4999407d973d21be2ac2d60c9aff4084bc4f3e8f0a56f3ee5e1ca7f70` |
| `scripts/lab/lw12_dr/lw12-dr-cleanup.sh` (mutating) | `3ec55d4d00eac461e2a0826ce728b5ee38808e48c1f884fc31e3ede87640e93c` |
| `scripts/lab/lw12_dr/lw12_dr_record.py` (Mac-side) | `0a21bccb5f2e224280a9eb7ab813eada6c76c497e2bbac9d05e477a765c41365` |
| `scripts/lab/test_lw12_dr_payloads.py` (tests) | `099fc5bceed937d0ec621cf12a3cbd7798e6f05571d2e1c2d43fcde6daa242f9` |

## Disposable local comparison

The [local runner](../../scripts/lab/control_plane_dr_drill.sh) can measure
a synthetic restore with a separate non-superuser target login. Use a new
absolute work path under a private directory on a machine reserved for the
local Docker drill.

```bash
bash scripts/lab/control_plane_dr_drill.sh drill-managed "$PRIVATE_DIR/new-drill"
```

The existing `test` and `drill` modes retain the administrator fixture.
In `drill-managed` the target administrator creates one disposable login
with `CREATEDB`. The [restore script](../../scripts/lab/control_plane_dr_drill_inner.sh)
checks that login on the isolated target's maintenance database. Before
creating the target database, it runs a pinned `verify-restore` under that
login using a temporary private URL file. Only this disposable fixture
uses the target cluster for scratch. Scratch contains unfenced metadata.
Keep other clients and database renames excluded. Require
`scratch_verification.scratch_database_dropped` to be true and both
table and row counts to match the retained seed inventory. The reported
`create_target_database` time includes this rehearsal and the custody
check. Compare timings only across equivalent procedures.

Both drill modes stop before startup if restore reports anything on
stderr, even with a successful exit and matching receipt. Treat the
restore as potentially committed and reconcile before retrying. The
managed fixture checks the role and database ownership after restore.
The same owner runs the restored control
plane in this fixture. It does not exercise a separate runtime role.

Require a successful exit, `managed_restore_role_verified: true` and
`pre_backup_project_rows: 1` in the private results, the restored state and
startup refusals above, and successful cleanup in `cleanup.json`. This
exercise uses a synthetic on-demand backup and a local PostgreSQL container.
Scheduled recovery, provider-specific permissions and installed LW12a
still require separate evidence.

Keep the original Docker daemon available until the runner exits. Each
drill uses a random ownership label and full resource IDs. Cleanup
checks the daemon identity, removes owned containers and the internal
network, and compares the recorded volume names against the final
inventory. It never removes volumes by name. Require exit status zero,
zero remaining containers and both `network_removed` and
`volumes_removed` true. A null result means the check was inconclusive.
On failure preserve the private work directory and reconcile ownership
on the original daemon before attempting another drill. Container names
alone do not establish ownership. See the [December check](../reports/operations-2026-12-16.md).

## Hosted managed comparison

The [restore workflow](../../.github/workflows/restore.yml) runs the
[managed fixture](../../scripts/ci/managed-restore.sh) on an ephemeral
GitHub runner. Before creating the fixture it allows up to three pulls
per pinned image with waits of five and ten seconds. These retries never
repeat a drill or change the digest. It checks signed bucket access and refusal of anonymous
listing before seeding the source. It keeps generated credentials, CLI
responses and raw diagnostics private. Require both the cleanup line
for containers, network and volumes and the managed CLI verification
line in the same successful job. A cleanup line alone can follow a failed
restore.

The outer checker compares the requested login mode, source manifest
digest, snapshot time, schema and public key identities. Fencing counts
measure changes and can be smaller than the final totals if rows were
already fenced. Require positive changes and verify that the seeded
session remains present and revoked. The six startup probes cover the
source origin, wrong execution key, source keys and tampered, missing
or byte-changed receipts. Keep this synthetic evidence separate from
the frozen installed drill and its timing requirements.
