# M1 follow-on on release N: restart, installer negatives, revocation reads, node overview

Status: **NOT DRILLED.** Tools and procedure only. Nothing here has run on
lab02 or on any installed host, and this page credits no register row, tracker
row or milestone. It is the runbook for runs R2–R5 of the
[M1 exit-gate audit](../reports/m1-exit-gate-audit-2026-11-30.md) (§7 (a)),
on release N, install A ([LW1](release-n-lab02-install.md)). It adapts the
19 November [follow-on B and step C](m3-lab02-fresh-cycle.md#f-persistent-m1-follow-on-b-and-step-c)
(`m1_live.py`, `m1-restart-cp.sh`, `m1-restart-node.sh`, `observe-revoked.sh`,
`node_revoke.py`). Those files stay pinned history and are not sent again.

**Format-4 follow-on tooling.** The payloads use the
[current layout](release-n-format4.md). The lab02 hostname, approved
data mount and lab-only action records are unchanged. Verify the Mac
and Linux CLI digests separately. P-PINS requires the merged publication
table below. The other prerequisites still apply.

| Run | Audit gap | What it shows | When |
| --- | --- | --- | --- |
| **R2** | G4 on a current release | one live machine across a CP restart and then a node-agent restart: `rediscovered cp` and `rediscovered node` with no mismatch. Optionally, after the delete, a helper restart (helper and agent together) on a drained node, and the node Ready again | right after LW1 E–F, before LW2 changes install A; about 1–2 h |
| **R3** | G2 negative; optionally G5 negative | `service-apply` with a plan whose digest differs from the completed one is refused, and nothing changes; the completed plan still replays. Optionally, preflight on an unmounted empty directory is refused, and nothing is formatted or mounted | with R2, after its delete and settle; under 1 h |
| **R4** | G3 residual | at revocation: `ExecMainStatus`, `Result` and `NRestarts` read before systemd collects the unit; `revoked.json` exists (owner, mode and node ID only); one `systemctl start` exits 77 at once with no restart loop | at the end of install A (LW14, or a dedicated short M1 step per decision D4); about 30 min |
| **R5** | M1-06 host overview UI | the node overview checks of 6 November, once, against install A | with R2; about 1 h |

R1 (G1, G2 and G6 on the sign-off commit) is LW1 D–E as written and needs
nothing from this page.

## What this does not show

- No upgrade, rollback or uninstall (INS-01; decision D1 of the audit).
- The helper restart with a **live** machine. By design a helper restart ends
  every running microVM (`docs/design/node-service-upgrade.md` §1.4.2), and the
  restart payload refuses it (decision D6).
- One host, one release, one machine; a lab test key. A pass here is evidence
  for the named reviewer, not a sign-off.
- A physical-device negative. R3's preflight negative uses an empty directory
  on the root filesystem. It does not try a raw block device, and nothing here
  ever names one.

## Prerequisites

| ID | Prerequisite | Check |
| --- | --- | --- |
| P-LW1 | LW1 D–E passed on install A, report merged; LW1 F completed before any workload or restart | the LW1 report; `BOOT_A` recorded |
| P-LW2 | LW2 has **not** started (R2, R3, R5 only) | coordinator's window record |
| P-PINS | the pins PR has merged, every pin row is populated, and `AWAITING = False` | Check [merge ancestry and published bytes](#pins-of-the-m1-follow-on-files) in the clean checkout. The default tests also pass in placeholder mode. |
| P-TOOL | `m1f_live.py` runs under the Mac's `/usr/bin/python3 -I` from the clean checkout `K` | `git -C "$K" status --porcelain --ignored` is empty |
| P-R4 | (R4 only) the coordinator wrote the D4 answer and the R4 slot; nothing after R4 needs install A's node | task brief |
| P-OWN | the coordinator holds lab02 and writes this window's scope | task brief |

Stop before starting if any one fails. **R2 remains held on install A.**
Check the [observer prerequisites](../reports/m1-format4-2026-12-13.md#before-the-installed-run)
before creating a machine. LW1 H-N2 requires reboot recovery. Use only
the [reviewed recovery layout](release-n-format4.md#optional-xfs-recovery-layout)
with the matching signed candidate and independently pinned inodes.
Do not reuse the historical registry outside the data mount. Require
a qualified installation, both templates, capacity and quota before
scheduling the run. The offline checks do not qualify an installation.

## Conventions

The [LW1 conventions](release-n-lab02-install.md#conventions) apply unchanged:
`compose`/`send`, pin checks of `qga.py` and every payload before first use, the
fresh-cycle stop conditions, and the boot-ID stop against `BOOT_A`. In addition:

```bash
# Override the LW1 wrapper so a failed transport returns its status.
send() {
  local rc=0
  /usr/bin/python3 "$Q" "$1" < "$2" || rc=$?
  printf 'qga_exit=%s\n' "$rc"
  return "$rc"
}
M=$K/scripts/lab/m1_followon
RUN=m1f-<YYYYMMDD>-<1..12 [a-z0-9]>     # one per follow-on; never reused
E=$TOOLS/release-n-m1f-$DAY             # new evidence directory per sitting, 0700
NODE=<install A's node ID>              # from the LW1 report
CFG=$E/m1f.conf                          # owner-only, see below
L() {
  local rc=0
  /usr/bin/python3 -I "$M/m1f_live.py" "$CFG" "$@" || rc=$?
  printf 'm1f_exit=%s\n' "$rc"
  return "$rc"
}
```

`m1f.conf` (mode `0600`, one `KEY=VALUE` per line, every key once; the tool
refuses any unknown, missing or duplicate key):

```text
SHAPEBOX_CLI=<release N's Mac shapebox, $R/tools/shapebox-darwin>
SHAPEBOX_CLI_SHA=<its SHA-256 from the B.1 report>
ORIGIN=https://127.0.0.1:18443
CA_FILE=<$P/server-ca.pem>
ADMIN_STATE=<$P/state-admin>
USER_STATE=<$P/state-operator, the M1 role's private shapebox state>
PROJECT=<the M1 role's project>
TEMPLATE=<a Linux template the role may manage>
NODE=<install A's node ID>
RUN=<RUN>
LOG_DIR=<$E>
```

Every payload refuses with `refused: …` (exit 2) before it touches anything,
unless every prepended value matches its form, the host is lab02 (hostname and
SMBIOS UUID), `BOOT_ID` is the current boot and, for a mutating send,
`LAB_CONFIRM` is the exact string given below. Each mutating payload records
its one action under `/run/agents-cloud-lab/m1f/<RUN>/` (root `0700`, `O_EXCL`)
**before** it acts. So a second send of the same step is refused, even after a
lost QGA reply. Never re-send a mutating payload under another `RUN`. Each
payload prints one JSON document: keep the QGA output as the evidence.

A QGA timeout or a lost reply leaves the outcome uncertain. Do not re-send. Read
`/run/agents-cloud-lab/m1f/<RUN>/` with `observe-state.sh` and stop. (The record
files hold no secret.)

## R2. Live machine across restarts (G4)

Tunnel open (LW1 F conventions), `m1f.conf` written. Each restart payload is
sent once. For process continuity, use the [four R2 observations](../reports/m1-format4-2026-12-13.md#four-observations)
around steps 3 and 5. The bounded display in the restart payload cannot
establish the full inventory. Keep the independent review result with the
health, journal and rediscovery evidence. For each restart use a distinct
`restart-<side>.sh` and output prefix, with the same side in `SIDE` and
the confirmation. Before sending, wait until the guest UTC clock has
advanced beyond the preceding observation or restart second. Use that
action's UTC `restart_at` for rediscovery. The observer's monotonic `At`
has a different origin. Independently confirm a heartbeat after completion.

1. `L precheck`. Pass: exit 0. It refuses unless `shapebox` is the pinned binary,
   NODE is Ready, its maintenance plan is empty, drained and without retained
   disks, PROJECT has no live machine, TEMPLATE is manageable, and shapebox holds
   no request record for `$RUN-create` or `$RUN-delete`.
2. `L create`, then `L running --wait 600`. Pass: the create operation
   `succeeded`, and the machine is `running`/`running` with `runtime_current:
   true` on NODE. Match the create operation ID with the running machine's
   `current_operation_id`. Retain that ID independently of the cgroup.
3. CP restart:

   ```bash
   compose "$E/restart-cp.sh" "$M/m1f-restart.sh" BOOT_ID=$BOOT_A RUN=$RUN SIDE=cp NODE=$NODE \
     "LAB_CONFIRM=--lab-confirm=restart:cp:$NODE:$RUN"
   send "$E/restart-cp" "$E/restart-cp.sh"
   ```

   Pass: `"verdict":"pass"`. That means: one `systemctl restart` of
   `shapebox-control-plane.service`; `/healthz` 200; a new CP main PID;
   `NRestarts=0`; node and helper kept their main PID and invocation; the same
   machine VMM processes (PID and start time, in the helper's `persistent`
   cgroup; a qualification smoke microVM may come and go); a node heartbeat line after the restart;
   no failure, revocation or restart-counter line. Copy `restart_at`.
4. `L rediscovered cp --restarted-at <restart_at> --wait 300`. Pass: exit 0, no
   `mismatch`.
5. Node-agent restart: the same as 3 with `SIDE=node` (it refuses without step
   3's passing record). Pass: `verdict` `pass`, with a new agent main PID and a
   heartbeat line **of that PID** after the restart, the helper unchanged, the
   same machine VMM processes.
6. `L rediscovered node --restarted-at <restart_at> --wait 300`. Pass: exit 0.
7. `L delete`, `L settled --wait 600`. Cleanup is never skipped: run `delete`
   after any failure of 2–6 once the machine exists.
8. *Optional, drained node (D6 (a)).* Helper restart: the same as 3 with
   `SIDE=helper` (it refuses while any VMM, persistent leaf, smoke leaf or
   smoke process exists; the helper does not start with a smoke leaf left). systemd also restarts the agent (`Requires=`). Pass: `verdict`
   `pass`, with new helper and agent main PIDs, no machine VMM and no persistent leaf
   (a qualification smoke microVM may run), and a heartbeat of the
   new agent. Then `L rediscovered helper --restarted-at <restart_at> --wait
   900`. Pass: NODE Ready, `linux_smoke_current: true`, a heartbeat after the
   restart, the plan still settled. The record keeps the reported generation
   before and after. A changed generation is recorded, not failed. The report
   says whether re-qualification ran.
9. Run `L result`. A `pass` in `$E/m1f/r2.result` covers the workstation
   records only. Require successful transport, one action record and a
   passing guest verdict for every attempted restart, including step 8
   if attempted. Retain all four observations, a successful [offline
   verdict](../reports/m1-format4-2026-12-13.md#review-on-the-workstation),
   the independent health and rediscovery checks, deletion and settled
   evidence. Missing evidence prevents acceptance even if the file says
   `pass`.

### Cross-check R2 workstation inventory

As part of step 9 run the [offline inventory reviewer](../../scripts/lab/m1_restart_inventory_review.py)
on the workstation. Use the reviewed run, node, project and template,
the machine and operation IDs independently retained at creation and
the two guest action times. Close the recording session first and keep
the private evidence directory free of other writers.

```bash
python3 -IB scripts/lab/m1_restart_inventory_review.py \
  --directory "$E/m1f" --run "$RUN" --node "$NODE" \
  --project "$PROJECT" --template "$TEMPLATE" \
  --machine "$MACHINE" --operation "$CREATE_OPERATION" \
  --cp-restart "$CP_RESTART_AT" --node-restart "$NODE_RESTART_AT"
```

Require exit 0 with `consistent: true` in the JSON report. The reviewer
binds the running and both rediscovered machines to the create operation.
Each must show generation 1 and assignment epoch 1, the values set by
[machine creation](../../internal/machines/admission.go). A later incarnation
cannot demonstrate continuity through these two service restarts.
It checks that observation timestamps and revisions advance, and that
the CP restart's machine and heartbeat observations precede the node
restart second. Each post-restart reading must be at least one second
after its own truncated restart time. Heartbeat sequences may skip values
but must increase between the two rediscoveries.

The published writer stores the configured node ID in `running.node`.
Only the two `after.node` records carry heartbeat details. The review
cannot establish the pre-restart heartbeat sequence, authenticate the
files or prove process continuity. Preserve the independent observations
and checks above. A refusal leaves R2 open. Never repeat a restart to
replace missing evidence.

After closing the recording session, run the [cleanup reviewer](../../scripts/lab/m1_restart_cleanup_review.py)
with the same inventory arguments plus `--delete-operation` from the
independent delete receipt and `--cli-sha256` from the B.1 Mac CLI check.
If step 8 was attempted, also supply `--helper-restart` with its exact
restart second. Require exit zero, `consistent: true` and scope
`R2-workstation-cleanup-only`. The review compares delete and settlement
records, the drained plan, the final step list and the pass file. The
optional helper observation needs an advancing heartbeat sequence after
restart. As with the control-plane and node restarts, require Ready,
current Linux smoke, approved artifact policy and the `linux_microvm`
readiness scope even when the generation stays unchanged.
Both the precheck and post-helper maintenance plans must show Ready,
a current heartbeat and a valid heartbeat timestamp. The helper step
reads the node before the plan, so the plan heartbeat may equal or
follow the node heartbeat. Reject an earlier one. The writer stores
only the node ID at the top level of the precheck. That record cannot
support the same timestamp comparison.
The original create remains the current operation on the
deleted machine. The writer omits the lifecycle operation ID, the settled
operation ID and the plan's machine list. Compare those separately and
retain the independent process observations. Never rerun a mutation to
repair a missing record.

## R3. Installer negatives (G2, G5)

After R2 step 7 (the payload refuses while any VMM, persistent leaf or smoke
process exists). `SHAPEBOX_CLI_SHA` is release N's `bin/shapebox`, and `PLAN_SHA` is the
SHA-256 of the exact bytes of `/root/service-plan.json` reviewed in LW1 D.
This file hash differs in scope from the embedded `plan_sha256` used for
the R2 approval.

1. **Changed plan digest.**

   ```bash
   compose "$E/neg-apply.sh" "$M/m1f-installer-negative.sh" BOOT_ID=$BOOT_A RUN=$RUN CASE=apply-digest \
     SHAPEBOX_CLI_SHA=<…> PLAN_SHA=<…> "LAB_CONFIRM=--lab-confirm=apply-digest:$RUN"
   send "$E/neg-apply" "$E/neg-apply.sh"
   ```

   The payload first recomputes the installed plan's digest the way Go's
   `planHash` does, and checks it against the plan and the completion receipt.
   It sends nothing if either differs. It then writes the same plan with only
   `created_at` one second later and a recomputed digest (what any re-plan of
   the same configuration produces). It sends that plan once, and then the
   installed plan as the control.

   Pass: `"verdict":"pass"`:
   - the changed plan is refused with `split service installation requires
     explicit recovery` (the replay's digest check in
     `internal/serviceinstall/replay.go`);
   - the control replays (`replayed: true`, `SplitServicesRunning`, the
     recorded digest);
   - the before and after snapshots are equal (`files_changed: []`,
     `units_changed: []`): the units, the service-install journal, the
     service-network and services directories, and the unit files and
     drop-ins, including regular file contents. Each tree allows at most
     400 entries including the root. An unreadable file, a failed scan,
     an incomplete service response or a larger tree invalidates the
     observation. Two identical failures cannot establish equality;
   - the changed plan file is removed.

   `inconclusive`: a refusal for another reason, or a failed control. Record it
   and stop R3. `fail` (any acceptance or any change) is a stop for install A:
   keep everything, report, and wait for the coordinator.
2. *Optional.* **Preflight on an unmounted directory.** As 1, with
   `CASE=preflight-unmounted` and `LAB_CONFIRM=--lab-confirm=preflight-unmounted:$RUN`.
   The payload copies the installed preflight configuration. It points
   `data_dir` at a new empty directory under `/run/agents-cloud-lab/m1f/<RUN>/`
   (tmpfs, no XFS mount) and runs `shapebox node install --preflight` once. Pass:
   - a non-zero exit with the finding `storage.filesystem` `Blocked` ("no
     format or mount attempted");
   - `lsblk` and the mount table unchanged. Check every nested block
     device for a byte size, typed mount point list and complete metadata.
     R3 compares sorted, complete
     mountinfo records byte for byte and checks the target separately.
     Only LF and ASCII space delimit records and fields.
     An empty inventory, incomplete final line, size over 4 MiB or
     structurally invalid record stops the observation. A single snapshot
     cannot establish that no complete records were omitted.
   - nothing mounted at the directory, and the directory still empty;
   - the snapshots equal, and the directory and its configuration copy removed.

   R3 retains both temporary objects if observation fails, the table changes,
   the target is mounted or the run directory, target or config was replaced.
   Removal uses the verified run directory and requires an empty target.
   Check `target_removed`, `config_removed` and `cleaned` for leftovers.

## R4. Revocation reads (G3 residual), irreversible

Only in the slot that the coordinator wrote (P-R4). After R4, install A has no
usable node. Its teardown is LW14 (or the reviewed teardown of that sitting).
Never re-enroll the same identity. Prepare [complete private observation](../reports/m1-format4-2026-12-13.md#private-r4-collection-and-review)
before starting. The displayed change list alone cannot establish
the two settlement periods. Keep the independent verdict with the
action receipts and control-plane evidence.

1. Precondition reads: `L status` (if R2 ran here, `settled` passed), and NODE
   Ready with an empty plan (the `revoke` step checks both again).
2. Start the watch **first**, in the background, so that it is polling when the
   agent exits:

   ```bash
   compose "$E/revoked-watch.sh" "$M/m1f-revoked.sh" BOOT_ID=$BOOT_A RUN=$RUN NODE=$NODE MODE=watch WAIT_S=600
   send "$E/revoked-watch" "$E/revoked-watch.sh" &    # run_in_background
   ```

   Wait until `systemctl show` polling has begun (10 s), then:
3. `L revoke --node $NODE --confirm $NODE --acknowledge-irreversible`. This
   runs `shapebox user node-revoke --reason decommission` once. Pass needs the
   answer `{"node_id": NODE, "revoked": true}`. An error or any other answer
   is recorded as `uncertain` and is **never** retried. The tool writes
   `m1f/revoke.sent` before the send, so if a run dies mid-call, a rerun
   records `uncertain` and sends nothing. Go to 4 either way.
4. Wait for the watch to finish. Pass: `"verdict":"pass"`:
   - `exit_sample`, captured before systemd collects the unit (the watcher
     sleeps 0.25 s between polls, which does not guarantee capture latency): `ExecMainCode=1`, `ExecMainStatus=77`,
     `Result=success`, `NRestarts=0`, `ActiveState=inactive`;
   - `settle.complete=true` and `settle.restarted=false` over the following
     30 seconds. The watcher checks every read through `after_sample`, including
     the final read. Only the first 20 state changes appear in `settle.changes`.
     Missing fields or a failed read invalidate the observation, even when
     the displayed changes show no restart.
   - at least one `node revoked by control plane; stopping` line, and no `node
     agent failed`, restart-counter or start-limit line;
   - `marker`: `exists: true`, `uid: 61002`, `mode: "0600"`, `node_id` equal
     to NODE.

   If the watch reports `initial=already_stopped` with `show=collected`, the
   exit status was lost (the watch started late). Record it as **not read**:
   it is not a failure of the product, and not evidence either.
5. `L revoked --wait 120`. Pass: NODE `Revoked` in both reads, and its
   `last_heartbeat` unchanged across 120 s. Keep the original three records
   together for [offline receipt review](../reports/m1-format4-2026-12-13.md#checking-the-r4-controller-records-offline).
   Use the same approved node ID for both reviews.
6. One start of the revoked agent:

   ```bash
   compose "$E/revoked-start.sh" "$M/m1f-revoked.sh" BOOT_ID=$BOOT_A RUN=$RUN NODE=$NODE MODE=start \
     "LAB_CONFIRM=--lab-confirm=start-revoked:$NODE:$RUN"
   send "$E/revoked-start" "$E/revoked-start.sh"
   ```

   It refuses unless the marker names NODE, the node unit is inactive or
   failed, and the helper is active/running. Pass: `"verdict":"pass"`:
   - `systemctl start` returned 0;
   - the exit sample is as in 4, with the main process alive at most 10 s
     (`run_ms`);
   - the same complete 30-second restart check as in step 4, including the final read;
   - exactly one revocation line and one `status=77` exit line, and no
     heartbeat, `node agent failed`, restart-counter or start-limit line;
   - the marker unchanged.

Only these marker facts leave the host: existence, owner, group, mode, inode and
`node_id`. The payload never prints the marker's other fields, a journal line,
a key or a token.

## R5. Node overview checklist (M1-06), on the installed release

Against install A in a browser through the tunnel (`https://127.0.0.1:18443/`,
with the install's `server-ca.pem` trusted only by a dedicated browser profile;
the OS trust store is not changed). Use the administrator and one viewer
account from LW1. Take each screenshot with no secret visible (no enrollment
token, password or session). Record the CP binary SHA-256 (release N's
`bin/control-plane`) next to the screenshots.

On the Mac, set the shell variables below to the reviewed values from
`m1f.conf` without executing the file. Set `TICKET_ID` in U4 to the ID
of the newly created ticket. Keep the token out of the shell.

```bash
m1_followon_admin() {
  local action=$1
  shift
  [[ $(shasum -a 256 "${SHAPEBOX_CLI:?}" | cut -d' ' -f1) == "${SHAPEBOX_CLI_SHA:?}" ]] || return 1
  "$SHAPEBOX_CLI" user "$action" --origin "${ORIGIN:?}" --ca-file "${CA_FILE:?}" \
    --state-dir "${ADMIN_STATE:?}" "$@"
}
```

| # | Check (the 6 November [node overview report](../reports/m1-node-overview-2026-11-06.md) cases) | Pass |
| --- | --- | --- |
| U1 | Hosts section (`Hosts`, `#admin-nodes`) as administrator | NODE listed with pool `lab`, state `Ready — Linux microVM checks passed`, last heartbeat, sequence and certificate expiry. The expiry is not marked `(expired)`, and the heartbeat is within 2 minutes of `m1_followon_admin nodes` |
| U2 | `Refresh hosts` twice, about 60 s apart | `Inventory refreshed.`, and the last heartbeat and sequence advance. Nothing else changes |
| U3 | `Agent-reported capabilities (not verified)` | expands to JSON as text, labelled as unverified |
| U4 | Enrollment ticket: create one (pool `lab`, lifetime 60 s), then `Dismiss ticket`, then reload | the token is shown once in `One-time enrollment token`, never in the URL or browser storage; after dismiss and reload it is gone. Then cancel it: `m1_followon_admin enrollment-ticket-cancel --ticket "$TICKET_ID" --reason withdrawn`. No screenshot shows the token |
| U5 | `Revoke host access` on NODE, then **Cancel** | `Revoke host access?` names NODE and pool `lab`. Cancel sends no request: `m1_followon_admin nodes` still shows NODE Ready. **Never press confirm here**: revocation is R4, once, at the end of install A |
| U6 | Viewer account | no Hosts controls; `GET /v1/nodes`, the ticket issue and the revoke API each return 403 |
| U7 | Desktop width and a 390×844 viewport | no horizontal overflow; screenshots of both |

Pass: U1–U7 all pass. U5's confirm is not exercised here. The 6 November run
showed it on a test VM, and R4 shows its effect on install A (through `shapebox`,
the same API). The report says so.

## Stop table

| Where | State | Settlement |
| --- | --- | --- |
| R2 1 refused | nothing changed | fix the input; same `RUN` |
| R2 2–6 failed | a machine may exist | `L delete`, `L settled`, report; do not start R3; the coordinator decides on LW2 |
| a restart `fail` | units may be restarting | read-only `observe-state.sh`; no second restart; report |
| a lost QGA reply on a mutating send | uncertain | never re-send; read the receipt directory; stop |
| R3 `fail` | an apply was accepted or changed state | **stop install A**: keep everything; a teardown decision |
| R3 `inconclusive` | nothing changed | record; skip the rest of R3 |
| R4 `revoke` `uncertain` | unknown | `L revoked`; never a second revoke |
| R4 watch `not-observed` | the watcher could not confirm exit by `WAIT_S` | `L revoked`; read-only `node-journal.sh`; report; the start step is not run |
| R4 watch or start with incomplete settlement | restart status unknown | Preserve the first and final samples, record the missing evidence and stop. Never repeat a revocation or start to fill a gap. |
| R5 a check fails | read-only (U4 leaves a ticket until cancelled) | cancel the ticket; screenshots; report |

General stops: any change of boot ID, any `4429 capacity`, a node that leaves
Ready outside R4, or a stop row of the LW1 conventions.

## Evidence and report

One report, `docs/reports/m1-follow-on-release-n-<date>.md`, against
integration, with:

- `REV_N`, `BOOT_A`, NODE, `RUN`, the composed payload hashes next to each pin
  row, and the Mac tool hash;
- R2: each step's record outcome, both `restart_at` values, the before and
  after machine snapshots, `r2.result`, and the helper case (or why it was
  skipped);
- R3: both JSON documents, their `checks`, and the changed and recorded
  digests;
- R4: the watch's `exit_sample`, `settle` and `marker`, the `revoked` record,
  and the start's JSON;
- R5: U1–U7 with the screenshots (sanitized) and the CP binary hash;
- what it does not show (above), and that it updates no tracker or register row.

Private files (sessions, CA, passwords, tickets, shapebox state) stay in
`$TOOLS/…/private/` and are never committed or quoted.

## Pins of the M1 follow-on files

**Source merge** `6568dfae1960eb329c61ad8696fcd1143a3013be`.
**Pins merge** `fef3e840963b9704bd65f6cee138a184d96b526d`. The [publication check](../reports/m1-followon-publication-2026-12-14.md#publication-on-16-december)
covers these files. All installed prerequisites still apply. The R3 observer
now refuses incomplete snapshots, including identical failures on both
reads. If the final read fails, preserve temporary objects for review.
The five digests below cover the reviewed source merge. Earlier pins
cannot authorize this revision.

Set `SOURCE_MERGE` and `PINS_MERGE` to the two commits above. From the clean checkout require all three commands to succeed.

```bash
git merge-base --is-ancestor "${SOURCE_MERGE:?}" "${PINS_MERGE:?}" &&
git merge-base --is-ancestor "$PINS_MERGE" HEAD &&
python3 -IB scripts/lab/test_m1_followon_pins.py --require-published
```

The [offline check](../reports/m1-followon-publication-2026-12-14.md)
covers the earlier payloads. If a pinned file changes, restore the
placeholders and set `AWAITING = True`. After source merge, publish the
new pins in a separate PR. Update both merge references here after it lands.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m1_followon/m1f-restart.sh` (R2, mutating) | `8c2bad5dc7ec853e807612b8b2e188eb211447665ce10c0430f18974473d2b01` |
| `scripts/lab/m1_followon/m1f-installer-negative.sh` (R3, refused mutation) | `969f138cb0a9d9bf77006e0e682766cf6de3efb05f6615c4268fad323cbe1919` |
| `scripts/lab/m1_followon/m1f-revoked.sh` (R4 watch read-only; start mutating) | `96d03b2e3b93d2eee8c8d8640c2593e825addc17799b455a12cff50b82442f18` |
| `scripts/lab/m1_followon/m1f_live.py` (Mac, shapebox) | `01079087a577a735ced0eaee1a5193fe2c3f4ea54ea89e12c17ea04bb688c474` |
| `scripts/lab/test_m1_followon.py` (fake-tree tests) | `18762d041d2bb4b0dee21e30495950a173ce785d933731ca525baeb08448fa12` |

## Historical pins from PR 1178

**Historical publication only.** The reviewed R3 source
merged in #1177 at `0857e2bb17ba7356fd33e118b2b9d48d30f73a2d`.
All five pins merged separately in #1178 at
`54c9bdc081623763980a639b056d5711487d32a6`.
The source precedes the pin publication in Git history. The previous publication (source #1073 at
`505382c842d1145806ae4014d957c1502d368ff2`, pins #1077 at
`d3639ae8a476e9598978b2a531826567899ef444`) covers the earlier files only.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m1_followon/m1f-restart.sh` (R2, mutating) | `8c2bad5dc7ec853e807612b8b2e188eb211447665ce10c0430f18974473d2b01` |
| `scripts/lab/m1_followon/m1f-installer-negative.sh` (R3, refused mutation) | `c530f60260a18d489fcc4ca208e716b4f1402b2f811a5da59c017cc968b445dd` |
| `scripts/lab/m1_followon/m1f-revoked.sh` (R4 watch read-only; start mutating) | `96d03b2e3b93d2eee8c8d8640c2593e825addc17799b455a12cff50b82442f18` |
| `scripts/lab/m1_followon/m1f_live.py` (Mac, shapebox) | `01079087a577a735ced0eaee1a5193fe2c3f4ea54ea89e12c17ea04bb688c474` |
| `scripts/lab/test_m1_followon.py` (fake-tree tests) | `135eb95b45f417501acdf004f81742062ceffde8dbd17df1fa394bdd3c29ae10` |

## Validation of this page

Checked without lab access. Each payload and the Mac tool ran on a fake tree
(`scripts/lab/test_m1_followon.py`). The R3 digest code was checked against
Go's `planHash` (`internal/serviceinstall/m1f_plan_digest_test.go`). The tools
were mutation-tested (see the PR). Not drilled.

On 14 December the format-4 adaptation passed 69 initial simulated cases and
the Go digest comparison. All 36 [offline installer tests](../../scripts/lab/test_release_n_lab02_install_v4.py)
passed under Python 3.12. They compare the service plan path, CLI,
preflight input, units, helper cgroup and bind target against the review
output. Follow-up tests verified refusal before restart when the
reviewed server CA is missing and failure when curl returns an error
alongside HTTP 200. The Mac wrappers preserved nonzero command status
and the explicit administrator connection arguments in Bash and Zsh.
Four pin tests passed in placeholder mode. Live R2–R5 remain unverified.

## Unpublished candidate hashes

At `319865b052219ce8252ab6d1cab7b8e6ee0c52ee`, R4 preserves the
failed exit when the first observation already shows automatic restart.
The fake systemd tests also cover a missing observation and a restart
visible only on the final read after the displayed history fills up.

These SHA-256 values identify the **unpublished local candidate**. Only the
[publication table](#pins-of-the-m1-follow-on-files) can satisfy P-PINS after the pins PR merges.
Recompute all five from the reviewed merge commit, including the test file.
If any changes, review the changed bytes and repeat the fake-tree checks
before preparing the separate pins PR.

| Local SHA-256 | Repository file |
| --- | --- |
| `4b421b2fb2d91fe067b4afdf0a39cd00ef45fccc6d84a9b033fcf71f537c4d8e` | `scripts/lab/m1_followon/m1f-restart.sh` |
| `8fc52e00fb6567502fde5fd0d3306a992cd5173ea05b862d7ae38d5cc52ab8cb` | `scripts/lab/m1_followon/m1f-installer-negative.sh` |
| `cb34330dfb34539acf038e76d0891895b9df1af233c9b03eff02a5bf6e12c94e` | `scripts/lab/m1_followon/m1f-revoked.sh` |
| `65802848a04315acbe48ed3e3d308cc16a1f605b175dcabe9389fe2e8cfbbd18` | `scripts/lab/m1_followon/m1f_live.py` |
| `985df0629bd519de88c254ba599a509c9f7d5fff7eb5b5028834f69cfbcd55bb` | `scripts/lab/test_m1_followon.py` |
