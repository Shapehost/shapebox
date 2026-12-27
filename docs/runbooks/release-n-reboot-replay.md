# LW13: real host reboot and power loss of lab02, with replay and reboot inventory

**NOT DRILLED.** [L13 remains held](../plans/completion/delegation.md#l13).
This procedure grants no authority to power cycle, retire or collect.
Offline components have fixture evidence. The installed procedure credits no
register row. It is the LW13 procedure of the
[lab evidence plan](../lab-evidence-plan.md#group-a-release-n-on-lab02): one hard
power loss of lab02 under install A, then the observations of what survived, what
is refused, and the typed reboot inventory of the old fleet root.

It is **destructive** for install A. Every checkpoint stranded by the reboot stays
refused and held (multi-generation reboot steps 3+ are not built:
[why](m5-lab02-installed-transition.md#why-lab02-must-not-reboot)), so the install
goes to LW14 afterwards. Nothing here is a cleanup.

## What this window closes, and what it does not

| Register row | LW13 result | Remainder |
| --- | --- | --- |
| [SEC-15](../security/findings-register.md#sec-15) | **part**: "a real host reboot on a lab host", the remainder of its report (`docs/reports/sec-15-grant-replay-restart-2026-11-27.md:512-513`): grants recorded before the power loss, replayed after it, refused at expiry (403). This does **not** exercise generation binding or the durable one-shot journal replay through the helper: an expired grant is refused before either (see [R.5](#r5-replay-and-refusal-checks)); F-EXEC's `exec-result` read (R.5 row 4) is the journal evidence | the grant kinds with no restart-replay test yet (same report, §6) stay source work |
| [OPS-20](../security/findings-register.md#ops-20) | **part**: the power-loss drill on a single host, recorded with `cmd/lab-resilience-drill` | the drill as specified needs the CP outside the powered-off host (`docs/runbooks/resilience-drills.md:63`); on install A the CP runs on lab02. Full credit needs [part P](#part-p-optional-power-loss-of-a-second-node-lab03) on lab03 (H-VM2) |
| [BRW-18](../security/findings-register.md#brw-18) | **part**: the reboot windows (a file transfer in flight at the power loss; journal state after boot) | the crash and malformed-journal cases are LW2 |
| [CKP-33](../security/findings-register.md#ckp-33) | **part**: active-I/O crash consistency of a running machine's disks across a real power loss | helper and ownership interruption boundaries are LW5 |

Also recorded, without closing anything: installed evidence for the CKP-06
inventory adapters (#680, #719 and P1 if release N has it), and for the
multi-generation refusal (`reboot_registration_v3_unsupported`).

It does **not** show: cold recovery from an old-boot checkpoint pair (gated on
CKP-10 Q6, decided 2026-12-05: not until the reboot contract review), any restore of old RAM, cross-host failover, or a
second reboot before retirement completes.

## What must survive, and what must be refused

| Must survive the power loss | Source of the expectation |
| --- | --- |
| every fsynced helper journal record (exclusive create, data fsync, directory fsync; a failed write never decodes) | `internal/hostruntime/journal.go:225-260` |
| one-shot exec and file records on the workspace (not tmpfs), so an identical request returns the recorded result or an `intent_without_result` tombstone | [SEC-15 report §1](../reports/sec-15-grant-replay-restart-2026-11-27.md#1-how-a-helper-refuses-reuse-of-a-signed-grant) |
| the node identity, the CP database, every machine, checkpoint and reservation row; nothing marked stopped or deleted | `docs/runbooks/resilience-drills.md:72-78` |
| the stopped machine's disks; the suspended checkpoint's artifacts (held, not usable) | same |

| Must be refused after the boot | Source |
| --- | --- |
| a start, exec or file grant recorded before the power loss: after R.3's ≥ 5 minutes off it has expired (start and exec grants live at most 90 s, file-stream grants 30 s: `internal/executiongrant/grant.go:30`, `internal/executiongrant/file_stream.go:21`), so the helper answers **HTTP 403** at grant verification, before any generation check or journal read (`internal/localhelper/runtime.go:246-248`, `internal/localhelper/runtime_exec.go:45`, `internal/localhelper/runtime_file.go:45`). The generation-binding 409 (`internal/localhelper/runtime.go:257`, `internal/localhelper/runtime_exec.go:56`, `internal/localhelper/runtime_file.go:56`) needs an unexpired grant, which no replay after this fault can carry; it stays source-test evidence | as cited |
| any expired grant, before any journal read | `internal/executiongrant/grant.go:215` |
| a transition preparation grant (its in-memory session is gone) | `internal/hostruntime/checkpoint_transition_launch_linux.go:210` |
| resume of the stranded local-only checkpoint, with no silent cold boot | `docs/runbooks/resilience-drills.md:79-80` |
| reboot inventory of a root holding provenance captures, without CKP-06 P1 (`qualification_provenance_history`) | `internal/hostruntime/reboot_inventory.go:183`; [design](../design/reboot-inventory-remaining-families.md#summary) |
| an unfinished guest file operation (`unfinished_guest_file`) | `internal/hostruntime/reboot_inventory.go:156` |
| any transition family (`transition_history_cross_generation`) and any version 3 registration (`reboot_registration_v3_unsupported`) | `internal/hostruntime/reboot_inventory.go:29`, `internal/hostruntime/reboot_v3.go:30` |

A refusal in the second table is a **pass** of that row. An acceptance of any of
them is a finding: stop, preserve, report.

## Prerequisites

### Windows and state

| ID | Prerequisite |
| --- | --- |
| P-LW12 | LW12 passed, or the coordinator deferred LW12 in writing (the plan allows LW13 first). LW1–LW11 that ran on install A are closed with their reports |
| P-SHAPE | install A was installed with [H-N2](release-n-lab02-install.md#c1-install-shape-decisions-h-n2) (1) services enabled, (2) the data XFS as `data_dir`, (3) `reboot_recovery` present. With any of them otherwise, this page measures an operator restart or an unmounted root; the report must say which, and the R.6 inventory cannot run |
| P-P1 | CKP-06 P1 in release N (see the [LW1 note](release-n-lab02-install.md#what-rev_n-must-contain)); in progress in #756 (open, partial), not merged on 27 November. Without it, R.6 records the `qualification_provenance_history` refusal and stops there |
| P-BOOT | lab02 is on `BOOT_A` (LW1), with no reboot since |
| P-REL | install A runs release N unchanged |

### Human inputs

| ID | Decision | Needed by | Form |
| --- | --- | --- | --- |
| **H-PWR** | Authorize hypervisor power control of lab02 (UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83`) for this window: `virsh destroy` and `virsh start` on the parent, nothing else on the parent ([scope](resilience-drills.md#scope-and-authority)) | R.3 | `authorize destroy+start of cb9d447f… for LW13` in writing, with the window |
| **H-R13** | Go-ahead for the typed reboot retirement and storage collection of the fixtures (R.6; it acknowledges process loss and deletes the retired machines' disks) | R.6 | `go` per machine, or `skip` (the fixtures then stay fenced for LW14) |
| H-VM2, H-PWR for lab03 | only for [part P](#part-p-optional-power-loss-of-a-second-node-lab03) | P | as the plan |
| H-WIN | window approval | A | brief |

### Source and tool prerequisites

| ID | Item | State |
| --- | --- | --- |
| S-1 | `reboot-inventory-inspect --request --request-sha256 [--registration-output --current-observation --current-observation-sha256 --registration-id --graph-output] [--deadline]` (root, read-only diagnostic) | exists: `cmd/reboot-inventory-inspect/main.go:47-56`; `--deadline` 1 s..10 min, default 120 s (`:56-57`). **Not in the release** (`internal/releasebuild/build.go:32`): built from `REV_N` in the [LW1 B.1](release-n-lab02-install.md#b1-build-and-sign-release-n-mac) container (linux/amd64, beside `guest-bootstrap`), its hash recorded there and pinned by G-R5 |
| S-2 | `node-agent reboot-observe\|reboot-confirm\|reboot-retire\|reboot-retire-prepared\|reboot-receipt\|reboot-collect\|reboot-collect-receipt --config [--operation\|--registration --registration-sha256]` | exists: `cmd/node-agent/main.go:105`, `cmd/node-agent/reboot_retirement.go:15-20` |
| S-3 | `vmctl user recovery-root-register --request --input --input-sha256`, `reboot-retire --project --machine --registration --acknowledge-process-loss`, `reboot-collect … --acknowledge-storage-loss`, `reboot-collect-repair --operation --generation`; every one also needs `--request` and the `--origin`/`--ca-file`/`--state-dir` set | exists: `cmd/shapebox/user.go:67`, `cmd/shapebox/user_reboot.go:23-38`; `--request` is required (`cmd/shapebox/user_reboot.go:39`) |
| S-4 | `vmctl user node-maintenance-plan --node`, `machines`, `status`, `resume`, `exec`, `exec-result`, `nodes` | exists ([resilience drills, common procedure](resilience-drills.md#common-procedure)) |
| S-5 | `go run ./cmd/lab-resilience-drill template m7-host-power-loss` and `validate RECORD.json` | exists: `cmd/lab-resilience-drill/main.go:31`, `:42` |
| **G-R1** | [Offline request composition](../design/reboot-request.md) binds the reviewed observation, lane and full owner roster. Require an authenticated control-plane export, independent reconciliation, protected publication and inspected binary pins. | **partial** |
| **G-R2** | **Pre-fault journal inventory.** A read-only payload listing every file under the fleet workspace with size, mode, link count and SHA-256 (no content), run before R.3 and after R.4. With P1 the inventory graph's raw-record hashes can stand in for the after-reading, not for the before-reading | [Descriptor capture and offline comparison](../reports/s26-journal-compare-2026-12-14.md#descriptor-capture-on-27-december) use supplied identities. Live targeting and both installed captures remain open. |
| **G-R3** | **Grant replay payload.** Root-only. It resubmits to the helper socket exactly one request recorded before the power loss (the node's `command-inbox/<op>.command.json` and its grant: `internal/nodeclient/commands.go:29`), prints the HTTP status and body length, and never sends anything not recorded before R.3. Expected 403 (expired grant) | **gap** |
| **G-R4** | **Crash-consistency observer.** Read-only for the original: `FICLONE` the retained data disk of the running fixture into a lab scratch directory, `e2fsck -n` the clone and read the writer's acknowledged prefix (the writer acknowledges only after both disk records are synced: `scripts/lab/checkpoint_io_reliability_fixture.py:1-5`). Never mounts or opens the original for write | [Synthetic image checks](../reports/s26-clone-observer-2026-12-14.md) passed. Kernel cloning passed on lab02 XFS with synthetic images. The installed caller and retained workload disk still need verification. |
| G-R5 | Pins PR for G-R1–G-R4 and the S-1 binary | gap |

## Conventions and pre-checks

As [LW1 conventions](release-n-lab02-install.md#conventions) and LW1
[A](release-n-lab02-install.md#a-pre-checks-every-lw1-sitting) (post-D pass),
with one change: the boot-ID stop is lifted **only** between R.3 and R.4, where
the boot must change exactly once.

Parent commands are limited to `virsh domuuid`, `virsh domstate`, `virsh destroy`,
`virsh start` for UUID `cb9d447f…`, the read-only `parent-observe.py` and the
QGA runner. A domain name is always re-resolved to the UUID first.

## R.0 Drill record and inventory before

```bash
go run ./cmd/lab-resilience-drill template m7-host-power-loss > "$E/drill-record.json"
"$V" user node-maintenance-plan "${C[@]}" "${A[@]}" --node "$NODE" > "$E/maintenance-baseline.json"
"$V" user nodes "${C[@]}" "${A[@]}" > "$E/nodes-before.json"
```

Record `revision` = `REV_N` (the field accepts exactly 40 lowercase hex:
`internal/resiliencedrill/record.go:47`) and `environment` (lab02 single host,
CP co-located, `BOOT_A`); every binary hash goes in the evidence index, not in
`revision`. Then `observe-state.sh`, `parent-before.json`,
`node-agent reboot-observe --config <installed node config>` through a
read-only payload (the old generation, saved as `$E/generation-before.json`),
and G-R2's initial inventory (`$E/journals-baseline.json`). Preserve both
baseline files separately from the final pre-fault captures in R.1.

## R.1 Fixtures (on install A, minimal template)

| Fixture | State at R.3 | For |
| --- | --- | --- |
| F-RUN | running, the fsynced two-disk writer of `checkpoint_io_reliability_fixture.py` active | CKP-33 |
| F-CKP | one suspended local-only checkpoint | stranded checkpoint |
| F-STOP | stopped, with disks | retained disks and refusal of ordinary start across the boot change |
| F-EXEC | on F-RUN: one completed `exec` with an `exec-v2-…` request name, result read | idempotent replay |
| F-FILE | on F-RUN: one file upload in flight at R.3 | BRW-18 |
| F-GRANT | G-R3's recorded request(s): one start, one exec, one file command | SEC-15 |

Before admission, verify that install A's capacity (LW1 C.1) covers all
three machines (F-RUN, F-CKP and F-STOP), their concurrent operations,
checkpoint storage and existing reservations. F-EXEC, F-FILE and F-GRANT
do not add machines. If capacity is insufficient, stop and report.
Do not change capacity inside the window. Fixture creation
follows the [Linux user workflow](linux-user-workflow.md) commands and its
pass rules.

Once the fixtures are in place, capture the final plan.

```bash
"$V" user node-maintenance-plan "${C[@]}" "${A[@]}" --node "$NODE" > "$E/maintenance-before.json"
```

Verify that F-RUN is running, F-CKP's checkpoint is local-only and F-STOP
is stopped. Record the writer's durable acknowledgment and F-EXEC's result.
Confirm that the F-FILE client has sent at least one chunk and remains open.
Capture G-R2 again as `$E/journals-before.json` and independently record its
SHA-256. Account for intervening writes through R.3. Stop before the fault
if the capture is incomplete or a fixture leaves its required state.

## R.2 Last checks before the fault

Fresh LW1 A.1 (Mac power), the gate closed, H-PWR in hand, the time recorded.
If anything changed since R.1 (a machine left its state, a renewal failed), stop
before R.3: nothing has been lost yet.

## R.3 Power loss (H-PWR)

On the parent, as root, for the exact UUID only:

```bash
virsh domuuid agents-cloud-m0-02                     # must print cb9d447f-5fc1-4e42-9358-4db0d7925d83
virsh domstate cb9d447f-5fc1-4e42-9358-4db0d7925d83  # running
date -u +%FT%T.%NZ; virsh destroy cb9d447f-5fc1-4e42-9358-4db0d7925d83; echo "destroy_exit=$?"
virsh domstate cb9d447f-5fc1-4e42-9358-4db0d7925d83  # shut off
```

`virsh destroy` is a hard power-off with no guest shutdown. Record
`fault_injected_at`. Keep lab02 off for **at least 5 minutes**
(`docs/runbooks/resilience-drills.md:70`). While it is off, from the Mac: the CP
is unreachable (it runs on lab02), so nothing is read from it. Record
`power_off_proof`: both `domstate` lines, the destroy exit and the parent's
libvirt log lines for the domain in the window.

```bash
date -u +%FT%T.%NZ; virsh start cb9d447f-5fc1-4e42-9358-4db0d7925d83; echo "start_exit=$?"
```

Record `fault_cleared_at`. Never `virsh reset`, `reboot`, `undefine` or any other
domain; never touch lab01 (`7d884427…`) or the parent's services.

## R.4 After boot: survival and the new generation

Wait for the QGA agent (no SSH). Then, read-only:

1. `observe-state.sh`: a new boot ID ≠ `BOOT_A` (record `BOOT_B`;
   `boot_ids`); PostgreSQL active; the data XFS mounted `rw`; with H-N2 (1) the
   CP, helper, node and network units active without an operator start. If a
   unit did not start, record its state and stop: starting it by hand changes
   what this window measures, and is a separate coordinator decision.
2. `node-agent reboot-observe`: the new generation, with `BootID = BOOT_B` and
   the same `MachineIDHash`; save `$E/generation-after.json`.
3. `"$V" user nodes`: NODE leaves Ready (its qualification is bound to the old
   generation) and comes back Ready only after a new qualification on the new
   generation. Record both times.
4. `node-maintenance-plan` (`plan_after`): F-RUN ambiguous or reboot-fenced,
   never stopped or deleted; F-CKP's checkpoint stranded, never durable; all
   reservations held.
5. Capture G-R2 again (`$E/journals-after.json`). Bind `before_sha256` to
   the exact R.1 inventory, preserve the after-file digest independently
   and [compare the two captures](../reports/s26-journal-compare-2026-12-14.md).
   Review changes and any in-flight writes independently. Every regular file present
   before R.3 is present with the same SHA-256, except records whose writer was
   mid-write at R.3; each of those must be absent or truncated so it never
   decodes, never a different decodable record.

### Local object-store fixture after reboot

For a lab that uses the local object store, record its state after each
boot. The fixture has previously [remained stopped after reboot](../reports/lab02-reboot-149-2026-11-17.md).
Use the reviewed [fixture script](../../scripts/lab/prepare_local_object_store.py)
from the source root in the pinned guest as root through QGA.

```sh
python3 -B scripts/lab/prepare_local_object_store.py --verify-existing
```

Record the exit status and compare the returned lab and boot ID with
the current guest and `BOOT_B`. Accept only exit zero with
`state=verified_existing`. An inactive or missing fixture blocks tests
that need it. Preserve the refusal and the original startup observations.
Do not start, enable or reprovision the fixture during the read-only
reboot check. If a separate window permits reactivation, record the
operator action separately and repeat the check. The `restarted=false`
field describes only the verifier.

The [offline checks](../reports/s39-object-store-readiness-2026-12-14.md)
cover the local listener and mounts. Before relying on the bucket, obtain
the separate authenticated bucket HEAD result as in the
[earlier restoration](../reports/m5-checkpoint-resume-ack-recovery-2026-11-15.md).
Keep credentials out of evidence.

## R.5 Replay and refusal checks

Each check is one request. None is retried.

| # | Check | Pass |
| --- | --- | --- |
| 1 | G-R3: the recorded **start** grant resubmitted | 403 `invalid start grant` (expired); never a new runtime |
| 2 | G-R3: the recorded **exec** grant | 403 `invalid exec authority` (expired); never a second execution in the guest |
| 3 | G-R3: the recorded **file** grant | 403 `invalid file authority` (expired) |
| 4 | `vmctl user exec-result` for F-EXEC's request | the recorded result, unchanged |
| 5 | `vmctl user resume` of F-CKP's checkpoint | refused; F-CKP stays suspended and charged; no cold boot |
| 6 | F-FILE's state | the CP row is pending or unknown, never completed; the node's file journal has the intent with no result, or a tombstone (BRW-18) |
| 7 | `vmctl user start` of F-STOP, after NODE is Ready again | refused on the changed generation. Verify F-STOP stays stopped with its disks held and no new runtime |
| 8 | G-R4 on F-RUN's retained data disk | the clone passes `e2fsck -n`; every acknowledged writer record up to the last acknowledgment is present and intact (CKP-33) |

Checks 1–3 and 5 are SEC-15 and the drill's "resume is refused without a silent
cold boot". Checks 1–3 show only that a pre-fault grant is refused at expiry
after a real power loss; a 409, a recorded receipt or any 2xx on them is
unexpected (a 2xx is a finding). Record them as expiry evidence, never as
generation-binding or journal-replay evidence. Check 7 exercises the [generation check](../../internal/machines/restart_generation.go).
A Ready node does not make an old generation eligible for ordinary restart.
The [control-plane test](../../internal/machines/node_upgrade_facts_integration_test.go)
pairs this refusal with a successful unchanged-generation control. Stop on
any unexpected acceptance. Keep the old disks intact.

## R.6 Reboot inventory and typed retirement

1. G-R1 writes the request from `generation-before.json`, the CP rows and the
   complete set of held owners including F-RUN, F-STOP and F-CKP. Reconcile
   all other owners against installation history before recording `REQUEST_SHA`.
   Stop on omissions or ambiguity. Inventory inclusion grants no permission
   to retire or collect a machine.
2. Read-only inspection:

   ```bash
   reboot-inventory-inspect --request <request.json> --request-sha256 "$REQUEST_SHA" --deadline 120s
   ```

   Without P1: expected refusal `qualification_provenance_history`. Record it
   and **stop R.6 here** (pass of that refusal row; no retirement is possible).
   With P1: expected a graph, or a typed refusal naming a family. A refusal
   naming `unfinished_guest_file` is expected while F-FILE's intent exists; one
   naming `transition_history_cross_generation` would mean install A ran a
   transition, which no LW window does: stop and report.
3. With a graph, and with H-R13 `go`: the registration export
   (`--registration-output --current-observation generation-after.json
   --current-observation-sha256 … --registration-id …`), then
   `vmctl user recovery-root-register --request lw13-$DAY-root --input … --input-sha256 …`,
   `node-agent reboot-confirm --config … --registration … --registration-sha256 …`,
   `vmctl user reboot-retire --request lw13-$DAY-retire-<m> --project … --machine F-RUN --registration … --acknowledge-process-loss`,
   `node-agent reboot-retire-prepared --config … --operation …` (the plain
   `reboot-retire` is unsuitable when the inventory takes long; the 442922 plan
   measured 34.7 s), `node-agent reboot-receipt --operation …`.
   An uncertain outcome is read back with `reboot-receipt` or
   `reboot-collect-receipt` and never resent under a new request name.
4. Include F-CKP in inventory and exclude it from retirement and collection.
   Keep the stranded checkpoint fenced and charged for LW14. Preserve any
   typed refusal of the complete inventory. Never omit an owner to obtain a graph.
5. Retire every owner on a root before collecting any of them. The root
   containing F-CKP cannot meet this condition. Keep storage held there.
   A successful collection rehearsal needs a separately reviewed eligible
   root and explicit H-R13 approval for each affected machine.
6. On that eligible root, check the [collection prerequisites](../checkpoint-reboot-retirement.md#authority)
   before each admission. Require the current completed retirement receipt,
   a fresh registration confirmed within 30 seconds for the same node, root
   and old generation, and a byte-identical selected-owner subgraph.
   Stop on outstanding operations, unsupported network records or cross-owner
   references. Only then use `vmctl user reboot-collect … --acknowledge-storage-loss`
   and `node-agent reboot-collect --operation …`. Verify the collection receipt
   and storage accounting before proceeding.

Pass: each typed step returns its receipt; the CP releases only the covered
compute at retirement and only the collected storage at collection
([accounting](../checkpoint-reboot-retirement.md#journal-and-accounting-boundaries)).

## Part P (optional): power loss of a second node, lab03

With H-VM2 (lab03 joined to install A as node B) and H-PWR extended to lab03,
the drill can run as specified: A = lab03 (the CP is on lab02, outside A),
B = lab02. Same R.0–R.5 on lab03's fixtures, plus the drill's "while A is off"
rows, read from the CP during the outage: nothing marked stopped or deleted,
nothing relaunched on B, reservations held. Only part P gives `plan_during`. A
publication restore (`publication_restore`) needs H-OBJ; without it that
evidence key is `not_run` and the record cannot be `passed`.

## Stop and settlement

| Where | Stop when | Settlement |
| --- | --- | --- |
| R.0–R.2 | any fixture not in its state; a failed renewal; H-PWR missing | before the fault: typed stop/delete of the fixtures as in the workflow runbook, or keep them for a later LW13 |
| R.3 | `domuuid` differs; `destroy` or `start` fails or is uncertain | do not retry; read `domstate`; report. A domain left off is the coordinator's decision, never a second command by the operator |
| R.4 | a unit not started; the boot ID unchanged or changed twice; a journal record changed to another decodable value | stop, preserve, report; no manual start |
| R.5 | any acceptance of a refused row (a new runtime, a second execution, a resumed stranded checkpoint, a cold boot) | **finding**: stop, preserve every file, do not continue to R.6 |
| R.6 | an unexpected refusal, an uncertain step | read back the receipt; never a new request name; stop |

A second reboot before R.6 completes invalidates its authorization
([accounting](../checkpoint-reboot-retirement.md#journal-and-accounting-boundaries));
treat any unplanned boot change as a stop.

## Evidence

One report `docs/reports/release-n-lw13-<date>.md`, the drill record (after
`lab-resilience-drill validate`), and a sanitized evidence index:

- `revision`, `environment`, `fixture_inventory_before`/`after`,
  `duplicate_runtime_check` (common keys), `power_off_proof`, `boot_ids`
  (`BOOT_A`, `BOOT_B`), `plan_during` (part P only, else `not_run`),
  `plan_after`, `checkpoint_resolution` (F-CKP stays refused and held),
  `publication_restore` (part P with H-OBJ only);
- the two generations, R.0 baselines, final pre-fault plan, G-R2's final
  before/after inventories, their digests and reviewed differences;
- each R.5 row's request, status and body length (never the grant bytes);
- the R.6 refusal or the graph SHA-256, registration and receipts;
- the H-PWR and H-R13 answers verbatim, and every parent command with its time.

The drill verdict is `failed` or `aborted` if any refused row was accepted, any
cleanup could not be verified, or part P did not run (the single-host record
lacks `plan_during`): validation then reports the record as incomplete, which is
the honest result for OPS-20 on one host.

## Teardown

None in LW13. Install A, F-CKP's fenced checkpoint and any fixture not collected
in R.6 go to [LW14](../lab-evidence-plan.md#group-a-release-n-on-lab02) (revoke,
then the CKP-02 teardown). Nothing is deleted to make a check pass.

## Validation of this page

Checked without lab access: every `path:line` citation was read in the tree at
`996f27c4` and checked with the `internal/docscheck` citation logic (re-read
at `41da46d4` by the independent review of #766, 27 November); each
`vmctl`, `node-agent` and `reboot-inventory-inspect` command and flag was read
in the source. The offline composer, inventory comparison and scratch observer have partial fixture evidence. Installed capture, replay, clone verification and reviewed pins remain open. No reboot drill has run.
