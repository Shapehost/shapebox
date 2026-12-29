# Checkpoint damage diagnosis and fence

Status: slices S1 and S2 of the [damaged checkpoint design](../design/checkpoint-damaged-recovery.md)
(register [CKP-10](../security/findings-register.md#ckp-10)). This page describes only
what exists in source: a **read-only** diagnosis of a checkpoint that a resume could not
use, its record and the operator read (S1); the **damage fence** a project writer asks
for, the tenant states `checkpoint_damaged`, `checkpoint_lost` and
`awaiting_operator_disposal`, and the platform-account attribution while an operator is
awaited (S2); and the configured periods. Nothing here recovers, collects or disposes of
a checkpoint: every disk and checkpoint hold stays until a later slice's receipt (cold
restart S3, typed damaged collection S4, operator disposal S5). There is no reset (owner
decision Q2).

## When a diagnosis runs

A node's resume delivery fails, the node's `Inspect` of the resume fails, and the node
asks for a refusal probe (`/v1/nodes/checkpoints/refusal-probe`). When the helper answers
that probe with no observation (the checkpoint failed both the integrity inspector and
strict verification), the node asks the control plane for a **damage probe** of the same
resume (`/v1/nodes/checkpoints/damage-probe`). The control plane issues one only when:

- the resume is the machine's current one and still pre-claim (checkpoint `resuming`,
  compute held), as for the refusal probe;
- no refusal observation is recorded for it (a refusal the helper answered is not damage
  evidence);
- the last diagnosis of the checkpoint is at least the D5 spacing old (default 10
  minutes), and fewer than 64 are recorded.

The node sends the challenge and its grant (scope `linux_checkpoint_damage_probe`) to the
helper route `checkpoints/damage-probe`. The helper admits the probe as it admits the
refusal probe: the resume's warm route must be this command's own, the owner must have
no other checkpoint activity, and no other route of the owner may be pending. One
difference ([CKP-117](../security/findings-register.md#ckp-117)): the probed checkpoint's
own publication metadata does not have to read, because a missing or corrupt manifest, an
extra entry or a damaged ownership journal is often the damage being diagnosed. That
exception covers only that checkpoint, at its manifest pin, while no resume or
transition record names it; every other record of the owner is read as strictly as
before. The admission sweeps no orphan temporaries and writes nothing. Under the owner's lifecycle lock the helper
observes the five publication objects, `.provenance.json`, `.ownership.json`, the
publication directory and the source owner's retained disk pair, derives the class
(D1–D7, `intact` or `unclassified`) and answers. The node posts the diagnosis to
`/v1/nodes/checkpoints/damage-observed`; the control plane records it once.

The node logs one `checkpoint_damage_probe` line per attempt with `checkpoint_id`,
`operation_id`, `outcome` and, once diagnosed, `class`. Outcomes: `observed`,
`not_due` (409: inside the spacing, or no longer pre-claim), `unsupported` (an older
control plane), `cp_unavailable`, `binding_mismatch`, `helper_unavailable` (an older
helper, or a diagnosis that did not finish inside the 30-second window),
`invalid_observation`, `observation_refused` and `acknowledgment_mismatch`. The helper
logs `checkpoint_damage_probe` with `outcome=observed` and the class, or
`outcome=unavailable`. Neither log line carries a path, an inode or errno text.

The diagnosis never changes the delivery's result, the machine, the checkpoint or any
hold.

### Checking a disk preservation report

The helper prefers the source owner's complete pair. When it cannot use
that pair, the control plane checks both checkpoint disk observations
against the pinned manifest before reporting that disk data survived.
Both files must be distinct, regular, owned by root, mode 0600 and have
one link. Each size and digest must match. When publication records
exist, both file identities must also match those records. A legacy D6
observation supplies only the expected sizes and digests. Never recreate
missing publication records. D4 and D7 allow only the source owner's pair.

A contradictory fallback report is invalid. The node can send a corrected
report while the same challenge remains valid. Preserve the records and
holds. A preservation notice alone gives no authority to restart.

### Large disks

A diagnosis hashes every publication object and the source owner's disk pair in full,
under the owner's lifecycle lock, and must answer inside its 30-second window. A disk of
tens of GiB cannot be hashed in one window, so the hashing is incremental: each call
hashes until five seconds before its deadline, keeps the partial SHA-256 state in the
helper's memory, and the probe answers `helper_unavailable`. The node asks again after
its 60-second spacing and the next call resumes from the saved offset; a large disk
therefore needs several attempts before its first diagnosis is recorded. The saved
state is bound to the file's device, inode, size, mode, owner, group, link count, mtime
and ctime, so any change to the file starts its hash over; only files whose ctime is at
least one second old are saved; entries expire after an hour, at most 64 are kept, and
nothing is written to disk (a helper restart starts over). The lifecycle lock is held
for one bounded call at a time, never for the whole hash, and the node holds its
delivery lock only for the probe it is waiting on.

## Fence

A damaged ownership journal puts the checkpoint on a separate operator-only
hold (Q10). The admin summary shows `journal_hold` for a listed checkpoint
even after later diagnoses. Preserve records and reservations. Do not repair
or dispose of objects automatically. No release procedure is authorized.
The hold suppresses the recovery offer and prevents new damage fences.
Once the diagnosis commits, the control plane skips the held resume on
delivery and rejects new resume grants, refusal probes and late resume
or refusal results. A grant already signed can remain valid until expiry.
The read-only damage endpoint still accepts valid observations. Normal
delivery no longer triggers automatic probes for this checkpoint.

When there is no journal hold and the latest recorded diagnosis of a held resume has a damage class (D1–D7; never
`intact`, never `unclassified`), a project writer (owner, admin or operator) may fence
it:

```
POST /v1/projects/<project>/machines/<machine>/checkpoint-damage-fence {"key": "<idempotency key>"}
```

The web UI shows it as **Stop held resume — damaged checkpoint**. It is admitted only
while the resume is the machine's current, pre-claim resume with its compute held, no
refusal observation, no abort and no earlier fence. A D5 read failure is fenced only
once it is persistent (§6 Q4e: the configured number of diagnoses, each the configured
spacing after the one before, all unreadable for the same objects and errno classes);
until then the machine stays held and the UI says the checkpoint is checked again. The
answer carries the operation, the class-level reason and whether disk data is preserved,
never the diagnosis. The fence is idempotent by key; a second fence of the same resume
is refused (409).

The node delivers the fence from its own queue (`/v1/nodes/checkpoints/damage-fence-next`,
then `-authorize` and `-complete`), with a 30-second grant of scope
`linux_checkpoint_damage_fence` bound to the fence operation. The helper
(`checkpoints/damage-fence`, through the same damage admission as the probe):

1. re-runs the diagnosis under the lifecycle lock and requires exactly the same
   observations (everything but the time). Changed damage refuses: a new diagnosis is
   needed;
2. requires the resume pre-claim: no resume, abort or cold record for it, no launch
   marker, no checkpoint deletion in progress, and an ownership journal in phase
   `source_exited` revision 1;
3. requires the checkpoint's own host and boot (no old-boot fence, §6 Q6);
4. publishes `persistent-checkpoints/<resume>.damage-fenced.json` and answers its
   receipt.

From then on the owner refuses every resume, abort, cold recovery, transition launch and
other legacy mutation. A helper of an older release refuses the unknown record, and so
does the reboot inventory: an owner with a fence is not registrable after a reboot until
a later slice adds its adapter (fail closed). A lost response is recovered by exactly one
lookup (`checkpoints/damage-fence-lookup`); a re-delivered command answers the helper's
own receipt.

Before granting a fence, accepting its first receipt or transferring
storage charges, the control plane checks the stored command against the
locked checkpoint and machine assignment. It derives the reason, disk
preservation and disposal requirements from the diagnosis. If the stored
fields disagree, preserve the records for operator review. An exact replay
of a completed receipt can still confirm the earlier outcome.

On completion the control plane cancels the resume, releases its compute (as an abort
does), keeps every disk and checkpoint hold, and records a `machine.checkpoint_damaged`
event on the fence operation. The machine shows:

| Observed state | Meaning | Tenant action in S2 |
| --- | --- | --- |
| `checkpoint_damaged` | An authentic disk pair exists (§2.3) | Delete, if the bytes wait for an operator (below); cold restart is slice S3 |
| `checkpoint_lost` | No authentic disk pair exists | Delete, if the bytes wait for an operator; otherwise none until S4 |
| `awaiting_operator_disposal` | The tenant deleted it; a platform operator must remove the held bytes (S5) | None |

A completed **D4 or D7** fence (a substituted inode or directory, changed metadata, or an
invalid provenance record) is a security incident (owner decision Q5): the control
plane records a `checkpoint.damage.incident` audit event (actor `system`
`control-plane`, details: checkpoint, class, node and the node's mode before) and, when
the node was `active`, cordons it (a maintenance transition of source
`checkpoint_damage` by the user who requested the fence). A cordoned node takes no new
placement or runtime state; stop and delete still work. Review the host, then lift the
cordon through the capacity configuration, as for any maintenance.

The tenant sees the class-level reason (`artifact_damaged`, `artifact_missing`,
`artifact_unreadable`, `legacy_checkpoint`, `integrity_suspect`) in
`checkpoint_damage` of the machine list, in the fence operation's observed state and in
the event; never a class, path, inode, errno or CKP-12 text (Q1).

## Quota while awaiting an operator

The bytes of a D4, D6 or D7 checkpoint, and of a D3 with an unexplained extra name, wait
for a platform operator. A project writer's `checkpoint-delete` of such a fenced machine
records the deletion and moves the machine to `awaiting_operator_disposal`. From then on
the machine's checkpoint-bound holds (its machine reservation, checkpoint reservations,
cold-recovery source disks and resume copy holds) are charged to the **platform
account**, not the project's quota (owner decision Q7): the project's admissions no
longer count them. The rows stay unreleased, so node and fleet capacity still count
them, and the ordinary machine delete still refuses while a checkpoint hold remains
(§4.2): no deletion receipt stands for storage an operator still holds. The holds are
released only by the operator disposal's receipt (S5). Snapshots, publication staging
and restore references stay the tenant's.

A delete of a fenced typed class (D1, D2, D3 without a foreign name, D5) is refused until
the typed damaged collection (S4).

The operator read lists each fence of the machine in `fences[]`: its class, reason,
state and `quota_attribution` (`project` or `platform`).

## Reading diagnoses

A platform administrator reads the recorded diagnoses of one machine:

```
GET /v1/recovery/checkpoint-damage/<machine id>
```

Project members, including owners and operators, are refused (403): a diagnosis holds
object identities and errno classes that tenants never see. The answer lists up to 256
diagnoses, newest first, and one summary per checkpoint:

| Field | Meaning |
| --- | --- |
| `diagnoses[].diagnosis` | The full diagnosis: per-object state, expected and observed identity, errno class of an unreadable object, hashed extra names, the source pair status, the ownership phase |
| `checkpoints[].latest_class` | The class of the newest diagnosis |
| `checkpoints[].d5_persistent` | Whether a read failure is persistent under the configured rule (§6 Q4e) |
| `checkpoints[].recovery_source` | `owner_disks` when the source owner's pair matches the manifest, `checkpoint_disks` when the checkpoint's own root and data were read intact and the class is not a tamper signal, empty when no authentic pair exists |
| `checkpoints[].tenant_notice` | What the tenant is shown: the class-level `reason` and `disk_data_preserved` |
| `fences[]` | The machine's damage fences with class, reason, state and quota attribution. See [recovery history](#recovery-history-after-a-restart) for startup states. |
| `fences[].retention_reasons` | Current database references for an applied recovery. Omitted when none are reported. |
| `policy` | The configured periods below |
| `cleanup_hold` | A separate hold for a direct delete, if present. It identifies the checkpoint and delete operation and gives the inspection deadline. |

For `cleanup_hold`, `pending` means the control plane is waiting for
an observation. `expired` means the reply window closed without one.
Both states retain the disks. A recorded observation adds its class
and recording time. The state is `journal_hold` for a damaged ownership
journal and `recorded` for other damage. Journal damage requires
operator review. None of these states permits disposal or a restart.
The resume diagnosis page limit does not hide this hold.
If the retained suspension command, receipt or operation IDs disagree,
the report returns a conflict. Preserve the checkpoint and its reservations
while investigating the discrepancy. A failed report cannot clear a hold.

The design's tenant-visible reasons are `artifact_damaged` (D1, D2), `artifact_missing`
(D3 with a missing object), `artifact_unreadable` (D5), `legacy_checkpoint` (D6) and
`integrity_suspect` (D4, D7, and a D3 with only an extra name). `old_boot_checkpoint` is reserved: old-boot recovery waits for the
reboot contract review (§6 Q6).

To match a node log line to a record, look up the machine of the resume operation and
read its diagnoses; `challenge_id` is the challenge the node logged.

## Retention

Diagnoses are never updated or deleted: the table refuses UPDATE, DELETE and TRUNCATE
(SQLSTATE `23514`). The owner decision Q4d keeps them at least one year and for the life
of the machine row; nothing prunes them today.

## Configuration

The optional `checkpoint_damage` object of the control-plane configuration holds the
periods of §6 Q4 in seconds. An omitted field keeps the decided default. The decided
values are **floors** (a plan expiry is a ceiling): configuration may lengthen a waiting
period or a retention, or shorten a plan's life, never weaken a decision. The control
plane refuses to start with a value outside the bounds.

| Key | Default (decision) | Bounds | Used by |
| --- | --- | --- | --- |
| `operator_disposal_min_age_seconds` | 604800, 7 days (Q4a) | 7 to 90 days | operator disposal, slice S5 |
| `forensic_hold_seconds` | 2592000, 30 days (Q4b) | 30 to 365 days | D4/D7 forensic hold, slice S5 |
| `operator_plan_expiry_seconds` | 900, 15 minutes (Q4c) | 60 to 900 | operator disposal plans, slice S5 |
| `record_retention_seconds` | 31536000, 1 year (Q4d) | 1 to 10 years | the floor for any later pruning |
| `d5_diagnoses` | 3 (Q4e) | 3 to 10 | `d5_persistent` and the fence of a read failure |
| `d5_spacing_seconds` | 600, 10 minutes (Q4e) | 600 to 86400 | `d5_persistent`, the fence of a read failure, and the minimum time between two diagnoses of one checkpoint |

Typed damaged collection has no minimum age (Q4a), so it has no key. The D5 rule and the
spacing act in S1 and S2; the other periods are read by the later slices named above.

## Pending recovery

A node that supports fencing may be unable to recover a machine.
Current clients omit `checkpoint_damage_recovery`. Never add it manually
to a heartbeat. The control plane requires numeric version 1 for both
admission and preparation. A lost capability keeps an admitted operation
pending with its reservations intact. Keep the existing assignment
suspended and preserve its records. There is no installed launch action.

## Recovery history after a restart

The administrator report keeps the fence and its recovery operation ID.
Use the fence state to interpret the startup history.

| State | Meaning |
| --- | --- |
| `recovery_pending` | The recovery operation is pending. This includes a startup result awaiting application. |
| `recovery_applied` | The control plane verified the recorded startup and applied it. This history remains after shutdown. Check current machine state separately. |
| `recovery_unverified` | The operation or its application evidence could not be verified. Preserve the records and reservations for operator review. |

A renewed grant for a completed recovery stop requires the original
request, applied report, matching runtime times, completion and retained
disk charges. An existing receipt can still replay without issuing a new
grant. If local evidence changes during a retry, keep both sides of the
record for investigation. The server may already have completed the stop.
None of these states authorizes deletion or overrides a journal hold.

The private direct-delete inspection retains disk reservations even if
the inspection times out. A damaged ownership journal requires operator
review. Preserve the journal and the original records. There is no
automated disposal path for this hold. Live inspection delivery remains
disabled.

### Why disks remain held

A verified recovery can still have an unfinished earlier resume. If
`resume_receipt_missing` appears, keep the checkpoint and source disks.
An accepted fence, successful recovery startup and completed stop do
not supply the original resume receipt. Never manufacture a receipt.

`stop_unconfirmed` means the current machine lacks a matching completed
stop in the report. `owner_changed` means the recovery no longer matches
the current assignment. Other entries identify activity such as a
snapshot or publication restore, transfer, terminal session, transition,
recovery, reboot registration or qualification. Check both ends of a
restore before investigating a retained reference. The report shows
no peer identifiers.

Check earlier checkpoints on the same machine for `resume_retirement`,
`resume_disposal`, `ordinary_disposal` and `ordinary_cleanup`. A successful
recovery can leave these operations unfinished. A recorded refusal ends
the pending retirement. It does not release the checkpoint.

`publication_collection` identifies an active collection of a publication
from this machine. `stop_pending` and `delete_pending` identify unfinished
machine operations. `exec_retirement` means the helper has yet to
acknowledge retirement of an execution. Check the original operation
records before retrying any work.

An empty list cannot authorize collection. The helper must independently
check its live work, pinned objects and ownership journal. Preserve every
operator and forensic hold.

Compare the assignment ID, epoch, machine generation and node generation
when investigating `owner_changed`. The recovery operation ID can stay
the same even when the assignment changes. A missing or malformed reboot
registration expiry keeps the `reboot` reason visible. Use the original
UTC registration record for review.

If the helper refuses a stop retry after a disk change, preserve both
disks and the original journal. Keep the machine held. Restarting the
helper cannot recreate the evidence it held in memory.
