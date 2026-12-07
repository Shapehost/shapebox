# Checkpoint damage diagnosis

Status: slice S1 of the [damaged checkpoint design](../design/checkpoint-damaged-recovery.md)
(register [CKP-10](../security/findings-register.md#ckp-10)). This page describes only
what exists in source: a **read-only** diagnosis of a checkpoint that a resume could not
use, its record, the operator read and the configured periods. Nothing here fences,
recovers, collects or disposes of a checkpoint. A damaged checkpoint stays held exactly
as before: every hold and reservation stays, and the tenant still sees the machine
`resuming` (the tenant states and actions are slice S2).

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
| `checkpoints[].tenant_notice` | What slice S2 will show the tenant: the class-level `reason` and `disk_data_preserved` |
| `policy` | The configured periods below |

The design's tenant-visible reasons are `artifact_damaged` (D1, D2), `artifact_missing`
(D3 with a missing object), `artifact_unreadable` (D5), `legacy_checkpoint` (D6) and
`integrity_suspect` (D4, D7, a D3 with only an extra name, and an unclassified damaged
ownership journal). `old_boot_checkpoint` is reserved: old-boot recovery waits for the
reboot contract review (§6 Q6).

To match a node log line to a record, look up the machine of the resume operation and
read its diagnoses; `challenge_id` is the challenge the node logged.

## Retention

Diagnoses are never updated or deleted: the table refuses UPDATE, DELETE and TRUNCATE
(SQLSTATE `23514`). The owner decision Q4d keeps them at least one year and for the life
of the machine row; nothing prunes them today.

## Configuration

The optional `checkpoint_damage` object of the control-plane configuration holds the
periods of §6 Q4 in seconds. An omitted field keeps the decided default. The control
plane refuses to start with a value outside the bounds.

| Key | Default (decision) | Bounds | Used by |
| --- | --- | --- | --- |
| `operator_disposal_min_age_seconds` | 604800, 7 days (Q4a) | 1 to 90 days | operator disposal, slice S5 |
| `forensic_hold_seconds` | 2592000, 30 days (Q4b) | 1 to 365 days | D4/D7 forensic hold, slice S5 |
| `operator_plan_expiry_seconds` | 900, 15 minutes (Q4c) | 60 to 3600 | operator disposal plans, slice S5 |
| `record_retention_seconds` | 31536000, 1 year (Q4d) | 1 to 10 years | the floor for any later pruning |
| `d5_diagnoses` | 3 (Q4e) | 2 to 10 | `d5_persistent` |
| `d5_spacing_seconds` | 600, 10 minutes (Q4e) | 60 to 86400 | `d5_persistent`, and the minimum time between two diagnoses of one checkpoint |

Typed damaged collection has no minimum age (Q4a), so it has no key. Only the D5 rule
and the spacing act in S1; the other periods are read by the later slices named above.
