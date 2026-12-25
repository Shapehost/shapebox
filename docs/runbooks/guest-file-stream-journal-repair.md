# Guest file-stream journal repair (BRW-80)

Use this procedure when guest file transfers on one machine are refused
because its file-stream journal holds an entry the engine never writes. It is
the operator repair that [BRW-80](../security/findings-register.md#brw-80)
asked for (owner decision, 5 December 2026). It runs as root on the node that
hosts the machine, while the machine runs.

The repair never deletes anything. It moves exactly the entry, or the whole
transfer, that the guest reports into the guest's quarantine, after it has
written durable evidence of what it moved. The guest prunes the quarantine 7
days after the transfer is finished (`QuarantineRetention`, from
[#897](https://github.com/Shapehost/shapebox/pull/897)).

## What blocks a machine, and what does not

The guest engine keeps one staging allowance per machine: one live transfer
at a time. A transfer gives the allowance back when it is committed or
released. These states hold it:

| State | Holds | Clears by |
| --- | --- | --- |
| A live transfer (reserved, staged, prepared, releasing) | the machine's allowance | commit, release, or the sweep after `expires_at` + 15 min |
| A held fault (`held_pending`, `held_payload`, `damaged`, `torn_entry`) | the machine's allowance | release of that transfer or the sweep; no operator action |
| An uncertain PUT whose payload is still in staging (for example, the guest exited before recording a refusal) | the machine's allowance | nothing yet ([BRW-37](../security/findings-register.md#brw-37)) |
| An uncertain PUT whose payload has left staging (published, or the publish may have happened) | **only its own transfer** | nothing: every operation on that transfer stays refused |
| A repair-kind fault (`unknown_entry`, `unsafe_entry`, `unreadable_record`, `foreign_record`, `missing_intent`, `inconsistent`) | every Prepare on the machine | **this procedure** |
| `quarantine_full` | recovery of that transfer | the prune, when the evidence ages |

If a PUT encounters an existing name, the engine verifies the staged
payload identity before recording a [`target_exists` refusal](../security/findings-register.md#brw-83).
A later lookup or Prepare can finish releasing that staging space after a
crash. The existing workspace entry stays untouched. An existing name
alone cannot establish what happened to a transfer without a recorded
refusal. Preserve its journal and payload.

Since BRW-80's scoped hold, an uncertain PUT whose payload has left staging no
longer blocks other transfers. A torn `commit.json` after a publish is reported
as `inconsistent`, entry `commit.json`; it also holds only itself. You may
still move it with this procedure, as a whole transfer, to clean the journal.

A journal record with duplicate JSON keys or unexpected field casing is
`unreadable_record`. This includes nested fields in commands, descriptors and
receipts. A partial write that already contains a duplicate key also needs
review. Check the named transfer and its workspace before choosing an entry
or whole-transfer repair. An unreadable commit receipt alone cannot establish
whether publication occurred.

If pruning reports unreadable **quarantine evidence**, preserve the evidence
and the associated object for investigation. This procedure only moves
objects from the active journal. See the [filesystem checks](../reports/s19-transfer-endpoint-recovery-2026-12-14.md#ambiguous-journal-records-after-reopen).

## Before you start

- You are root on the node. The command talks only to the helper's root-only
  operator socket (`recovery.sock`, beside the helper socket, mode 0600).
  There is no grant and no network route.
- The machine is running. Find its start operation and command hash as for
  `shapebox node runtime-recover`: `OP` is the running start operation of the
  machine, and the command hash is in the helper's fleet journal (`$WS` is
  the helper's workspace):

  ```bash
  CFG=/etc/shapebox-services/helper.json
  CMD_SHA=$(jq -r .command_sha256 "$WS/fleet/$OP.json")
  ```

- No other file-stream call may run on the machine at the same moment. If one
  does, the helper answers 409; wait and run the same command again.

## 1. Diagnose (read-only)

```bash
shapebox node file-stream-repair --helper-config "$CFG" --operation "$OP" --command-sha "$CMD_SHA"
```

The output is one JSON report. `faults` lists every fault in the journal
(at most 32; `truncated: true` means there are more). Each fault has a
`transfer_id`, an `entry` and a `kind`. An entry the command cannot name back
exactly (not 1 to 128 printable ASCII bytes) is shown without `entry`. A fault
without `transfer_id` is an entry at the top of the journal; see
[Limits](#limits).

Only the six repair kinds above can be repaired. For a held kind, release the
transfer or wait for the sweep instead.

## 2. Dry run

Pick a new repair ID, 32 lowercase hex characters, and keep it for this
repair, including every retry:

```bash
REPAIR_ID=$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')
```

To move one entry, pass the `transfer_id`, `entry` and `kind` exactly as the
diagnosis printed them. To move the whole transfer, leave out `--entry` (do
this when the fault has no `entry`, for `inconsistent` with entry
`commit.json`, and when several entries of the transfer are bad):

```bash
shapebox node file-stream-repair --helper-config "$CFG" --operation "$OP" --command-sha "$CMD_SHA" \
  --transfer "$TRANSFER" --entry "$ENTRY" --kind "$KIND" --repair-id "$REPAIR_ID" --dry-run
```

The report's `plan` is the evidence the repair would write: the object type
(`file`, `dir`, `symlink` or `other`), mode, size, device and inode, and a
SHA-256 for a regular file up to 64 MiB. A dry run changes nothing.

## 3. Repair

Run the same command without `--dry-run`. A success prints the report with
`applied: true` and the recorded `plan`. The command exits non-zero on any
refusal, and on a repair that was not applied.

If the answer is lost (timeout, helper restart), run the same command with the
**same** `--repair-id`. A repair that already moved its object reports it
again; one that stopped after its evidence finishes the move. Never pick a new
repair ID to retry, and never reuse one for another repair: the guest finds a
repair ID only in the quarantine of the transfer it names, so the same ID on
another transfer is not refused.

## 4. Check

Diagnose again. An entry move can leave the transfer with the next fault. For
example, after a bad `allocated.json` moves, its `prepared.json` no longer
fits, and the transfer is reported `inconsistent` without an entry. Repair
that as a whole transfer with a new repair ID. When the diagnosis lists no
repair kind, new transfers on the machine proceed. A moved final record or
payload leaves its transfer `damaged`: it can be released, never advanced.

A transfer moved whole is refused for good under its ID (`operator_repaired`
from Prepare, Lookup and Release), so a late retry of its command can never
start it again. Its commands expire within 10 minutes anyway.

## Refusals

The guest checks the target again under its journal lock before it moves
anything. A refusal changes nothing and returns the transfer's current fault.

| `refusal` | Meaning | Next |
| --- | --- | --- |
| `not_found` | the journal does not hold the transfer | diagnose again |
| `diagnosis_changed` | the transfer's current fault is not the target (another kind or entry, a held fault, or no fault) | diagnose again; use the current fault |
| `entry_absent` | the fault names an entry that is not in the transfer (for example a `commit.json` already in the quarantine) | move the whole transfer |
| `repair_id_reused` | this repair ID already recorded another target of the same transfer | use a new repair ID for the new target |
| `object_changed` | the object is not the one this repair ID recorded | stop and report; something else changed the guest |
| `quarantine_full` | no room for evidence | wait for the prune, then retry |

The helper answers 400 to a request that is not a repair kind or not an exact
single entry name (no `/`, `..`, spaces or control bytes), and 409 when the
machine is not running under that start operation, a file-stream call is
already running, or the guest returned no report (for example its quarantine
directory is not a private directory: nothing moved; inspect the guest).

## What the repair never does

- It never deletes. It renames the object into
  `/data/.agents-cloud-file-stream-quarantine/<transfer>/operator_<entry|transfer>.<repair-id>`
  and writes `…<repair-id>.json` evidence first.
- It never follows a link, never leaves the guest filesystem and never touches
  `/data/workspace`, so a file an uncertain PUT may have published stays.
- It never moves a held fault, an uncertain transfer without a repair-kind
  fault, or anything the current diagnosis does not name.

Keep the printed reports in the incident record: the guest's evidence is
pruned with its quarantine.

## Limits

- An entry at the top of the journal that is not a transfer directory (a
  fault without `transfer_id`) cannot be repaired by this command.
- The machine must be running; the journal lives in the guest's `/data`.
- An uncertain PUT whose payload is still in staging keeps the machine's
  allowance and is not repair-kind
  ([BRW-37](../security/findings-register.md#brw-37)).
- The procedure has unit, race and hostile-path tests only. It is not yet
  drilled on an installed host.

## Code

- Guest engine: `internal/guestfilestream/operator_repair_linux.go` (repair,
  diagnosis, evidence), `internal/guestfilestream/engine_linux.go` (scoped
  hold), `internal/guestfilestream/quarantine_prune_linux.go` (prune).
- Wire: `internal/guestfilestreambridge/wire.go` (operation `repair`).
- Host: `internal/hostruntime/file_stream_repair.go`,
  `internal/localhelper/operator_file_stream_repair.go`,
  `cmd/shapebox/file_stream_repair.go`.
