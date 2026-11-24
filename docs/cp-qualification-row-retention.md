# CP qualification row retention (`node_qualifications` 1,024 cap)

**Status:** investigation and design proposal. No code change. It answers the
claim in #627 ("This should be verified and tracked separately"). Read at
`0996befc` (`codex/network-retention-integration`). Where `REV_S3`
`3cadf7d1` differs, this doc says so. No lab access and no PG run was used.
Everything below comes from reading the code.

**Line numbers at `REV_S3`.** `internal/enrollment/qualification.go`,
`internal/httpapi/nodes.go` and `migrations/` are the same at `3cadf7d1`.
The node side moved after the freeze (the malformed-reply and unknown-key
changes), so at `3cadf7d1`:

| Cited here (at `0996befc`) | At `3cadf7d1` |
| --- | --- |
| `nodeclient/qualification.go:101-107` (`qualificationRefusal`) | `:86-92` |
| `nodeclient/qualification.go:283-288` (`qualificationHeartbeatError`) | `:140-145` |
| `nodeclient/qualification.go:544` / `:555` / `:558` | `:370` / `:381` / `:384` |
| `nodeclient/recovery.go:369-375` (archive cap) | `:259-265` |
| `cmd/node-agent/main.go:600` / `:630` | `:590` / `:620` (`:559` and `:568` are the same) |

The behaviour is the same at both: the 409 is non-retryable
(`nodeclient/client.go`, `Retryable` only for 429 and 5xx), so it becomes
`qualificationRefused` and then `QualificationDeferred`, and the archive
refusal is a plain error.

**Review (#628).** The runbook bound of §5 is now in
[`m5-lab02-installed-transition.md`](runbooks/m5-lab02-installed-transition.md#rev_s3-time-bound)
("CP qualification-row ceiling"). The tracker's M7-04 row and the
[soak runbook](runbooks/soak.md) now name the node-age limit. §3 and §6 were
corrected in review: the node-local cap can come first, the digest chain
alone cannot be audited once the node archives are pruned too, and a pruned
request key changes replay semantics.

## Verdict

| Claim (#627) | Verdict |
| --- | --- |
| No code or migration deletes `node_qualifications` rows | **Confirmed** |
| The CP refuses new challenges at 1,024 rows per node | **Confirmed.** It is a lifetime count over all rows of the node: every epoch, accepted, expired and retired |
| About 99 renewals a day, so the cap is reached in about 10.3 days | **Confirmed:** 10.15–10.55 days, nominal **10.3 days** after the node's first challenge |
| The node can then no longer renew | **Confirmed** for qualification. It stays `Validating` permanently and has no product path back |
| The node certificate then expires and the node is dead (M-B run 2) | **Refuted on the direct path.** The 409 is a typed deferral, the agent keeps heartbeating, and certificate rotation does not depend on qualification. **But a fatal path exists next to it** (§3): one generation change after the cap, or a CP-only fix, reaches the node-local archive cap, which makes `node-agent run` exit. The unit then crash-loops and the 1-h certificate expires, as in M-B run 2 |
| Blocks M5 | **No**, as long as W2″ to W6 finish within about 9 days of W2″'s first challenge. The `REV_S3` runbook dropped exactly that bound, on the wrong premise. This PR reinstates it (§5) |

## 1. The cap

`internal/enrollment/qualification.go` (the same at `3cadf7d1`):

- `:89-97`, in `Challenge`, under the identity lock, after the
  idempotent `request_key` lookup (`:76`):
  `SELECT count(*), bool_or(<pending>) FROM node_qualifications WHERE node_id=$1`,
  then `if count >= 1024 || pending { return ErrUnavailable }`. The count
  covers all rows of the node: every epoch, accepted, unaccepted-expired and
  retired.
- `internal/httpapi/nodes.go:475-476`: `ErrUnavailable` → **HTTP 409
  `unavailable`**. This is the same body as a stale heartbeat
  (`enrollment/qualification.go:50`), an expired or retired replayed key
  (`:82`) or a pending challenge, so an operator cannot tell them apart.
- There is no SQL constraint. Migration `0006` has no CHECK on the number of
  rows. Nothing deletes a row: `grep DELETE FROM node_qualifications` finds
  nothing in code, migrations or scripts. Outside tests and docs, the table
  is named only in `internal/enrollment` (the `INSERT`, the acceptance and
  retirement `UPDATE`s), `internal/machines` (reads only), migrations
  `0006`–`0008` (schema and the inventory view) and three lab read scripts.
  No `cmd/` admin tool, r4 or the purge tool touches it, and its FK to
  `nodes` has no `ON DELETE`. `qualification_recovery.go:100` only
  sets `retired_at`. `docs/operator/nodes.md:363` documents "never deletes
  these rows" as a property. `build-execution.md:284` listed the limit back in
  M1 ("Safe retention remains necessary … 1,024 qualification rows/node").
- #557 and #577 (`36399907`, `f5950659`) changed only `internal/hostruntime`
  and `internal/localhelper`. They prune the **helper's** lane journal and
  network pool. They do not touch the CP table or the node agent's own
  `qualification-history`. The G8 probe (#485, `m5_continuity.py`) keeps a
  32-entry history of **guest** HMAC challenges. It does not depend on CP
  rows.

### What happens at the cap (today, and at `REV_S3`)

1. Renewal 1,025: `prepareQualificationLocked` archives progress 1,024
   (`nodeclient/qualification.go:558`, `accepted_renewal`), makes a new key
   and posts the challenge. The CP answers 409.
2. `qualificationRefusal` (`:101-107`) maps a non-retryable 4xx to
   `qualificationRefused`. `qualificationHeartbeatError` (`:283-288`) wraps it
   as `QualificationDeferred`. `main.go:568/600` treats it as an accepted
   heartbeat. The log says: `Qualification refused by control plane; not
   Ready, repeating the same request at the next heartbeat: qualification
   challenge refused by control plane (HTTP 409)`.
3. On every later heartbeat the agent sends the same key, which is refused
   again. No new row and no new archive are written.
4. `RotationDue`/`Rotate` (`main.go:559`, `rotation.go:265-283`) run before
   the heartbeat and never consult qualification. `enrollment/rotation.go`
   has no row cap. **The certificate keeps rotating.**
5. Within 15 minutes of the last acceptance (`qualification.go:165`), the CP
   shows `Validating`. Every reader that requires `node_inventory.state='Ready'`
   or a current qualification refuses: admission, restart, delivery,
   checkpoint resume and transition, snapshot and publication restore, guest
   exec, discovery and resource capacity.
6. Nothing ends this state. `qualification-recover` retires a row but does
   not delete it, so retired rows still count. The only ways out are a manual
   `DELETE` (forbidden) or re-enrolling, which gives a new node ID. For the
   node's identity, that makes the cap permanent.

## 2. Renewal cadence and days to the cap

- The acceptance is valid for 15 min (`qualification.go:165`).
- The agent renews when `now + 1 min ≥ ValidUntil`
  (`nodeclient/qualification.go:555`). It checks once per loop iteration, and
  there are 30 s (`main.go:30`) after each iteration's work.
- So the next challenge comes 14 min 0–32 s after acceptance, and the
  challenge to acceptance takes the smoke time S.
- Observed at M-B (`m5-node-renewal-crash.md` §1):
  - acceptance 09:58:33.28Z, next challenge 10:12:44.24Z, which is
    14 min 10.96 s;
  - S was 16.56 s (09:58:16.72 → 09:58:33.28).
  - So one cycle is **≈ 867.5 s ≈ 14.46 min**, which is **≈ 99.6 rows a day**.
- **1,024 rows × 867.5 s = 10.28 days.** The bounds are 856 s (10.15 d) and
  890 s (10.55 d).

Every renewal is one row: each accepted renewal makes a new key (`:558-566`),
and each new key is one `INSERT`. A replayed key inserts nothing.

These make the cap come sooner:

- each generation change (a handoff or an upgrade);
- each recovery;
- each failed or expired renewal (a new key once the old progress is
  resolved);
- a heartbeat that answers `linux_smoke_current=false` while an acceptance
  is still valid. The agent then renews on every iteration (`:555`), and a
  sustained mismatch would fill the table in hours.

The count is **per node ID, for the node's whole life**. It is not per boot,
release or install. An in-place upgrade (`docs/operator/upgrade.md`) keeps
the node ID and therefore its count.

Storage: each receipt can be up to 32,768 bytes (`AcceptQualification`), so a
node can add up to ≈ 3.2 MB a day.

## 3. The second cap: node-local `qualification-history`

`internal/nodeclient/recovery.go:369-375` (`:259-263` at `3cadf7d1`):
`archiveQualification` refuses to write a new archive once
`<state>/qualification-history` holds 1,024 entries. Each renewal and each
generation change writes one archive (`qualification.go:544`, `:558`).
Nothing prunes this directory.

The refusal is a **plain error**, not a typed deferral. It comes back from
`prepareQualificationLocked` through `qualify`, and
`qualificationHeartbeatError` passes it through unchanged. `main.go:630`
then returns it because it is neither accepted nor retryable. The agent
**exits 1**. The next start finds the same full directory and exits again,
until systemd's start limit stops the unit. Rotation stops, and the 1-h
certificate expires. That is **the M-B run 2 shape**.

In the common case this cap trails the CP cap by one renewal: the archive
of progress 1,024 is written as entry 1,024 just before the CP refuses
challenge 1,025. So the node defers instead of dying.

That order is not guaranteed. Every superseded key is archived, but only a
key whose challenge was issued has a CP row. So archives = CP rows − 1 +
(key-only archives). A key-only archive is written when the generation
changes while the progress holds only a key (the challenge was refused, for
example a stale-generation 409, or the CP was unreachable). Each such
archive moves the node-local cap one renewal **ahead** of the CP cap, and
then the fatal cap is hit first. Explicit retirement
(`qualification-recover`, `recovery.go:206`) also writes an archive, so at
the node-local cap the recovery command fails too.

Three paths reach it:

- **Key-only archives before the CP cap** (above). The renewal that would
  create key m archives key m − 1, and it is refused once (m − 2) + k ≥
  1,024. With k ≥ 1 key-only archives the node exits at the renewal for key
  1,026 − k, which is at or before the CP-cap renewal (key 1,025; the archive
  runs before the challenge), instead of deferring.
- **A generation change after the CP cap.** Progress 1,025 has only a key. A
  new generation archives it (`:544`) as entry 1,025, which is refused. The
  node dies.
- **A CP-only fix.** Renewal 1,026 needs archive 1,025, which is refused. The
  node dies about 10.3 days after enrollment instead of going `Validating`.
  **The CP fix must not ship without the node-local fix.**

## 4. Who needs old CP rows (retention constraints)

| Reader | Needs |
| --- | --- |
| `nodes.qualification_id` FK (`0006:23`) and every `JOIN … q.id=n.qualification_id` | The current row |
| `Challenge` idempotence (`:76`), `QualificationStatus`/`RetireQualification` (`qualification_recovery.go:31`) | The row of the key the node holds. The node holds one key, always its newest. With no row, recovery ends typed as `qualificationRecordMissing` / `errQualificationKeyUnknown` (`recovery.go:272-289`). That is safe, but it needs inspection, so the newest rows must never be removed |
| `restart_generation.go:26` | The newest accepted row per `(node, generation_sha256)` |
| `reboot_ownership.go:49`, `checkpoint_transition_preparation.go:140` | At least one accepted row per `(node, generation_sha256, receipt->'host_generation')`, **retired rows included** |
| Multi-generation v3 completeness (`design/multi-generation-reboot-contract.md` §4, Proposed) | `DISTINCT generation_sha256` of accepted rows per old boot, retired and expired rows included. One anchor per generation keeps that set unchanged |
| `observe-qualification.sh:591-593`, `observe-terminal.sh:81` | The newest **40** rows (`ORDER BY issued_at DESC LIMIT 40`) and the pending ones (`LIMIT 8`). A keep window smaller than 40 only shortens their output, but the runbook compares these rows across windows, so keep at least 40 |
| Node-local `qualification-history` | No product reader: only `archiveQualification` itself (replay check) and the lab `service_split_smoke.py` read it |
| Audit and reports | Old receipt bodies are referenced in reports only by values captured at the time. No reader joins an old challenge ID |

## 5. Impact on `REV_S3` and M5

- `REV_S3` `3cadf7d1` has the same code (`count >= 1024` at `:95`, archive cap
  at `recovery.go:259`, the same cadence). The defect is in the frozen release.
- **The runbook's premise is wrong.**
  - `m5-lab02-installed-transition.md` ("REV_S3 time bound", `:7159` at
    `0996befc`) drops the 10-day window from D.7 "for W2″–W6", because #557
    and #577 removed the lane-journal ceiling.
  - `m5-rev-s-review.md:1242` concludes the same ("is **not** needed").
  - Both analyses covered only the helper's journal and pool. The CP row cap
    binds at the same time (1,024 renewals, about 10.3 days from W2″'s first
    challenge). So does the node-local archive cap.
- **The M5 plan.**
  - W2″ installs a fresh node with a new node ID, so its count starts at 0.
  - W2″ → W5″ is about 1 day of windows. The critical path is about
    3.5–4 working days (the runbook's REV_S3 "Wall time" table).
  - W6 revokes the node and tears it down (M5-H7, §M).
  - No M5 doc plans a soak on this install. The only soak is M7-04 (on lab
    hosts, "at least 72 h", `docs/runbooks/soak.md:233`). That is about 300
    rows, under the cap, if the soak node is fresh.
  - So the W2″ node **does not reach the cap during M5** unless W6 slips past
    about 10 days after W2″. W2′'s D.7 (22 Nov 15:07Z) to M-B's revoke
    (23 Nov 20:54Z) took about 30 h.
- **Required runbook correction (docs only, no re-freeze), added by this
  PR** (runbook "REV_S3 time bound", "CP qualification-row ceiling"):
  - W6's revoke must happen within **9 days** of W2″'s first challenge
    (≈ D.7). That is about 900 rows (908 at the fastest 856 s cycle), with
    1.15–1.55 days of margin.
  - Every window's A that runs later than D.7 + 9 d is a stop.
  - The bound does not reset at W4″'s handoff. It counts rows, and the
    handoff adds rows.
  - Without it, a long M5 stall becomes a permanently `Validating` node. Any
    generation change after that point (H.2) would crash-loop it.
- **Outside M5:** every node running the current code fails about 10.3 days
  after its first challenge. The M7-04 multi-day soak ("at least 72 h",
  `docs/runbooks/soak.md`) fits only if every node it uses is less than about
  9 days past its first challenge **at the soak's end**: a 72-h soak needs
  nodes enrolled at most about 6 days before it starts, and an in-place
  upgrade does not reset the age. It also blocks any long-lived install. The
  fix must land before then. The soak runbook and the tracker's M7-04 row
  now say so.

## 6. Proposal

### Options

| Option | Verdict |
| --- | --- |
| **A. CP retention of superseded rows with continuity anchors, plus node-local archive retention** | **Recommended** |
| B. Per-epoch cap (`count … AND epoch=$current`) | **Rejected.** The CP epoch moves only on a generation change (`store.go:294`) or a certificate recovery (`certificate_recovery.go:241`). Renewals on one generation share an epoch, so the cap is still reached after 10.3 days |
| C. Rolling-rate cap (for example ≤ 256 new challenges per 24 h) instead of a lifetime cap | Useful **with** A, as the abuse bound the lifetime cap was standing in for. On its own the table still grows without bound |
| D. Longer acceptance validity | Only postpones the cap, and weakens readiness freshness. Rejected |

### A.1 CP side (new migration plus `Challenge`)

`Challenge` runs the prune inside its own existing transaction (the one that
inserts the new row), under the identity lock it already holds. It runs after the idempotent key lookup and before the count.
A row is removed only if **all** of these hold:

1. it is not `nodes.qualification_id`. Check this explicitly: the FK would
   otherwise fail the whole challenge;
2. it is not among the node's **40 newest** rows by `issued_at`, `id`. The
   node only ever holds its newest key, and the observe scripts read the
   newest 40 rows (§4). (16, #557's value, would also be safe for the
   product, but would shorten the runbook's observations);
3. it is settled. It is accepted, or it is unaccepted and expired. A pending
   row is never removed;
4. its newest timestamp (`accepted_at`, `expires_at`, `retired_at`) is more
   than **24 h** old. This is the same diagnosis margin as #557;
5. it is not an **anchor**. An anchor is the newest accepted row
   (retired rows included) for each distinct
   `(generation_sha256, receipt->'host_generation')` of the node. That keeps
   the results of `restart_generation.go:26`, both `EXISTS` checks and the v3
   `DISTINCT` set unchanged;
6. it is not retired. Retired rows are rare (one per operator recovery) and
   are recovery evidence, kept like #557's fences.

**Continuity record: tombstones, not only a chain.** A digest chain alone
is not enough (review, #628):

- An auditor can recompute a chain only from the removed rows' fields. A.2
  prunes the node-local archives too, after 24 h, so after both prunes no
  copy of those fields is left, and the chain cannot be checked against
  anything. It would only prove that *something* was removed.
- Removing a row also frees its `(node_id, request_key)`. Today a replayed
  expired or retired key gets `ErrUnavailable` (`:82`); after a prune the
  same key would get a **new** row. The node never replays an old key in
  normal operation (rule 2 keeps its newest), but a rolled-back or restored
  state directory would. The invariant "one key, one challenge, forever"
  should not depend on that.
- `QualificationStatus` (`qualification_recovery.go:31`) for a pruned key
  would answer "no row", which the node reports as `qualificationRecordMissing`
  ("another or restored control-plane database"). That message would be
  wrong.

So the prune moves each removed row into a narrow
`node_qualification_tombstones(node_id, id, request_key, epoch,
generation_sha256, receipt_sha256, issued_at, expires_at, accepted_at,
valid_until, retired_at, removed_at)` table: everything except the receipt
body (up to 32 KiB, nearly all of the bytes), with `UNIQUE(node_id,
request_key)` and `UNIQUE(node_id, id)`. That is about 250 bytes a row, or
about 25 KB a node a day.

- `Challenge` looks up the key in both tables. A tombstoned key answers
  `ErrUnavailable`, as for an expired key today.
- `QualificationStatus` reports a tombstoned key as typed "pruned", so the
  node does not claim another database.
- The `count >= 1024` backstop counts only `node_qualifications`.
- An audit can check a report's captured challenge ID and receipt hash
  against the tombstone.
- The per-node chain over the tombstones in `issued_at, id` order is then
  optional, as tamper evidence. It can be recomputed from the tombstones.
- Tombstones still grow (about 9 MB a node a year). Their own retention, if
  it is ever needed, is a later decision that keeps the key uniqueness.

The prune and the tombstone inserts commit in the same transaction as the
new row's `INSERT`.

**Backstops and limits:**

- Keep `count >= 1024` as a backstop.
- Answer it with a typed `qualification_history_full`, not the shared
  `unavailable`, so the operator can tell why.
- Add C's rolling-rate limit, with its own code. Both are non-retryable
  4xx, so the agent defers on them (`qualificationRefused`), and neither must
  share a body with `unavailable`.
- Bound each prune to at most 64 rows so the lock hold stays short. Steady
  state removes about one row per challenge.

**Crash safety.** It is all one PG transaction under the node's identity
lock, the `nodes` row `FOR UPDATE` (`enrollment/rotation.go:16`
`lockIdentity`). That lock serializes with heartbeat, rotation, accept,
retire and revocation, so a crash rolls back everything, tombstones
included. A replayed key is the newest row (rule 2) and never a victim, so
idempotence holds, and a tombstoned key stays refused. The readers in
`internal/machines` run in other transactions and read only the current row
or anchors. Anchors are computed under the same lock as every acceptance, so
the set cannot change during the prune. A reader's statement sees the
table either before or after the delete, and both give the same answer.

The same `nodes` row lock is also taken by machine paths (admission's
`FOR UPDATE SKIP LOCKED` at `internal/machines/admission.go:212`, the
checkpoint cancel, cleanup and recovery paths). A long prune would make
admission skip the node and delay those paths, so the 64-row bound matters.
Use a bounded `DELETE … WHERE id IN (SELECT … LIMIT 64) RETURNING *` into
the tombstone insert, not a scan of the whole history.

### A.2 Node side (`archiveQualification`, `qualification-history`)

- Mirror #557: before writing an archive, remove archives that meet all of
  these:
  - more than 24 h old;
  - not among the 16 newest;
  - not the key being archived (a replayed identical write must still
    succeed);
  - not the current progress's key.
- Fsync the directory after the removals.
- Make the cap refusal a typed `QualificationDeferred` (a
  `qualificationRecoveryRequired`-style error) instead of a plain error. A
  full directory must never make `node-agent run` exit. This is the same
  lesson as #596.
- A CP retention summary is not needed on the node. The CP tombstones
  (A.1) are the durable record of removed challenges. The node keeps its
  recent archives only for replay and diagnosis.

### Tests

- PG: 1,250 and 2,100 simulated renewals per node, with the count never above
  about 100 + 40 + anchors (one day of renewals plus the keep window).
- PG: anchor preservation for each reader in §4, with mutants that drop each
  rule.
- PG: tombstones hold every removed row's fields, and the chain (if kept)
  is recomputable from them.
- PG: a replayed key at the boundary, and a replayed **tombstoned** key
  (refused, no new row); `QualificationStatus` of a tombstoned key is typed.
- PG: the prune holds the `nodes` lock for a bounded time with 1,024 old
  rows present (the upgrade case: the first challenges after the upgrade
  prune 64 rows each).
- Node: 1,100 archives, then a renewal and a generation change, with no exit.
- Node: key-only archives before the CP cap (§3) do not make the node exit.
- Node: an identical replay of a pruned-neighbour archive.

### Where it lands

- **After `REV_S3`, in the next release. No re-freeze.** M5's install lifetime
  is about 1–4 days against a 10.3-day cap, and §5's bound covers the margin.
  A re-freeze would repeat G12, `REV_T3` and the audits for no M5 benefit.
- A.1 and A.2 **must ship together** (§3).
- They must land before M7-04's soak or any install meant to run longer than
  about 9 days.

## Open questions for the reviewer

- Is it acceptable to remove receipt bodies older than 24 h on the CP when an
  anchor and a tombstone (with the receipt hash) are kept? The alternative is
  archiving the bodies to a cold table. Review (#628): tombstones are needed
  either way, for key uniqueness and status answers.
- Should the keep-count and 24-h rules be shared constants with #557's helper
  prune, so all three stores keep the same window? Review (#628): share the
  24 h; the CP keep-count should be at least the observe scripts' `LIMIT 40`,
  while the node and helper can keep #557's 16.
