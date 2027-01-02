# CP qualification row retention (`node_qualifications` 1,024 cap)

**Status:** investigation and design proposal (#628). It answers the claim
in #627 ("This should be verified and tracked separately"). Read at
`0996befc` (`codex/network-retention-integration`). Unpinned `path:line` citations name current lines (re-mapped since 2026-12-06 with `scripts/ci/doc_citations.py` and by hand); a citation written `path:N` at `<commit>` keeps that commit. Where `REV_S3`
`3cadf7d1` differs, this doc says so. No lab access and no PG run was used for
§1–§6. Everything there comes from reading the code. **A.1 (the control-plane
part) is implemented for the release after `REV_S3`**, migration `0069`; see
[Implementation of A.1](#implementation-of-a1) (#632). A.2 (the node-side
archive) is implemented too, in [Implementation of A.2](#implementation-of-a2)
(#633). The two ship in the same release (§3).

**Line numbers at `REV_S3`.** `internal/enrollment/qualification.go`,
`internal/httpapi/nodes.go` and `migrations/` are the same at `3cadf7d1`.
The node side moved after the freeze (the malformed-reply and unknown-key
changes), so at `3cadf7d1`:

| At `0996befc` (this doc's original base) | At `3cadf7d1` |
| --- | --- |
| `nodeclient/qualification.go:101-107` at `0996befc` (`qualificationRefusal`) | `:86-92` at `3cadf7d1` |
| `nodeclient/qualification.go:283-288` at `0996befc` (`qualificationHeartbeatError`) | `:140-145` at `3cadf7d1` |
| `nodeclient/qualification.go:544` at `0996befc` / `:555` at `0996befc` / `:558` at `0996befc` | `:370` at `3cadf7d1` / `:381` at `3cadf7d1` / `:384` at `3cadf7d1` |
| `nodeclient/recovery.go:369-375` at `0996befc` (archive cap) | `:259-265` at `3cadf7d1` |
| `cmd/node-agent/main.go:601` at `0996befc` / `:630` at `0996befc` | `:590` at `3cadf7d1` / `:620` at `3cadf7d1` (`:559` at `3cadf7d1` and `:568` at `3cadf7d1` are the same) |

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

**Implementation.** A.1 (the control-plane side) is PR #632. A.2 (the node
side, PR #633) is described in [Implementation of A.2](#implementation-of-a2). They
must ship in the same release (§3).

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

- `internal/enrollment/qualification.go:89-97` at `0996befc`, in `Challenge`, under the identity lock, after the
  idempotent `request_key` lookup (`internal/enrollment/qualification.go:76` at `0996befc`):
  `SELECT count(*), bool_or(<pending>) FROM node_qualifications WHERE node_id=$1`,
  then `if count >= 1024 || pending { return ErrUnavailable }`. The count
  covers all rows of the node: every epoch, accepted, unaccepted-expired and
  retired.
- `internal/httpapi/nodes.go:609-610` maps `ErrUnavailable` to **HTTP 409
  `unavailable`**. This is the same body as a stale heartbeat
  (`enrollment/qualification.go:51`), an expired or retired replayed key
  (`:83`) or a pending challenge, so an operator cannot tell them apart.
- There is no SQL constraint. Migration `0006` has no CHECK on the number of
  rows. Nothing deletes a row: `grep DELETE FROM node_qualifications` finds
  nothing in code, migrations or scripts. Outside tests and docs, the table
  is named only in `internal/enrollment` (the `INSERT`, the acceptance and
  retirement `UPDATE`s), `internal/machines` (reads only), migrations
  `0006`–`0008` (schema and the inventory view) and three lab read scripts.
  No `cmd/` admin tool, r4 or the purge tool touches it, and its FK to
  `nodes` has no `ON DELETE`. `qualification_recovery.go:111` only
  sets `retired_at`. `docs/operator/nodes.md:363` at `0996befc` documents "never deletes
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
   (`nodeclient/qualification.go:732`, `accepted_renewal`), makes a new key
   and posts the challenge. The CP answers 409.
2. `qualificationRefusal` (`:157-167`) maps a non-retryable 4xx to
   `qualificationRefused`. `qualificationHeartbeatError` (`:395-400`) wraps it
   as `QualificationDeferred`. `main.go:568/600` treats it as an accepted
   heartbeat. The log says: `Qualification refused by control plane; not
   Ready, repeating the same request at the next heartbeat: qualification
   challenge refused by control plane (HTTP 409)`.
3. On every later heartbeat the agent sends the same key, which is refused
   again. No new row and no new archive are written.
4. `RotationDue`/`Rotate` (`cmd/node-agent/main.go:606`, `nodeclient/rotation.go:268-286`) run before
   the heartbeat and never consult qualification. `enrollment/rotation.go`
   has no row cap. **The certificate keeps rotating.**
5. Within 15 minutes of the last acceptance (`internal/enrollment/qualification.go:190`), the CP
   shows `Validating`. Every reader that requires `node_inventory.state='Ready'`
   or a current qualification refuses: admission, restart, delivery,
   checkpoint resume and transition, snapshot and publication restore, guest
   exec, discovery and resource capacity.
6. Nothing ends this state. `qualification-recover` retires a row but does
   not delete it, so retired rows still count. The only ways out are a manual
   `DELETE` (forbidden) or re-enrolling, which gives a new node ID. For the
   node's identity, that makes the cap permanent.

## 2. Renewal cadence and days to the cap

- The acceptance is valid for 15 min (`internal/enrollment/qualification.go:190`).
- The agent uses a [bounded lead based on the previous smoke duration](operator/nodes.md#qualification-renewal-timing)
  (`nodeclient/qualification.go:729`). It checks once per loop iteration.
  The [current schedule](generation-measurement.md#heartbeat-timing)
  targets 30 seconds between attempt starts. Long operations can delay renewal.
- In the historical short-iteration model the next challenge comes
  14 min 0–32 s after acceptance, and the
  challenge to acceptance takes the smoke time S.
- Observed at M-B (`m5-node-renewal-crash.md` §1):
  - acceptance 09:58:33.28Z, next challenge 10:12:44.24Z, which is
    14 min 10.96 s;
  - S was 16.56 s (09:58:16.72 → 09:58:33.28).
  - So one cycle is **≈ 867.5 s ≈ 14.46 min**, which is **≈ 99.6 rows a day**.
- **1,024 rows × 867.5 s = 10.28 days.** The bounds are 856 s (10.15 d) and
  890 s (10.55 d).

The control plane accepts at most 120 seconds of smoke duration.
The time from challenge issuance to acceptance can be longer. The
agent adds 45 seconds to the longer duration and caps the lead at
180 seconds. With stable clocks and a current 15-minute acceptance,
even ignoring execution time this leaves 720 seconds between ordinary
successful renewals, about 120 per day at the fastest steady rate. Count additional challenges due to failed
attempts or generation changes separately against the 256 per 24 hours
limit. The historical estimate above uses the earlier fixed lead.

Every renewal is one row: each accepted renewal makes a new key (`internal/nodeclient/qualification.go:732-740`),
and each new key is one `INSERT`. A replayed key inserts nothing.

These make the cap come sooner:

- each generation change (a handoff or an upgrade);
- each recovery;
- each failed or expired renewal (a new key once the old progress is
  resolved);
- a heartbeat that answers `linux_smoke_current=false` while an acceptance
  is still valid. The agent then renews on every iteration (`internal/nodeclient/qualification.go:729`), and a
  sustained mismatch would fill the table in hours.

The count is **per node ID, for the node's whole life**. It is not per boot,
release or install. An in-place upgrade (`docs/operator/upgrade.md`) keeps
the node ID and therefore its count.

Storage: each receipt can be up to 32,768 bytes (`AcceptQualification`), so a
node can add up to ≈ 3.2 MB a day.

## 3. The second cap: node-local `qualification-history`

`internal/nodeclient/recovery.go:369-375` at `0996befc` (`:259-263` at `3cadf7d1`):
`archiveQualification` refuses to write a new archive once
`<state>/qualification-history` holds 1,024 entries. Each renewal and each
generation change writes one archive (`internal/nodeclient/qualification.go:544` at `0996befc`, `:558` at `0996befc`).
At `0996befc` nothing pruned this directory; A.2 now prunes it ([Implementation of A.2](#implementation-of-a2)).

At `0996befc` the refusal is a **plain error**, not a typed deferral (A.2 types it). It comes back from
`prepareQualificationLocked` through `qualify`, and
`qualificationHeartbeatError` passes it through unchanged. `cmd/node-agent/main.go:630` at `0996befc`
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
(`qualification-recover`, `internal/nodeclient/recovery.go:209`) also writes an archive, so at
the node-local cap the recovery command fails too.

Three paths reach it:

- **Key-only archives before the CP cap** (above). The renewal that would
  create key m archives key m − 1, and it is refused once (m − 2) + k ≥
  1,024. With k ≥ 1 key-only archives the node exits at the renewal for key
  1,026 − k, which is at or before the CP-cap renewal (key 1,025; the archive
  runs before the challenge), instead of deferring.
- **A generation change after the CP cap.** Progress 1,025 has only a key. A
  new generation archives it (`internal/nodeclient/qualification.go:544` at `0996befc`) as entry 1,025, which is refused. The
  node dies.
- **A CP-only fix.** Renewal 1,026 needs archive 1,025, which is refused. The
  node dies about 10.3 days after enrollment instead of going `Validating`.
  **The CP fix must not ship without the node-local fix.**

## 4. Who needs old CP rows (retention constraints)

| Reader | Needs |
| --- | --- |
| `nodes.qualification_id` FK (`0006:23`) and every `JOIN … q.id=n.qualification_id` | The current row |
| `Challenge` idempotence (`internal/enrollment/qualification.go:76` at `0996befc`), `QualificationStatus`/`RetireQualification` (`qualification_recovery.go:35`) | The row of the key the node holds. The node holds one key, always its newest. With no row, recovery ends typed as `qualificationRecordMissing` / `errQualificationKeyUnknown` (`internal/nodeclient/recovery.go:487-506`). That is safe, but it needs inspection, so the newest rows must never be removed |
| `restart_generation.go:26` at `0996befc` | The newest accepted row per `(node, generation_sha256)` |
| `reboot_ownership.go:49` at `0996befc`, `machines/checkpoint_transition_preparation.go:140` at `0996befc` | At least one accepted row per `(node, generation_sha256, receipt->'host_generation')`, **retired rows included** |
| Multi-generation v3 completeness (`design/multi-generation-reboot-contract.md` §4, Proposed) | `DISTINCT generation_sha256` of accepted rows per old boot, retired and expired rows included. One anchor per generation keeps that set unchanged |
| `observe-qualification.sh:591-593`, `observe-terminal.sh:81` | The newest **40** rows (`ORDER BY issued_at DESC LIMIT 40`) and the pending ones (`LIMIT 8`). A keep window smaller than 40 only shortens their output, but the runbook compares these rows across windows, so keep at least 40 |
| Node-local `qualification-history` | No product reader: only `archiveQualification` itself (replay check) and the lab `service_split_smoke.py` read it |
| Audit and reports | Old receipt bodies are referenced in reports only by values captured at the time. No reader joins an old challenge ID |

## 5. Impact on `REV_S3` and M5

- `REV_S3` `3cadf7d1` has the same code (`count >= 1024` at `internal/enrollment/qualification.go:95` at `3cadf7d1`, archive cap
  at `nodeclient/recovery.go:259` at `3cadf7d1`, the same cadence). The defect is in the frozen release.
- **The runbook's premise is wrong.**
  - `docs/runbooks/m5-lab02-installed-transition.md:7159` at
    `0996befc` ("REV_S3 time bound") drops the 10-day window from D.7 "for W2″–W6", because #557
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
    hosts, "at least 72 h", `docs/runbooks/soak.md:805`). That is about 300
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
| B. Per-epoch cap (`count … AND epoch=$current`) | **Rejected.** The CP epoch moves only on a generation change (`internal/enrollment/store.go:383`) or a certificate recovery (`internal/enrollment/certificate_recovery.go:249`). Renewals on one generation share an epoch, so the cap is still reached after 10.3 days |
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
   the results of `restart_generation.go:26` at `0996befc`, both `EXISTS` checks and the v3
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
  expired or retired key gets `ErrUnavailable` (`internal/enrollment/qualification.go:83`); after a prune the
  same key would get a **new** row. The node never replays an old key in
  normal operation (rule 2 keeps its newest), but a rolled-back or restored
  state directory would. The invariant "one key, one challenge, forever"
  should not depend on that.
- `QualificationStatus` (`qualification_recovery.go:35`) for a pruned key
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
lock, the `nodes` row `FOR UPDATE` (`enrollment/rotation.go:19`
`lockIdentity`). That lock serializes with heartbeat, rotation, accept,
retire and revocation, so a crash rolls back everything, tombstones
included. A replayed key is the newest row (rule 2) and never a victim, so
idempotence holds, and a tombstoned key stays refused. The readers in
`internal/machines` run in other transactions and read only the current row
or anchors. Anchors are computed under the same lock as every acceptance, so
the set cannot change during the prune. A reader's statement sees the
table either before or after the delete, and both give the same answer.

The same `nodes` row lock is also taken by machine paths (admission's
`FOR UPDATE SKIP LOCKED` at `internal/machines/admission.go:231`, the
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

## Implementation of A.1

Branch `codex/cp-qualification-row-retention`, for the release after `REV_S3`
(no re-freeze). Source: `internal/enrollment/qualification_retention.go`,
`Challenge` in `internal/enrollment/qualification.go`, migration
`migrations/0069_qualification_row_retention.sql`.

- **Where.** `Challenge` runs the prune after the idempotent key lookup and
  the tombstone lookup, before the count, in its own transaction under
  `lockIdentity`'s `nodes` row lock. One statement selects at most 64 victims
  oldest first (`ORDER BY issued_at, id LIMIT 64`), deletes them and inserts
  their tombstones. Every refusal after it (pending, cap, rate) rolls the prune
  back with the transaction, so the prune commits only with the new row.
- **Rules** as in A.1, with these details:
  - rule 2: the boundary is the node's 41st newest row by `(issued_at, id)`,
    read through a new `(node_id, issued_at, id)` index; with 40 rows or fewer
    nothing is pruned;
  - rule 4: the newest of `expires_at`, `accepted_at` and `valid_until` (rule 6
    excludes retired rows, so `retired_at` is never the newest);
  - rule 5: a row is kept unless a newer accepted row of the node has the same
    `generation_sha256` and an equal `receipt->'host_generation'`, newer in
    `restart_generation.go`'s order (`accepted_at DESC, id`). The newest row of
    each pair never has a newer one. The subquery reads the snapshot before the
    delete, so removing several rows of one pair keeps its newest;
  - rule 3 is implied by rule 4 (an unexpired row's `expires_at` is in the
    future), and rule 1 by rule 5 in normal operation (acceptance always moves
    the current pointer to the newest accepted row). Both are kept explicitly:
    rule 1 because a current row that is not an anchor would otherwise fail
    the challenge through the `nodes` FK.
- **Tombstones.** `node_qualification_tombstones` holds every column except
  `receipt` (and `retirement_key`, always null for a pruned row), plus
  `removed_at`, with `UNIQUE(node_id, request_key)` and `UNIQUE(node_id, id)`.
  The database adds three guards: a new row, or a row renamed by `UPDATE`,
  with a tombstoned key or ID is refused (`node_qualification_key_tombstoned`);
  a deleted row must have its exact tombstone at commit, must not be retired,
  must be more than 24 h past its newest timestamp (so settled) and must not
  be an anchor (deferred constraint trigger
  `node_qualification_tombstone_required`; review of #632: the keep-rules a
  reader depends on hold for every code path, not only for `Challenge`'s
  statement); tombstones are immutable, `TRUNCATE` included
  (`node_qualification_tombstone_immutable`). Rule 2 (the 40 newest) is kept
  only by `Challenge`: it protects diagnosis, not a reader's answer, and the
  current row is kept by the `nodes` FK. The table is node scoped and is
  classified as reboot-fence exempt.
- **Replay and status.** A tombstoned key answers like an expired one:
  `ErrUnavailable`, or `ErrConflict` when its epoch or generation is not the
  current one. `QualificationStatus` answers `found: false` with the tombstone
  under `pruned`. `RetireQualification` and `AcceptQualification` of a pruned
  challenge answer `ErrUnavailable`, as before for a missing row (an accept
  replay of a pruned challenge was already refused as expired).
- **Node side.** An agent without A.2 (`REV_S3` included) decodes status
  replies without `DisallowUnknownFields`, so it reads `pruned` as a plain
  `found: false`: key-only progress takes the unknown-key path, and a retained
  challenge the record-missing refusal (progress and marker kept), whose
  message names another or restored database. Both 409 codes are an ordinary
  deferred refusal for it. A node holds a pruned key only with a restored or
  rolled-back state directory, since the CP keeps the 40 newest rows. The A.2
  agent reads `pruned` and both codes typed
  ([Implementation of A.2](#implementation-of-a2)). `internal/nodeclient`
  keeps a test of the older plain decoding.
- **Limits.** `count >= 1024` live rows answers 409
  `qualification_history_full` (`ErrQualificationHistoryFull`). 256 challenges
  in a rolling 24 h answer 409 `qualification_rate_limited`
  (`ErrQualificationRateLimited`). The rate counts live rows only: a row issued
  within 24 h cannot have been pruned, because its `expires_at` is later still.
  Order: pending (`unavailable`), cap, rate. A replay of an issued key is
  answered before all three.
- **Readers.** Restart (`restart_generation.go:28`), reboot ownership
  (`reboot_ownership.go:61`), transition preparation
  (`machines/checkpoint_transition_preparation.go:156`), the multi-generation
  `DISTINCT` set, recovery status, `observe-qualification.sh:591` (40 newest)
  and `:593` (pending) are checked in PG against a ledger of every issued
  challenge (below). Every other reader joins only the current row. G8
  (`m5_continuity.py`) reads no CP row. `observe-terminal.sh:81` reads the rows
  issued within a window and is run during that window; a window older than
  24 h and outside the 40 newest now shows fewer rows. Backup and restore are
  generic over tables, and `pg_restore` creates the triggers after the data.
- **Migration number.** `0069` was the next free number at `459a5eef`.
  [The deleted-owner registration design](reboot-deleted-owner-registration.md#34-migration-one-next-free-number-0069-at-this-base)
  planned its migration as `0069` too, without a reservation. Whichever merges
  second renumbers. Here that means renaming the file, its `//go:embed` line
  and plan entry in `migrations/migrate.go` (version and `SHA256` constant), and
  the `[:68]` prefix in `migrations/qualification_retention_integration_test.go`.
- **Tests.** PG (`-tags integration`): an 11.5-day virtual history of 1,150
  challenges through generations A→B→A→C, unaccepted expiries and a
  retirement, checking every keep-rule and reader every 100 renewals, then
  replaying all 1,046 pruned keys (refused, no new row) and reading their
  status; the upgrade case (1,024 old rows: 64 pruned in 75 ms on the lab
  host, oldest first, a legacy `host_generation` kept as its own anchor);
  atomicity with an injected `INSERT` failure and with a pending refusal;
  8 concurrent challenges with distinct keys and with one key; admission's
  `FOR UPDATE SKIP LOCKED` skipping the node while a challenge holds or waits
  for the lock, and locking it between challenges; both typed limits; the
  database guards; the current-row rule; a version-68 upgrade with 1,100 rows
  that changes nothing. Mutations: 19 of 20 killed (each rule, the batch
  bound and order, the tombstone lookup and its epoch check, the prune itself
  and its place before the count, both typed limits and the rate window, the
  status tombstone, the HTTP code, two database guards). The survivor removes
  rule 3, which rule 4 implies.

**Residual (review of #632): anchors are never pruned.** The host generation
includes `boot_id` and the delegated cgroup's `cgroup_inode`, so every host
reboot and every helper unit restart starts a new generation. Its first
accepted row is a new anchor, kept forever. At 1,024 live rows the node is
refused with `qualification_history_full` for good. Anchors and retired rows
are never pruned, so there is no product path out except re-enrolling. That
takes years at normal restart rates (a few anchors a week), but only about
40 days for a helper that restarts every hour and requalifies each time. A
later change should retire anchors that no reader can still need: no machine
launched on that generation, and no open reboot or transition record for that
boot. It needs its own design. Until then, `qualification_history_full` is
the operator's signal, and the count query in
[nodes](operator/nodes.md#control-plane-qualification-history) shows how close
a node is. **Design:** [qualification anchor retention](qualification-anchor-retention.md).
**Fixed in the same release** (migration `0071`): anchors more than a day old
are compacted into the immutable, body-less `node_qualification_anchors`
ledger in the prune's transaction, retired rows are pruned after 7 days, and
restart, reboot ownership, transition preparation and delivery and the
multi-generation set read live rows and then the ledger.

## Open questions for the reviewer

- Is it acceptable to remove receipt bodies older than 24 h on the CP when an
  anchor and a tombstone (with the receipt hash) are kept? The alternative is
  archiving the bodies to a cold table. Review (#628): tombstones are needed
  either way, for key uniqueness and status answers.
- Should the keep-count and 24-h rules be shared constants with #557's helper
  prune, so all three stores keep the same window? Review (#628): share the
  24 h; the CP keep-count should be at least the observe scripts' `LIMIT 40`,
  while the node and helper can keep #557's 16.

## Implementation of A.2

The node side of §6, for the release after `REV_S3`, together with A.1.
It codes against A.1's wire format at #632 head `efb9244a`. It stays compatible
with an older control plane, which never sends the new codes or `pruned`.

### Archive retention (`internal/nodeclient/qualification_history.go`)

Before each new record, `archiveQualificationWith` prunes. It removes at most
64 records, oldest first, and a record goes only if **all** of these hold:
- its modification time is more than 24 h old;
- it is not among the 16 newest records (by modification time, then name);
- it is not the key being archived, so an identical replay still succeeds;
- it is not the current progress's key.

Only a regular `0600` file of the agent's user with a record's name
(`<32 hex>.json`) is removed. Any other entry is kept and counted.

The prune runs before the replay check as well, so an archive interrupted
after its link is completed by the replay, which also removes its staged file.
Retired attempts are pruned like any other record: the CP keeps retired rows
(A.1 rule 6), with their receipt bodies.

Keep-rules against §4's needs:
- **restart:** the replay of the record being archived is never pruned, and
  progress is cleared only after the archive returns;
- **recovery:** `qualification-recover` and the lab smoke
  (`service_split_smoke.py`) read the record written just before. It is the
  newest;
- **`generation_changed` abandonment (#629):** its archive is an ordinary
  record, written whole;
- **audit and operator tooling:** no product reader joins older records, and
  the CP tombstones are the durable record (§6).

**The cap is now a typed deferral.** The cap stays at 1,024 records.
`qualificationHistoryFull` is in `qualificationHeartbeatError`'s deferred
class, so `run` keeps heartbeating, and progress is kept unchanged. The next
heartbeat repeats the same archive, which succeeds once records reach 24 h.
`run` logs a constant line. The cap is met only when more than 1,024 attempts
were archived within 24 h; the CP rate limit allows 256 challenges a day.

The archives `qualification-recover` writes (`explicit_retirement`,
`control_plane_pruned`) have 64 records of headroom above the cap. Recovery is
therefore not refused by a history the automatic path filled. By the time the
archive is written, the CP has already retired or pruned the attempt.

**Crash safety.** A new record is published like this:
1. it is staged as `.staging-<random>` (`O_EXCL`, `O_NOFOLLOW`, `0600`),
   written and fsynced;
2. it is linked to `<key>.json` (link refuses an existing name), and the
   staged name is unlinked;
3. the directory is fsynced.

The prune's removals are fsynced (directory) before the new record is staged.
A crash at any step leaves each old record either unchanged or gone, and the
new record either absent or complete. Progress is still installed, so the
next start writes the same bytes. A staged file left by a crash is removed by
the next archive.

A record that `REV_S3`'s in-place writer left incomplete is a strict prefix of
the same bytes, including an empty file. It is completed by a staged write and
a `rename` over it. Every later archive used to refuse it as a collision,
fatally. A record that differs in any other way is still the collision.

### Typed control-plane answers

- **409 `qualification_history_full` and `qualification_rate_limited`.**
  `postBounded` recognizes these exact codes, and only on a 409
  (`qualificationRefusalReason`). It keeps the node's own constant text, never
  the reply body. `qualificationRefused` already defers a non-retryable 4xx,
  and now names the reason:

  ```
  qualification challenge refused by control plane (HTTP 409, control-plane qualification history full; it frees space as settled rows age past 24 h)
  qualification challenge refused by control plane (HTTP 409, control-plane qualification challenge rate limit; it clears as the 24-h window rolls)
  ```

  The same key is repeated at each heartbeat, as before. Any other body keeps
  the untyped message.
- **`pruned` in the status reply.** The reply is decoded into
  `qualificationStatusReply` (status plus tombstone). The tombstone is never
  persisted: `p.Retirement` stays a plain `qualificationStatus`. A reply that
  is `found: true` and also `pruned` is refused as invalid.
  - **Held challenge.** The tombstone must name the same challenge ID, epoch,
    issue time and generation, or it is the typed invalid status. The node
    then reports `qualificationChallengePruned`: "control plane pruned
    retained challenge <ID> … this node state was restored or rolled back …
    state directory inspection required". It no longer says "another or
    restored control-plane database", the wording A.1 flagged. Nothing is
    retired, archived or launched, and the marker is kept.
  - **Key-only progress.** The CP issued a challenge for the key that the
    node never retained, and it will never issue it again. Keeping the key,
    as the unknown-key end does, would repeat a refused challenge forever.
    Recovery archives the key-only progress as `control_plane_pruned`,
    clears it, and ends with the typed `qualificationKeyPruned`. No smoke can
    have run, because a started smoke needs a retained challenge.

  Without a tombstone, absence is unchanged: unknown key, or record missing.

### Tests

`go test -race -count=1 ./cmd/node-agent ./internal/nodeclient/...` (Go
1.27.3, macOS; no Linux-only path is involved, so no lab run).
- **Unit:**
  - each keep-rule alone;
  - the batch bound, oldest first;
  - name order at equal times;
  - foreign, unsafe and staged entries;
  - the refusal-code parser.
- **Full history:** typed deferral, progress unchanged, no CP request, the
  same after a restart, then healing once the records reach 24 h.
- **`REV_S3` upgrade with 1,024 and 1,023 records** (10.3 days at the M-B
  cadence):
  - renewals;
  - a generation change of key-only progress (§3's second fatal path);
  - `qualification-recover` with 1,024 young records;
  - prefixes a `REV_S3` crash left (0, 1, 100 bytes, half), and a
    non-prefix collision.
- **Crash matrix:** the 23 operations of one archive. That is 2 staged
  leftovers, 14 prunes, the directory fsync, and the staged write, link and
  directory fsync. Each operation is stopped before and after it runs, both as
  a process death and as a power loss. The power loss undoes every namespace
  change since the last directory fsync, and truncates data that was written
  but not fsynced. 92 cases. Each case checks:
  - every record is unchanged or gone;
  - the new record is absent or byte-exact;
  - progress is unchanged;
  - the next start completes the renewal and leaves no staged file.
- **Completion crash matrix (review, #633):** the 11 operations that
  complete a half-written `REV_S3` record (5 prunes, the directory fsync, and
  the staged write, fsync, `rename` and directory fsync), stopped the same
  way: 44 cases. The key's record is always either the original prefix or
  the whole record, never anything else, and the next start completes it.
- **Long run:** 1,150 renewals, one every 867.5 s simulated (11.5 days):
  - two generation changes, a 5-cycle refused stretch and 3 restarts;
  - the node never leaves the heartbeat path;
  - at most 120 records at any time;
  - every record under 24 h old or among the 16 newest is kept;
  - every record older than 24 h + 2 cycles is gone.
- **Whole `node-agent run`:** a full history and a typed
  `qualification_history_full` refusal. Then a generation change archives
  key-only progress into the full history:
  - both deferrals are logged with constant text, and no CP text is logged;
  - nothing new is requested while full;
  - after a simulated day, the archive prunes 64 records and the node asks
    for its challenge on the new generation;
  - SIGTERM exits 0.
- **Typed answers:**
  - the two codes, and untyped and unknown bodies, through the heartbeat;
  - a pruned held challenge, with 7 malformed or contradicting tombstones;
  - pruned key-only progress, then a fresh qualification;
  - an invalid tombstone.
- **Mutations: 22 of 22 killed:**
  - each keep-rule;
  - the batch bound and its order;
  - the directory fsync after removals;
  - publishing in place, no staged fsync, staged leftovers kept, prefix
    completion off, and pruning after the replay check;
  - the deferral, the reserve and the cap's off-by-one;
  - the code parser's status check, and the reason dropped;
  - the pruned held, key-only, match and found+pruned rules;
  - `run`'s log line.

  Five of them (the keep-newest rule, the directory fsync, in-place publish,
  no staged fsync, staged leftovers) are killed first by the crash matrix's
  exact operation trace.
- **Review (#633):** 15 further mutations, all killed. Three survived the
  author's tests and now have tests: removing a staging-prefixed entry that is
  not this agent's staged file (a symlink, a `0644` file, a directory, a
  FIFO); removing a `0600` entry with a record's name that is not a regular
  file (a FIFO, a directory); and accepting a tombstone with no issue time.
  Key-only progress now meets 9 invalid or contradicting replies (each
  tombstone field alone, `found: true` with `pruned`, `pruned` with
  `retired_at`), and none archives or clears anything. Skipping the staged
  fsync of a completion is killed by the completion matrix on its content
  check, not only by the trace. The whole-`run` test aged its 1,024 records
  one by one while the agent heartbeated every 20 ms, so an archive could run
  on a partly aged history and prune fewer than 64 (3 of 15 `-race` runs
  failed). It now ages them while the fake control plane holds every request
  (30 of 30 pass).
