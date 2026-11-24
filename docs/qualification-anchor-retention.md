# Qualification anchor retention (residual of #632)

**Status:** design proposal, no code. Read at `6ab00915`
(`codex/network-retention-integration`, which contains #632 `f65dd189` and
#633 `1c12f362`). No lab access and no PG run was used. Everything here comes
from reading the code. It answers the residual that the #632 review recorded in
[CP qualification row retention](cp-qualification-row-retention.md#implementation-of-a1)
("anchors are never pruned") and in the register's
[OPS-35](security/findings-register.md#ops-35) next action ("later, retention of
anchors no reader needs").

## Summary

- **The defect is real.** Migration `0069` and `pruneQualificationsSQL` never
  remove an *anchor* or a *retired* row. An anchor is the newest accepted row of
  each `(generation_sha256, receipt->'host_generation')` pair. Each new host
  generation (a host reboot, a helper unit restart that recreates the delegated
  cgroup, or an upgrade) adds one anchor that is kept forever. At 1,024 live rows
  `Challenge` answers `qualification_history_full` for good. Today the only way
  out is to re-enroll the node (§4).
- **The pair is really one key.** For every accepted row,
  `generation_sha256 = sha256(json(host_generation))`
  (`hostruntime/generation.go:54`, enforced by `AcceptQualification` through
  `ValidQualificationEvidence`). So there is one anchor per generation the node
  ever got accepted.
- **What the readers need (§1).**
  - Restart and transition preparation can only decide on a generation of the
    node's **current boot**. An anchor of an older boot is read but never
    changes their answer.
  - Reboot recovery needs anchors of **older boots** with no age limit, but it
    reads only whether the `(generation, host_generation)` pair exists. The
    multi-generation v3 set (Proposed) also needs only `generation_sha256` and
    `host_generation`.
  - No reader needs an old anchor's **receipt body**, apart from restart's
    re-validation (§1, R1).
  - No reader needs a retired row after the node has cleared its progress. The
    retirement fields can live in the tombstone.
- **Recommendation: phase 1, compaction (§2).** Migration **`0070`** adds an
  immutable, body-less **anchor ledger** `node_qualification_anchors`. Two
  changes to the prune:
  - An anchor that would otherwise be prunable (settled, more than 24 h old,
    outside the 40 newest, not current) first gets its ledger row in the same
    transaction. Then it is removed into its tombstone, as #632 does.
  - Retired rows are pruned after **7 days**. Their tombstone gains
    `retirement_key`.

  The historical readers read live rows **or** the ledger. Database triggers
  keep the 0069 guards and add the ledger rules. After the fix, live rows stay at
  about 40 plus one day of challenges. The 1,024 cap cannot be reached at any
  restart rate the 256-per-day rate limit allows (§5).
- **Phase 2 (pruning ledger rows of closed boots) is deferred.** A ledger row
  is about 1.8 KB, the same order as the tombstones #632 already keeps without
  a limit. Pruning ledger rows would need a reference inventory across the
  whole control plane, and it would break the v3 premise that the set of
  accepted generations only grows.
- **Node side (#633): no similar defect.** Its keep-rules are time and count
  only, with no anchor. A full node archive is a typed deferral that heals
  24 h after the load stops (§1.7).

## 1. Readers of anchors and retired rows

Every query on `node_qualifications` outside `internal/enrollment` was listed
with `grep -rn node_qualifications` (code, migrations, scripts). Most readers
join only the current row (`q.id = n.qualification_id`): admission, discovery,
delivery, restart's `after` side, checkpoint resume, transition target, snapshot
and publication restore, guest exec, network, resource capacity, runtime profile
capability, provenance, and the `0007`/`0008` inventory views. **The current row
is never a victim**: it is excluded by rule 1 and by the `nodes` FK. These
readers are not discussed further.

The historical readers are these:

| # | Reader | Reads | Which anchors can ever change its answer |
| --- | --- | --- | --- |
| R1 | Restart, `machines/restart_generation.go:26` (from `restart.go:113`) | The newest accepted row of `(node, old.NodeGeneration)`, **receipt body**: strict decode, `ValidQualificationEvidence`, the digest and the operation ID, then `restartCgroupInodeCompatible` (`:77`) against the current row | Only an anchor of a generation that is (a) the `NodeGeneration` of some machine's current command on the node and (b) from the **current boot**. `restartCgroupInodeCompatible` lets only the cgroup inode differ. For an older-boot generation both "absent" and "present" give `ErrNoCapacity`. |
| R2 | Reboot ownership, `machines/reboot_ownership.go:49`. Called by `RegisterRebootRoot` (`reboot_retirement.go:103`), `ConfirmRebootRoot` (`:159`), `AdmitRebootRetirement` (`:212`), collection (`reboot_collection.go:275`) and cleaned-owner collection (`reboot_cleaned_owner.go:183`) | `EXISTS` of an accepted row with `generation_sha256` and `receipt->'host_generation'` equal to the registration's `OldGeneration`. Retired rows are included. No body is read | Anchors of **older boots only**: the registration requires `OldGeneration.BootID != CurrentGeneration.BootID` (`hostruntime/reboot_retirement.go:398`). There is **no age bound**. A later registration may replace an expired one, or follow another reboot (`:573`), as long as the host keeps that boot's records. The answer matters while any CP record can still be recovered under that generation: held machines (open reservation plus an incarnation on it) and cleaned owners. |
| R3 | Transition preparation, `machines/checkpoint_transition_preparation.go:140` | `EXISTS` of an accepted source row with `host_generation` equal to the evidence's source qualification. Retired rows included, no body read | Only **current-boot** anchors. `ValidateCheckpointTransitionDiff` (`hostruntime/checkpoint_transition.go:95-124`) compares source and target with only the helper, artifact-helper, node-executable and, with `AllowCgroupRecreation`, cgroup fields cleared, so the boot IDs must match. The target must be the node's current Ready row (`:147`). An older-boot source is refused before `:140`. |
| R4 | Multi-generation v3 completeness (`design/multi-generation-reboot-contract.md` §4.1, **Proposed**; the CP refuses v3 typed today, `machines/reboot_v3.go`) | `DISTINCT generation_sha256` of accepted rows of one **old** boot and workspace (boot ID, workspace device and inode taken from `host_generation`), retired and expired rows included. No body read | Every generation of each older boot that can still be registered (as R2). The design's premise "rows are never deleted … the set of accepted rows only grows" (§4.1 notes) is already false after #632 for non-anchors. It must hold for the **pair set**. |
| R5 | Recovery: `QualificationStatus` and `RetireQualification` (`enrollment/qualification_recovery.go:35`, `:111`) and `Challenge`'s idempotent lookup (`qualification.go:76`) | One row **by request key** | Only the row of the key the node holds. The node holds only its newest key and clears it once the archive returns (A.2). A pruned key gets its tombstone (`pruned`), so the node reports a restored state directory, not another database. Anchors play no part. |
| R6 | Audit and lab observation: `observe-qualification.sh:591` (40 newest), `:593` (pending), `observe-terminal.sh:81` (one window, run during it), reports | Live rows; captured challenge IDs and receipt hashes | The 40 newest and the pending rows are kept by rule 2 and by the age rule. Reports cite values captured at the time, and a tombstone checks a challenge ID and receipt hash. No report joins an old receipt body. |

### 1.1 Are anchors older than the current boot ever read?

- **By R1 and R3: never decisively.**
- **By R2 and R4: yes.** They read exactly those, with no age limit, while
  recovery of that boot is possible. The CP cannot tell when that ends from the
  qualification table alone (phase 2, §2.6).
- **They read only the pair, never the body.** So anchors of older boots can be
  compacted but not deleted.

### 1.2 Are current-boot anchors needed with their body?

- **R1 reads the body, but only to re-derive `HostGeneration`.** Its result is
  `restartCgroupInodeCompatible(before, after)` on that value. Because
  `generation_sha256 = hash(host_generation)`, a stored `host_generation`
  whose re-marshalled hash equals `old.NodeGeneration` gives the same `before`
  (§2.3).
- **The one check that is lost** is restart re-validating the *old* receipt's
  smoke evidence under the current release's `ValidQualificationEvidence`. The
  host-generation part of that predicate is kept. The CP validated that
  evidence when it accepted the row. The function's own comment says
  "Historical qualification is compatibility evidence only"
  (`restart_generation.go:17-19`).

### 1.3 Are retired rows needed after N days?

- **Retirement is operator-driven only.** `RetireQualification` is reached only
  through `qualification-recover`. It may retire an accepted row
  (`qualification_recovery.go:111` has no accepted check). R2, R3, R4 and R1 do
  not filter `retired_at`, so a retired accepted row can be an anchor, and then
  §2 compacts it like any other.
- **For R5, the row matters only until the node archives the retirement and
  clears its progress.** In the normal flow that is the same command. After a
  crash, the node's next start repeats the status read. A node never asks about
  that key again unless its state directory was restored. In that case the
  tombstone's `pruned` reply gives A.2's typed "state restored" refusal, which
  is correct.
- **Audit value:** the retirement's fields. An unaccepted retired row has no
  body, so with `retirement_key` added the tombstone holds every field of the
  row.
- **Answer:** no reader needs a retired row in `node_qualifications` after its
  progress is cleared. 7 days is proposed as an operator-diagnosis window,
  longer than the 24 h of other rows because retirements are rare and
  investigated by hand.

### 1.4 What #632 already guarantees, and what changes

#632's rules 1–4 (current, 40 newest, settled, older than 24 h) are diagnosis
and idempotence rules. This design keeps them unchanged. It changes only
rule 5 (anchors) from *keep* to *compact*, and rule 6 (retired) from *keep* to
*keep for 7 days*.

### 1.5 Other stores checked

- **The helper's lane qualification records** (`hostruntime/reboot_inventory_qualification_linux.go`,
  2,048-record boundary) are pruned by #557. They are out of scope here.
- **Tombstones** are unbounded by design (#632, about 9 MB a node a year at
  100 a day). This design does not change that.

### 1.6 Days to the cap today (after #632, before this fix)

Live rows ≈ the rows of the last 24 h 20 min (5-min expiry plus 15-min
validity), about 101 renewals at the 867.5-s cadence, plus every older anchor
and retired row. A node that adds *a* anchors a day reaches 1,024 at about
`1 + (1,024 − 125) / a` days. When every challenge is a new anchor (a crash
loop), it is about `1,024 / a`.

| Restart rate | New anchors a day | Days to the permanent cap |
| --- | --- | --- |
| Normal: about 3 new generations a week (reboots, upgrades, a helper restart) | 0.43 | ≈ 2,100 d (≈ 5.7 years) |
| One helper restart a day | 1 | ≈ 900 d (≈ 2.5 years) |
| Hourly helper restart, each requalifying | 24 | **≈ 38 d** |
| Crash loop, a helper restart every 10 min, each accepted | 144 | ≈ 7 d |
| Crash loop at the rate limit (256 accepted challenges in 24 h) | 256 | **≈ 4 d** |

The crash-loop case is the worst. The node is useless during the loop anyway,
but when the loop is fixed it stays `Validating` for good.

### 1.7 Node side (#633)

`internal/nodeclient/qualification_history.go` removes a record only if it is
more than 24 h old, not among the 16 newest, not the key being archived and not
the current progress's key. No anchor-like rule exists, so the archive cannot
become full for good. Two edges, neither permanent nor a product defect:

- **Key-only archives are not bounded by the CP rate limit.** A generation that
  flaps on every loop iteration (at most one archive per iteration, with 30 s
  after each, `cmd/node-agent/main.go:30`) can archive about 2,880 a day. It
  reaches the 1,024 cap only when more than one archive in about 84 s is
  sustained for 24 h. The result is the typed `qualificationHistoryFull`
  deferral (`run` keeps heartbeating), and it heals 24 h after the flapping
  stops. A.2's "the CP rate limit allows 256 challenges a day" bounds accepted
  attempts, not these archives.
- **Foreign entries are counted but never removed.** These are entries that are
  not the agent's `0600` `<32 hex>.json` records. More than 1,024 of them would
  keep the history full until an operator removes them.
  [nodes.md](operator/nodes.md#a-full-node-local-qualification-history) already
  says such entries are retained for inspection. Adding one sentence there that
  they count toward the cap is enough. No code change is needed.

## 2. Proposal

### 2.1 Options

| Option | Verdict |
| --- | --- |
| **A. Compact anchors into an immutable body-less ledger. Prune retired rows after 7 days** | **Recommended (phase 1)** |
| B. Count only non-anchor rows against the cap (no migration) | Rejected. Full bodies (up to 32 KiB each) still grow with every generation, about 24 a day at hourly restarts, and the cap stops bounding storage |
| C. Delete anchors that no reader can still need (precise liveness) | Not for phase 1. R2 needs a CP-wide reference inventory: reservations, incarnations, checkpoints, reboot registrations, retirements and cleaned-owner collections. A DB guard would have to recompute it, and v3's premise would break. Kept as phase 2, for ledger rows only (§2.6) |
| D. Raise the cap | Only postpones the cap (×k days) |
| E. A per-boot or per-day cap on new generations | Does not stop the accumulation. The rate limit already bounds the speed |

### 2.2 The anchor ledger (migration `0070`)

```sql
CREATE TABLE node_qualification_anchors (
 node_id text NOT NULL REFERENCES nodes(id),
 generation_sha256 text NOT NULL CHECK (generation_sha256 ~ '^[0-9a-f]{64}$'),
 host_generation jsonb NOT NULL CHECK (jsonb_typeof(host_generation)='object' AND host_generation ? 'boot_id'),
 host_generation_digest text GENERATED ALWAYS AS (encode(sha256(convert_to(host_generation::text,'UTF8')),'hex')) STORED,
 challenge_id text NOT NULL CHECK (challenge_id ~ '^[0-9a-f]{32}$'),
 receipt_sha256 text NOT NULL CHECK (receipt_sha256 ~ '^[0-9a-f]{64}$'),
 accepted_at timestamptz NOT NULL,
 compacted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (node_id, generation_sha256, host_generation_digest),
 UNIQUE (node_id, challenge_id),
 FOREIGN KEY (node_id, challenge_id) REFERENCES node_qualification_tombstones(node_id, id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX node_qualification_anchors_boot_idx ON node_qualification_anchors(node_id, (host_generation->>'boot_id'));
```

- **One row per pair, the same key as 0069's anchor rule.**
  - The digest column keeps the primary key's btree entry small: a
    `host_generation` is about 1.5 KB (the lab fixture
    `hostruntime/testdata/retained-13345-qualification-generation.json` is
    1,529 bytes), and `jsonb::text` is deterministic.
  - Legacy rows whose `host_generation` spelling differs for the same
    generation keep their own ledger row, as they keep their own anchor today.
- **Each ledger row is also a tombstone** (deferred FK). Every ledger row is a
  compacted anchor whose own row was removed in the same transaction. Its
  challenge ID, key and receipt hash stay findable.
- **Size:** about 1.8 KB per row, index included. That is about 16 MB a node a
  year at hourly restarts, and about 0.3 MB a year at the normal rate.

### 2.3 The prune (in `Challenge`, the same transaction and the same lock)

The prune keeps #632's place: after the key and tombstone lookups, before the
pending, cap and rate checks, under `lockIdentity`'s `nodes` row lock. A
refusal after it still rolls it back.

1. **Read `now` once** (`SELECT clock_timestamp()`) and pass it to both
   statements, so they select the same victims. If each statement read its own
   clock, a row that turns 24 h old between them would be a victim of the
   delete but have no ledger row, and the commit trigger would fail the
   challenge.
2. **Victims** (at most 64, `ORDER BY issued_at, id`), a row that meets all of
   these:
   - rule 1: not `nodes.qualification_id`;
   - rule 2: older than the 40th newest by `(issued_at, id)`;
   - rule 3: settled;
   - rule 4: `GREATEST(expires_at, accepted_at, valid_until, retired_at) < now − 24 h`;
   - **rule 6′:** `retired_at IS NULL OR retired_at < now − 7 days`.

   **There is no anchor exclusion any more.**
3. **Statement 1, ledger:** for each victim that is an anchor (the 0069
   predicate: no newer accepted live row of its pair),
   `INSERT INTO node_qualification_anchors … SELECT node_id, generation_sha256, receipt->'host_generation', id, receipt_sha256, accepted_at FROM victims … ON CONFLICT DO NOTHING`.
   A conflict means the pair is already in the ledger: the node went A → B → A,
   and A's earlier anchor was compacted. The pair answer is the same.
4. **Statement 2, tombstones:** #632's `DELETE … RETURNING` into
   `node_qualification_tombstones` over the same victims. It now also copies
   `retirement_key`.
5. **Count, pending, cap and rate:** unchanged. Tombstones and ledger rows
   are not counted.

**The upgrade case.** A node that is already at 1,024 live rows qualifies at its
first challenge on the new release, because 64 of its old anchors are now
victims. The lock hold grows by up to 64 small inserts. #632 measured 64 removals
at 75 ms on the lab host.

### 2.4 Reader changes (the same release)

| Reader | Change |
| --- | --- |
| R2 `reboot_ownership.go:49`, R3 `checkpoint_transition_preparation.go:140` | `EXISTS(<live, as now>) OR EXISTS(SELECT 1 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb)` |
| R1 `restart_generation.go:26` | If there is no live accepted row of `old.NodeGeneration`, read the ledger row (`ORDER BY accepted_at DESC, challenge_id LIMIT 1`). Strictly decode `host_generation` into `HostGeneration` (`DisallowUnknownFields`, ≤ 65,536 bytes). Require the host-generation part of `ValidQualificationEvidence`, through a new exported `HostGeneration` method: `valid()`, architecture `amd64`, `Artifacts.Valid()` and the `PreflightPolicySHA256` digest. Require that its hash equals `old.NodeGeneration`. Then call `restartCgroupInodeCompatible` as now. Anything else is `ErrNoCapacity` |
| R4 v3 completeness (when step 7 implements it) | `SELECT generation_sha256 FROM <live accepted> UNION SELECT generation_sha256 FROM node_qualification_anchors`, with the same boot and workspace filters. Amend §4.1's note to "the ledger is append-only, so the set of accepted pairs only grows". The step-3b source-scan guard then covers the ledger too |
| R5, R6 | No change. The status reply's `pruned` object keeps its wire fields. The retirement fields stay in the database only, because A.2 refuses a `pruned` that carries `retired_at` |

A **source-scan guard** (Go test, like the reboot-fence completeness test) lists
every `FROM node_qualifications` that is not joined through `qualification_id`.
It fails on a new historical reader that does not also read the ledger.

### 2.5 Database enforcement (`0070`, consistent with `0069`)

- **`node_qualification_tombstones`:**
  - `ADD COLUMN retirement_key text CHECK (retirement_key ~ '^[0-9a-f]{32}$')`;
  - `CHECK ((retired_at IS NULL) = (retirement_key IS NULL))`.

  Every existing tombstone has a null `retired_at`. `ADD COLUMN` fires no row
  trigger, so 0069's immutability trigger is not involved.
- **`require_qualification_tombstone()`** (0069's deferred `AFTER DELETE`
  trigger) is replaced with `CREATE OR REPLACE`. A row may leave only if all of
  these hold:
  - its exact tombstone exists, now including `retired_at` and
    `retirement_key` (`IS NOT DISTINCT FROM`);
  - it is settled and its newest timestamp, `retired_at` included, is more
    than 24 h old;
  - if it is retired, `retired_at` is more than 7 days old;
  - if it is accepted, either a newer accepted live row of its pair exists
    (0069) **or the pair's ledger row exists** (new).

  An anchor can therefore leave `node_qualifications` only into the ledger,
  whatever code path deletes it.
- **New `BEFORE INSERT` on `node_qualification_anchors`:** the row named by
  `challenge_id` must exist live, accepted, of the same node. Its
  `generation_sha256`, `receipt_sha256`, `accepted_at` and
  `receipt->'host_generation'` must equal the new row's. A ledger row can
  therefore never be invented. Together with the deferred FK, it is exactly a
  compacted anchor.
- **The ledger is immutable:** `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE`
  refuse, as for tombstones. A `TRUNCATE` of `nodes` cascades through the FK
  and is refused too. Phase 2 would replace this guard in its own migration.
- **`reject_tombstoned_qualification`:** unchanged.
- **Reboot-fence classification:** add the ledger to
  `migrations/reboot_fence_completeness_integration_test.go`'s exempt list:
  "compacted generation anchors; node scoped, no machine lineage".

**Migration number.** `0069` is the newest file at this base, and no open PR
(#635, #637) adds a migration. The deleted-owner registration design (#601,
§3.4) also planned "the next free number" and now needs `0070` too. The
multi-generation step-7 migration and any recovery-ticket schema are
unnumbered. Whichever merges second renumbers: the file name, its
`//go:embed`, its plan entry and `SHA256` constant in `migrations/migrate.go`,
and the integration tests' version prefix.

### 2.6 Phase 2 (deferred): pruning ledger rows of closed boots

A ledger row of generation G of boot b could go only when every reader is
provably done with b:

- b is not the boot of the current qualification;
- no machine with an open reservation on the node has an incarnation on G;
- no non-terminal checkpoint names G;
- no `node_recovery_registrations` row of the node with
  `OldGenerationSHA256 = G` has an open retirement or collection;
- no cleaned owner with an incarnation on G is still uncollected;
- plus an age (for example 30 days) for diagnosis.

Each of these rules needs the same kind of inventory and source-scan guard as
the reboot-fence completeness work. R4 would also have to scope completeness
to open boots. Phase 1 already removes the availability failure, and the
ledger's growth matches the tombstones'. So phase 2 should wait until it is
designed together with tombstone retention, or until a measured node shows
ledger size matters.

### 2.7 Crash safety

- **Everything is one PG transaction** under the node's `nodes` row lock:
  `now`, the ledger insert, the delete into tombstones, the count and the new
  row. A crash or any refusal rolls all of it back.
- **The deferred checks run at commit:** the tombstone rule, which now reads
  the ledger, and the ledger-to-tombstone FK. Both see the transaction's final
  state.
- **The trigger's own `clock_timestamp()`** is later than `now`, so a row that
  was old enough at `now` is still old enough at commit. A wall-clock step
  backwards could only make the trigger refuse: the challenge fails closed and
  is repeated at the next heartbeat.
- **Readers in other transactions** see either the row or its ledger entry,
  never neither. The delete and the ledger insert commit together. R1, R2 and
  R3 read both tables in the same statement or transaction snapshot.
- **Anchors cannot change during the prune.** Acceptance takes the same lock.
- **Idempotence holds as in #632.** A replayed key is the newest row and never
  a victim. A tombstoned key stays refused.
- **Backup and restore:** `pg_restore` loads data before it creates triggers
  and FKs. The ledger and the new column are ordinary data.

### 2.8 Audit

- **What remains for a compacted anchor:**
  - its tombstone: every field except the body;
  - its ledger row: the full `host_generation`, the receipt hash, the
    challenge ID and `accepted_at`.

  An audit can check a captured challenge ID, a receipt hash or a generation
  preimage. The generation preimage check is new: re-marshal the ledger's
  `host_generation` and compare its hash.
- **What is lost** is the receipt body of anchors more than 24 h old, which no
  reader or report uses (§1). This is the same trade #628 accepted for
  non-anchors.
- **Retirements keep every field**, `retirement_key` included.
- **Operator query** (to add to [nodes](operator/nodes.md#control-plane-qualification-history)):

  ```sql
  SELECT count(*) AS anchors_compacted, count(DISTINCT host_generation->>'boot_id') AS boots FROM node_qualification_anchors WHERE node_id = '<node>';
  ```

## 3. Migration: summary

**Yes, one migration (`0070`).** It contains:

- the ledger table and its index;
- `retirement_key` on tombstones;
- the replaced deferred delete trigger;
- the ledger insert and immutability triggers.

It moves no row and changes no existing row. A version-69 database upgraded
to 70 answers every reader the same until the first challenge compacts.

Go changes in the same release:

- `pruneQualificationsSQL` split into the two statements with one `now`;
- `QualificationRetiredPruneAge = 7 * 24h`;
- R1, R2 and R3 read the ledger, and the source-scan guard;
- the operator docs.

`0070` must not ship without the reader changes. Without them, R2 and R3
would refuse a compacted anchor's pair.

## 4. What the operator sees at `qualification_history_full`, and what to do today

**Symptoms** (on a release with #632/#633, before this fix):

- The node is `Validating` within 15 minutes of its last acceptance. Every
  reader that needs Ready refuses (admission, restart, delivery, resume,
  transition, restores, guest exec, capacity; see
  [§1 of the retention doc](cp-qualification-row-retention.md#what-happens-at-the-cap-today-and-at-rev_s3)).
- The certificate keeps rotating, and the agent keeps heartbeating.
- The agent logs, at each heartbeat:

  ```
  qualification challenge refused by control plane (HTTP 409, control-plane qualification history full; it frees space as settled rows age past 24 h)
  ```

  **In the anchor case the second clause is false.** Nothing ages out. The
  fix makes it true again. Until then, nodes.md should say so.

**Diagnosis:**

```sql
SELECT count(*) AS live,
 count(*) FILTER (WHERE retired_at IS NOT NULL) AS retired,
 count(*) FILTER (WHERE accepted_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM node_qualifications n WHERE n.node_id=q.node_id AND n.generation_sha256=q.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>q.accepted_at OR (n.accepted_at=q.accepted_at AND n.id<q.id)) AND n.receipt->'host_generation'=q.receipt->'host_generation')) AS anchors,
 count(DISTINCT q.receipt->'host_generation'->>'boot_id') AS boots
FROM node_qualifications q WHERE q.node_id = '<node>';
```

The case is permanent when `anchors + retired` is close to 1,024. If `live` is
1,024 but `anchors + retired` is well below it, the node is in the transient
case, and it heals as rows age past 24 h.

**Recovery available today:** none that keeps the node ID.

- `qualification-recover` only retires, so it adds no room.
- A manual `DELETE` is refused by 0069's triggers, which keep anchors and
  retired rows.
- Disabling those triggers (`ALTER TABLE … DISABLE TRIGGER`,
  `session_replication_role`) is unsupported. It would change R2 and R3
  answers for machines that still reference those generations.

The supported path is the
[revoked-host procedure](operator/nodes.md#re-using-a-revoked-host). The new
node ID starts at 0 rows.

1. Typed workload teardown of the node's machines.
2. Revoke the node.
3. Tear down the agent state.
4. Re-enroll.

**Prevention until the fix:**

- Watch `anchors` with the query above. Warn above about 800.
- Stop helper restart loops early. A loop at the rate limit fills the history
  in about 4 days (§1.6).
- Once a release with `0070` is installed, the first challenge compacts 64
  anchors. A node that is already full qualifies again in place, with no
  re-enrollment.

## 5. Test plan and days to the cap after the fix

**PG integration (`-tags integration`, lab-host runner), each with an
independent oracle ledger of every accepted pair:**

1. **Hourly restarts, 60 virtual days:**
   - renewals every 867.5 s;
   - a new cgroup inode every hour, a reboot (new boot ID) every 7 days,
     A → B → A handoffs, and two retirements.
   - Every simulated day check that live ≤ 40 + the challenges of the last
     24 h 20 min + 1, that the cap is never met, and that the ledger ∪ live
     anchors equals the oracle.
   - Check R1 (same-boot cgroup change, after compaction), R2 (a registration
     of each past boot), R3 (a compacted same-boot source) and the R4 union
     query, each against the oracle.
2. **Crash loop, 30 virtual days:** challenges at the 256-per-24-h limit, each
   on a new generation and accepted. Live stays at most about 300. The rate
   limit is the only refusal, never `qualification_history_full`.
3. **Upgrade:**
   - A version-69 database with a node at 1,024 live rows, 900 of them
     anchors, built with the 0069 code.
   - Migrating to 70 changes no row.
   - The first challenge compacts 64 rows and is issued.
   - Later challenges converge to the steady state.
   - A legacy `host_generation` spelling keeps its own ledger row.
4. **R1 fallback edges:** a ledger `host_generation` whose hash does not match,
   one with an unknown field, one failing the host-generation predicate, and an
   older-boot generation. Each gives `ErrNoCapacity`.
5. **Guards:**
   - deleting an anchor without its ledger row is refused;
   - a ledger insert without a live source, with a different
     `host_generation`, receipt hash or `accepted_at`, or with an unaccepted
     source is refused;
   - a ledger row whose source was not removed fails the deferred FK at
     commit;
   - an update, delete or `TRUNCATE` of the ledger is refused, and so is a
     `TRUNCATE` of `nodes`;
   - a retired row younger than 7 days is refused;
   - a retired tombstone without its `retirement_key` is refused.
6. **Atomicity and timing:**
   - injected failures after the ledger statement, after the delete and at the
     new row's `INSERT`: nothing changes;
   - a pending refusal rolls back the compaction;
   - a row at the 24-h boundary between the two statements, through a test
     hook that sleeps between them: both statements use the same `now`;
   - 8 concurrent challenges;
   - admission's `SKIP LOCKED` while compaction holds the lock;
   - lock hold with 64 anchors compacted, bounded as in #632.
7. **Recovery wire:**
   - the status of a pruned retired key: `pruned`, with no retirement fields
     on the wire;
   - retire replay of it: `ErrUnavailable`;
   - A.2's `internal/nodeclient` decoding tests stay unchanged and pass.
8. **Source-scan guard:** fails on a new historical `node_qualifications`
   reader that does not also read the ledger. Exercise it on a planted
   fixture.
9. **Backup and restore:** the M7-01 local drill with a compacted node, and the
   readers answer the same after the restore.

**Mutations, each to be killed:**

- no ledger insert;
- each reader without its ledger branch;
- R1 without the hash check or without the strict decode;
- two clock reads instead of one `now`;
- a retired age of 0 or 24 h;
- the trigger without its ledger clause or with a non-deferred FK;
- `ON CONFLICT` removed (the A → B → A case);
- the tombstone without `retirement_key`.

**Node side:** no code change. Add one sentence to nodes.md, with a unit test
that foreign entries are counted and kept.

**Days to the cap after the fix.** Live rows are bounded by:

- the 40 newest;
- plus the rows whose newest timestamp is within 24 h. Those were issued in the
  last 24 h 20 min. The rate limit allows 256 in any 24 h, and in practice
  only a few more in the extra 20 min;
- plus the pending row;
- plus the retired rows younger than 7 days.

Anchors no longer count after 24 h.

| Restart rate | Today (§1.6) | After the fix: steady live rows | After the fix: days to the cap | Ledger growth |
| --- | --- | --- | --- | --- |
| Normal (≈ 3 generations a week) | ≈ 5.7 years | ≈ 100–140 | **never** | ≈ 150 rows (≈ 0.3 MB) a year |
| Hourly helper restart | ≈ 38 d | ≈ 125–165 | **never** | ≈ 8,760 rows (≈ 16 MB) a year |
| Crash loop at the rate limit | ≈ 4 d | ≤ ≈ 300 | **never** | ≤ 256 rows (≈ 0.46 MB) a loop day |

"Never" holds while operator retirements stay below about 470 in any 7 days.
Above that, the cap is met only until the oldest retirements pass 7 days, so it
heals by itself. It is not permanent.

## 6. Where it lands

- **The release after `REV_S3`.** Preferably the same one as #632 and #633: it
  closes the residual before any node can meet it, and the crash-loop case
  takes only about 4 days. It may also follow in a later release, because
  §4's upgrade compacts a full node in place.
- **No re-freeze.** M5 installs live 1–4 days on `REV_S3`, which has neither
  #632 nor this design.
- **Docs to update with the code:**
  - [nodes](operator/nodes.md#control-plane-qualification-history): the
    anchor and ledger query, the corrected log-line caveat, and the
    foreign-entries sentence;
  - the residual paragraph of
    [CP qualification row retention](cp-qualification-row-retention.md);
  - [multi-generation contract](design/multi-generation-reboot-contract.md)
    §4.1: completeness over live ∪ ledger;
  - the register's OPS-35 next action.

## Open questions for the reviewer

- **R1's narrowing.** Restart of a machine whose generation was compacted no
  longer re-checks the old receipt's *smoke evidence* under the current
  predicate. It still checks the host-generation part and the hash binding. Is
  that acceptable? The alternative is to keep anchor bodies of the current
  boot for N days, but at hourly restarts that brings back hundreds of live
  rows.
- **7 days for retired rows**, or the same 24 h as every other row? Every
  retirement field survives in the tombstone either way.
- **Phase 2:** design it with tombstone retention, or close it as accepted
  growth (about 16 MB a node a year at the hourly worst case)?
