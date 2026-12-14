# Qualification anchor retention (residual of #632)

**Status:** implemented in the release after `REV_S3`, together with #632
and #633 (migration `0071`, and its UPDATE guard `0072` (§2.5);
`internal/enrollment/qualification_retention.go`,
`internal/machines/qualification_anchors.go`). The design below was read at `6ab00915`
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
    re-validation (§1, R1). **Review decision:** restart stops re-checking a
    prior generation's smoke evidence on both paths, live and compacted, so
    its answer does not change when a row is compacted. The prior generation
    is still honoured only if its `host_generation` passes today's
    host-generation predicate and equals, apart from the cgroup inode, the
    current Ready row, which passes the full current predicate (§1.2).
  - No reader needs a retired row after the node has cleared its progress. The
    retirement fields can live in the tombstone.
- **Recommendation: phase 1, compaction (§2).** Migration **`0071`** adds an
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

The historical readers at `6ab00915`, before the anchor ledger, are these. §2.4 lists how R1–R3 changed: R2 and R3 now also match `node_qualification_anchors` (`internal/machines/qualification_anchors.go:34`).

| # | Reader | Reads | Which anchors can ever change its answer |
| --- | --- | --- | --- |
| R1 | Restart, `machines/restart_generation.go:26` at `6ab00915` (from `restart.go:115`) | The newest accepted row of `(node, old.NodeGeneration)`, **receipt body**: strict decode, `ValidQualificationEvidence`, the digest and the operation ID, then `restartCgroupInodeCompatible` (`machines/restart_generation.go:77`) against the current row | Only an anchor of a generation that is (a) the `NodeGeneration` of some machine's current command on the node and (b) from the **current boot**. `restartCgroupInodeCompatible` lets only the cgroup inode differ. For an older-boot generation both "absent" and "present" give `ErrNoCapacity`. |
| R2 | Reboot ownership, `machines/reboot_ownership.go:49` at `6ab00915`. Called by `RegisterRebootRoot` (`machines/reboot_retirement.go:104`), `ConfirmRebootRoot` (`:172`), `AdmitRebootRetirement` (`:225`), collection (`machines/reboot_collection.go:292`) and cleaned-owner collection (`reboot_cleaned_owner.go:184`) | `EXISTS` of an accepted row with `generation_sha256` and `receipt->'host_generation'` equal to the registration's `OldGeneration`. Retired rows are included. No body is read | Anchors of **older boots only**: the registration requires `OldGeneration.BootID != CurrentGeneration.BootID` (`hostruntime/reboot_retirement.go:459`). There is **no age bound**. A later registration may replace an expired one, or follow another reboot (`:638`), as long as the host keeps that boot's records. The answer matters while any CP record can still be recovered under that generation: held machines (open reservation plus an incarnation on it) and cleaned owners. |
| R3 | Transition preparation and delivery: `transitionQualificationsFresh`, `machines/checkpoint_transition_preparation.go:140` at `6ab00915`, called by preparation (`:207`) and again at delivery (`internal/machines/checkpoint_transition_delivery.go:40`) | `EXISTS` of an accepted source row with `host_generation` equal to the evidence's source qualification. Retired rows included, no body read | Only **current-boot** anchors. `ValidateCheckpointTransitionDiff` (`hostruntime/checkpoint_transition.go:95-124`) compares source and target with only the helper, artifact-helper, node-executable and, with `AllowCgroupRecreation`, cgroup fields cleared, so the boot IDs must match. The target must be the node's current Ready row (`internal/machines/checkpoint_transition_preparation.go:163`). An older-boot source is refused before `internal/machines/checkpoint_transition_preparation.go:156`. |
| R4 | Multi-generation v3 completeness (`design/multi-generation-reboot-contract.md` §4.1, **Proposed**; the CP refuses v3 typed today, `machines/reboot_v3.go`) | `DISTINCT generation_sha256` of accepted rows of one **old** boot and workspace (boot ID, workspace device and inode taken from `host_generation`), retired and expired rows included. No body read | Every generation of each older boot that can still be registered (as R2). The design's premise "rows are never deleted … the set of accepted rows only grows" (§4.1 notes) is already false after #632 for non-anchors. It must hold for the **pair set**. |
| R5 | Recovery: `QualificationStatus` and `RetireQualification` (`enrollment/qualification_recovery.go:35`, `:111`) and `Challenge`'s idempotent lookup (`internal/enrollment/qualification.go:77`) | One row **by request key** | Only the row of the key the node holds. The node holds only its newest key and clears it once the archive returns (A.2). A pruned key gets its tombstone (`pruned`), so the node reports a restored state directory, not another database. Anchors play no part. |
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

**Review decision (smoke re-check).** Dropping the smoke re-check is
acceptable. It must be dropped on **both** paths, with one rule for both.

- **Why it adds no safety.** Restart honours a prior generation only through
  `restartCgroupInodeCompatible` (`restart_generation.go:77`). That compares
  the whole `HostGeneration` struct, apart from the cgroup inode, with the
  current Ready row. That row passes the full current
  `ValidQualificationEvidence` at `:41`. It is also joined to a non-revoked
  artifact policy with an equal manifest (`restart.go:108`).
  - So every policy-bearing field of the prior generation equals a value the
    CP accepts today: boot, helper, artifacts, preflight policy digest,
    resource envelope, runtime profile and kernel.
  - "Its recorded policy or fingerprint is still accepted" therefore holds by
    construction.
  - Forced re-qualification would add nothing: the current Ready row already
    is a current-rules qualification of the same configuration.
  - The old receipt's smoke evidence describes one smoke run in a delegated
    cgroup that has since been recreated. The replacement command and every
    delivery grant are bound to the current generation (`restart_generation.go:18-19`).
- **It is not "honoured forever".**
  - R1 honours only generations of the **current boot**, because `BootID` is
    in the compared struct. A compacted generation stops being usable by
    restart at the next reboot.
  - R2 and R4 honour a compacted pair for as long as recovery of its boot
    lasts. But they read existence only. They authorize recovery and cleanup
    of owners the CP already records under that generation, never new
    execution. "This node ran this generation" is a historical fact that a
    later, stricter rule does not revoke.
- **Why both paths.** Suppose the live path kept the smoke re-check and only
  the ledger path dropped it. Then a CP upgrade that tightens the smoke
  predicate would refuse a restart while the prior row is live, and allow the
  same restart once the row turns 24 h old and is compacted. Retention must not
  change an authorization answer.
- **The rule (R1, both paths).** `before` is taken from the stored
  `host_generation`: the live receipt's, or the ledger row's. It is honoured
  only if all of these hold:
  - it decodes strictly into `HostGeneration` (`DisallowUnknownFields`,
    ≤ 65,536 bytes);
  - its re-marshalled hash equals `old.NodeGeneration`;
  - it passes the host-generation part of `ValidQualificationEvidence`
    (`valid()`, architecture `amd64`, `Artifacts.Valid()`, a
    `PreflightPolicySHA256` digest), through one new exported method;
  - `restartCgroupInodeCompatible(before, after)` holds, with `after` passing
    the full current predicate, as now.

  The live path also keeps its integrity checks on the stored row: a strict
  receipt decode, the receipt hash and the operation ID. Those are integrity
  checks, not policy. The ledger's insert trigger (§2.5) gives the same
  binding for a compacted row.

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
- **Why correctness does not depend on the 7 days (review).**
  - A retired row can be a victim only once 40 newer rows of the node exist
    (rule 2).
  - Only `Challenge` adds rows, and only for a new request key.
  - The agent asks for a new key only after the retirement's progress is
    cleared (`internal/nodeclient/recovery.go`: progress holds one key, and a
    challenge uses that key).
  - So while recovery can still ask about a retired key, its row is among the
    40 newest and is never pruned, whatever the age rule.
  - The tombstone keeps `retired_at` and `retirement_key` for good. No audit
    needs the row itself for longer.
  - The 7 days are kept as a diagnosis margin only.

### 1.4 What #632 already guarantees, and what changes

#632's rules 1–4 (current, 40 newest, settled, older than 24 h) are diagnosis
and idempotence rules. This design keeps them unchanged. It changes only the
two other rules, numbered as in `pruneQualificationsSQL`
(`enrollment/qualification_retention.go`):
- rule 5 (retired) goes from *keep* to *keep for 7 days* (rule 5′);
- rule 6 (anchors) goes from *keep* to *compact*.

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
  flaps on every loop iteration (at most one archive per iteration, targeting 30 s
  between attempt starts, `cmd/node-agent/main.go:30`) can archive about 2,880 a day. It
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

### 2.2 The anchor ledger (migration `0071`)

```sql
CREATE TABLE node_qualification_anchors (
 node_id text NOT NULL REFERENCES nodes(id),
 generation_sha256 text NOT NULL CHECK (generation_sha256 ~ '^[0-9a-f]{64}$'),
 host_generation jsonb NOT NULL CHECK (jsonb_typeof(host_generation)='object' AND host_generation ? 'boot_id'),
 host_generation_digest text NOT NULL CHECK (host_generation_digest ~ '^[0-9a-f]{64}$'), -- set and checked by the insert trigger (§2.5)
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
  - **It cannot be a generated column (review).** PostgreSQL requires an
    immutable generation expression, and `convert_to` is `STABLE` in
    `pg_proc`. The migration would fail with "generation expression is not
    immutable". The column is an ordinary one. The `BEFORE INSERT` trigger
    (§2.5) sets it or checks it, and a trigger may call stable functions.
    The migration test must apply `0071` on the lab PG 16.
  - The digest is a storage key only. Every reader and the delete trigger
    match the pair with `jsonb` equality on `host_generation`, exactly as
    the live queries do, never with the digest.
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

1. **Read `now` once** (`SELECT clock_timestamp()`).
2. **Select the victims once** (at most 64, `ORDER BY issued_at, id`) into an
   ID list, and pass that list (`$ids::text[]`) to both statements below.
   *Review:* the first draft let each statement recompute the victims from the
   same `now`. That is correct today, because statement 1 does not change
   `node_qualifications`. But it makes the equality of the two sets depend on
   two copies of one predicate. With one list, a row turning 24 h old between
   the statements, or a later edit to one copy, cannot give a victim with no
   ledger row. The deferred trigger stays the backstop. A victim is a row that
   meets all of these:
   - rule 1: not `nodes.qualification_id`;
   - rule 2: older than the 40th newest by `(issued_at, id)`;
   - rule 3: settled;
   - rule 4: `GREATEST(expires_at, accepted_at, valid_until, retired_at) < now − 24 h`;
   - **rule 5′:** `retired_at IS NULL OR retired_at < now − 7 days`.

   **There is no anchor exclusion (rule 6) any more.**
3. **Statement 1, ledger:** for each victim that is an anchor (the 0069
   predicate: no newer accepted live row of its pair),
   `INSERT INTO node_qualification_anchors … SELECT node_id, generation_sha256, receipt->'host_generation', id, receipt_sha256, accepted_at FROM node_qualifications WHERE id = ANY($ids) AND <anchor> … ON CONFLICT (node_id, generation_sha256, host_generation_digest) DO NOTHING`.
   - A conflict means the pair is already in the ledger: the node went
     A → B → A, and A's earlier anchor was compacted. The pair answer is the
     same.
   - The conflict target is named. A bare `DO NOTHING` would also swallow a
     `(node_id, challenge_id)` duplicate, which must fail loudly.
4. **Statement 2, tombstones:** #632's `DELETE … RETURNING` into
   `node_qualification_tombstones`, over `id = ANY($ids)`. It now also copies
   `retirement_key`.
5. **Count, pending, cap and rate:** unchanged. Tombstones and ledger rows
   are not counted.

**The upgrade case.** A node that is already at 1,024 live rows qualifies at its
first challenge on the new release, because 64 of its old anchors are now
victims. The lock hold grows by up to 64 small inserts. #632 measured 64 removals
at 75 ms on the lab host.

*Review:* a refusal after the prune rolls the compaction back. A full node
that is also at the daily rate limit (a crash loop that just ended) therefore
compacts nothing until the 24-h window rolls. It then compacts and qualifies
at its next heartbeat. This is self-healing, within 24 h, and needs a test
(§5, item 3).

### 2.4 Reader changes (the same release)

| Reader | Change |
| --- | --- |
| R2 `machines/reboot_ownership.go:61`, R3 `machines/checkpoint_transition_preparation.go:156` (preparation and delivery) | One statement: `EXISTS(<live, as now>) OR EXISTS(SELECT 1 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb)` |
| R1 `restart_generation.go:28` | Read the newest live accepted row of `old.NodeGeneration` first. Only if there is none, read the ledger row (`ORDER BY accepted_at DESC, challenge_id LIMIT 1`). Under READ COMMITTED each statement takes its own snapshot, so this order matters: a prune that commits between the reads has already committed its ledger row. Reading the ledger first could see neither. A single `UNION ALL` statement is equally correct. Then apply **one rule to both paths** (§1.2): strict decode of `host_generation`, the hash equal to `old.NodeGeneration`, the host-generation part of `ValidQualificationEvidence` through a new exported `HostGeneration` method, then `restartCgroupInodeCompatible` as now. The live path keeps its receipt-integrity checks (strict receipt decode, receipt hash, operation ID). It no longer applies the smoke predicate to the *prior* receipt. Anything else is `ErrNoCapacity` |
| R4 v3 completeness (when step 7 implements it) | `SELECT generation_sha256 FROM <live accepted> UNION SELECT generation_sha256 FROM node_qualification_anchors`, with the same boot and workspace filters. Amend §4.1's note to "the ledger is append-only, so the set of accepted pairs only grows". The step-3b source-scan guard then covers the ledger too |
| R5, R6 | No change. The status reply's `pruned` object keeps its wire fields. The retirement fields stay in the database only, because A.2 refuses a `pruned` that carries `retired_at` |

A **source-scan guard** (Go test, like the reboot-fence completeness test) lists
every `FROM node_qualifications` that is not joined through `qualification_id`.
It fails on a new historical reader that does not also read the ledger.

### 2.5 Database enforcement (`0071`, consistent with `0069`)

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
    (0069) **or the pair's ledger row exists** (new). The ledger clause
    matches `node_id`, `generation_sha256` and
    `host_generation = OLD.receipt->'host_generation'` (`jsonb` equality),
    not the digest and not `challenge_id`. In the A → B → A case the ledger
    row names an earlier challenge.

  An anchor can therefore leave `node_qualifications` only into the ledger,
  whatever code path deletes it.
- **New `BEFORE INSERT` on `node_qualification_anchors`:**
  - The row named by `challenge_id` must exist live, accepted, of the same
    node.
  - Its `generation_sha256`, `receipt_sha256`, `accepted_at` and
    `receipt->'host_generation'` must equal the new row's.
  - It sets `host_generation_digest` from `NEW.host_generation`, or refuses
    a supplied value that differs.

  A ledger row can therefore never be invented. With the deferred FK, it is
  an accepted row that was removed in the same transaction, so its pair was
  in the live pair set.
  - The trigger fires before `ON CONFLICT` is evaluated. A conflicting
    insert is checked too, and is then skipped.
- **The ledger is immutable:** `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE`
  refuse, as for tombstones. Phase 2 would replace this guard in its own
  migration.
- **`TRUNCATE` (review).** Row triggers, the deferred delete trigger
  included, never fire on `TRUNCATE`. So 0069 and 0071 protect
  `node_qualifications` through the FK graph:
  - `TRUNCATE node_qualifications` alone is refused, because
    `nodes.qualification_id` references it.
  - With `CASCADE`, it also truncates `nodes`, which in turn truncates the
    tombstones and the ledger (both reference `nodes`). Their `BEFORE
    TRUNCATE` triggers then refuse the whole statement.
  - `TRUNCATE node_qualification_tombstones CASCADE` reaches the ledger
    through its FK. Both refuse.
  - The guard test lists each of these.
- **`reject_tombstoned_qualification`:** unchanged.
- **UPDATE guard (migration `0072`, OPS-35; the gap the review of #639
  found).** Until `0072` an UPDATE of `node_qualifications` was not guarded,
  as since `0006`. Un-accepting an anchor let it leave as an expired
  unaccepted row with no ledger row, rewriting its receipt or generation moved
  it to another pair, and moving its timestamps back passed the 24-h and 7-day
  rules early. `0072` adds `node_qualification_update_guard`, a `BEFORE UPDATE`
  row trigger (`guard_qualification_update()`), which refuses with that
  constraint name every UPDATE except the product's two:
  - **accept** (`AcceptQualification`, `enrollment/qualification.go`): a
    pending, unretired row gets `receipt`, `receipt_sha256`, `accepted_at`
    and `valid_until`. `accepted_at` must lie between the current
    statement's start (`statement_timestamp()`, or the transaction's start if
    that is later) and the trigger's clock read, as `clock_timestamp()` does,
    so it is never back-dated, even by a long-open transaction;
  - **retire** (`RetireQualification`, `enrollment/qualification_recovery.go`):
    an unretired row, accepted or pending, gets `retired_at` (in the same
    window) and `retirement_key`;
  - an UPDATE that changes no column.

  Every other column (`id`, `node_id`, `request_key`, `epoch`,
  `generation_sha256`, `issued_at`, `expires_at`, and any column a later
  migration adds: the trigger compares the whole row) never changes. An
  accepted row's receipt, receipt hash, `accepted_at` and `valid_until` never
  change, a retirement is never changed or cleared, and the two transitions
  are separate statements. `0069`'s `node_qualification_key_tombstoned`
  still fires first on a rename (row triggers fire in name order) and keeps
  its own refusal. `0072` adds no row and changes no row. These are the only
  two product UPDATEs of the table (`git grep` of `internal/`, `cmd/`,
  `scripts/` and the migrations at `ef8ff3a7`); the source-scan guard
  (`machines/qualification_readers_test.go`) allowlists each one.
  - **Fixtures.** The integration suites rewrote accepted rows in place in
    about 60 places. They now build rows the product's way through
    `internal/qualificationtest`, a package that builds only with the
    `integration` tag (a product import fails the build). `Requalify` gives a
    node a new current qualification as its next accepted challenge would (a
    new accepted row, then the `nodes` pointer: INSERT only). Seeds insert
    rows already accepted, retired or legacy-shaped. `Age` is the one fixture
    pattern that needs the guard off: the product reads only
    `clock_timestamp()`, so a retention simulation cannot wait days. It shifts
    every timestamp of the chosen rows by one amount, with the owner's
    `ALTER TABLE … DISABLE TRIGGER node_qualification_update_guard` inside
    its own transaction (or a test hook's), and checks the guard is enabled
    again. The guard has no test switch. The restart case that un-accepted
    the prior generation's row is replaced by a newer pending challenge of
    that generation (`historical_pending`): an admitted generation can no
    longer lose its accepted row, live or compacted.
- **Guard scope (review of #639).** The guards are a backstop against a code
  path that removes the wrong row, not against a writer that sets out to bypass
  them. `migrations/qualification_anchor_bypass_integration_test.go` pins each
  boundary on PostgreSQL 16:
  - **Hold:** any order of the ledger insert and the delete in one
    transaction (the ledger row must be written while its source is live),
    deferred constraints set `IMMEDIATE` at any point, a ledger row for
    another node, an insert-then-delete of a new accepted row in one
    transaction (refused by the 24-h rule), `INSERT … ON CONFLICT DO UPDATE`
    and `MERGE … DELETE`/`UPDATE` on the ledger, every `TRUNCATE … CASCADE`
    path with either table's `TRUNCATE` trigger alone, a ledger row of the
    same `host_generation` under another node or another generation, and a
    DELETE that could cascade (no FK reaches the ledger or the tombstones
    with an action). Since `0072`, also every UPDATE the product does not
    make (`migrations/qualification_update_guard_integration_test.go`, one
    subtest each): un-accepting (also followed by the removal), a changed
    receipt body, host generation, receipt hash, `accepted_at` (back or
    forward), `valid_until`, generation, node, request key, ID or epoch, a
    moved challenge window or `issued_at` alone on an accepted, current or
    pending row, a partial acceptance (refused by the guard before `0006`'s
    CHECK), a back-dated or future acceptance (also by one second), acceptance
    of a retired row, accept and retire together, a back-dated or future
    retirement (also by one second, and followed by the removal), un-retiring,
    a changed retirement key, and the same through
    `INSERT … ON CONFLICT DO UPDATE`, `MERGE … UPDATE`, `UPDATE … FROM` and a
    whole-table UPDATE; a second acceptance or retirement of a row the
    product's own statements just accepted or retired is refused too.
  - **Do not hold, by design:**
    - a superuser's `session_replication_role = replica` skips every trigger
      and FK. A non-superuser cannot set it (`42501`);
    - the tables' **owner** can `ALTER TABLE … DISABLE TRIGGER` the guards
      (not the FK triggers, which need a superuser). The control plane's
      database role owns the tables, because it applies the migrations at
      start (`cmd/control-plane/main.go`). A non-owner cannot (`42501`). The
      same holds for `0072`'s update guard, which the fixtures' `Age` relies
      on;
    - an UPDATE of `node_qualifications` was not guarded until `0072`
      (above). That gap is closed.
    - `0072` bounds *when* an acceptance or retirement is stamped (between
      the current statement's start and the trigger's clock read), so a
      back-date is bounded by how long the writer's one UPDATE statement has
      been running, not by its transaction's age. It does
      not pin the acceptance's `valid_until` to the product's 15 minutes
      (only `0006`'s `valid_until > accepted_at`): that value is set once and
      never rewritten, but a writer with UPDATE rights could choose it. The
      prune reads it only inside `GREATEST(expires_at, accepted_at,
      valid_until, retired_at)`, so a later value keeps a row longer, never
      shorter; the same writer could set `nodes.qualification_valid_until`
      directly, which no qualification guard covers.
  - **Restore:** `pg_restore` of a full dump creates the triggers and FKs
    after the data, as `cprecovery.Restore` does. A data-only restore into an
    existing schema would fire the ledger's insert trigger and refuse every
    ledger row, whose source is gone by construction.
- **Reboot-fence classification:** add the ledger to
  `migrations/reboot_fence_completeness_integration_test.go`'s exempt list:
  "compacted generation anchors; node scoped, no machine lineage".

**Migration number.** The design was written as `0070`, then the newest free
number. #640 (publication journal retention) merged first with `0070`, so
this migration is `0071`, renumbered in the review of #639: the file name,
its `//go:embed`, its plan entry (`Version70SHA256` is #640's), the version
prefix of its integration tests and these docs. The deleted-owner
registration design (#601, §3.4) planned "the next free number" too, which is
now the next one after `0073`: the UPDATE guard took `0072`, and `0073` is
reserved for the expired-certificate ticket fix. The multi-generation step-7
migration and any other recovery-ticket schema are unnumbered.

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
  never neither. The delete and the ledger insert commit together.
  - R2 and R3 read both tables in one statement, so with one snapshot.
  - R1 reads live first, then the ledger (§2.4). A prune that commits between
    the two statements has already made its ledger row visible to the second.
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

**Yes, one migration (`0071`).** It contains:

- the ledger table and its index;
- `retirement_key` on tombstones;
- the replaced deferred delete trigger;
- the ledger insert and immutability triggers.

It moves no row and changes no existing row. A version-70 database upgraded
to 71 answers every reader the same until the first challenge compacts.
A second migration, `0072`, closes the UPDATE gap the review of #639 found
(§2.5, "UPDATE guard"). It adds one trigger and changes no row.


Go changes in the same release:

- `pruneQualificationsSQL` split into a victim select (one `now`, one ID
  list) and the two statements over that list;
- `QualificationRetiredPruneAge = 7 * 24h`;
- R1, R2 and R3 read the ledger, R1 with one rule for both paths (§1.2), and
  the source-scan guard;
- the node agent's typed refusal text (§4), with its tests;
- the operator docs.

`0071` must not ship without the reader changes. Without them, R2 and R3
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

  **In the anchor case the second clause is false.** Nothing ages out.
  *Review:* the fix does not make it true either.
  - After `0071`, retired rows free only after 7 days.
  - A pre-`0071` control plane never frees anchors.
  - The agent cannot tell which control plane it talks to, because the reply
    is only `{"error":"qualification_history_full"}`.

  **Plan:** change the agent's constant text
  (`internal/nodeclient/qualification.go:109`, `refusalQualificationHistoryFull`)
  to a clause that is true against every control plane, for example:

  ```
  control-plane qualification history full; see the operator guide, control-plane qualification history
  ```

  Update its expectations in `internal/nodeclient/qualification_retention_answers_test.go:51`
  and `cmd/node-agent/qualification_history_retention_test.go:128`, and the
  quoted line in [nodes](operator/nodes.md#other-qualification-states-that-keep-the-agent-up).
  nodes.md then explains both cases:
  - with `0071`: transient, healing within 24 h, or 7 days for retired rows;
  - without `0071`: permanent when `anchors + retired` is near 1,024 (below).

  The agent change ships with the same node release as #633. If `0071` slips
  out of #632's release (§6), that release's nodes.md must carry the
  permanent-case caveat.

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
- Once a release with `0071` is installed, the first challenge compacts 64
  anchors. A node that is already full qualifies again in place, with no
  re-enrollment. If it is also at the daily rate limit, this happens once the
  24-h window rolls (§2.3).

**Recovery path for a node already at the cap (review decision).** The
in-place compaction on upgrade *is* the recovery path. No operator command is
added.
- **The prune already runs at every heartbeat.** The agent repeats its
  deferred challenge then, and that challenge runs the prune. A hand-run
  "compact now" command would only call the same prune earlier.
- **A command could not help a pre-`0071` control plane.** There, the 0069
  triggers refuse to remove an anchor at all.
- **A manual anchor delete stays forbidden.** It is exactly what the triggers
  exist to refuse.

What closes the gap is the release gate in §6: `0071` ships in the same
release as #632. Both are on the unreleased integration branch, so no
released control plane ever has the permanent state. Until then, the
diagnosis query above and the ledger query (§2.8) are the operator's
read-only tools.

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
     of each past boot), R3 (a compacted same-boot source, at preparation
     **and at delivery**, prepared while live and delivered after compaction)
     and the R4 union query, each against the oracle.
   - Compact a retired accepted anchor after 7 days. R2 and R4 still answer
     its pair.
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
   - The same full node, also at the daily rate limit: each challenge is
     refused `qualification_rate_limited`, and the compaction rolls back with
     it (no row changes). Once the window rolls, it compacts and is issued.
   - `0071` applies on the lab PG 16 (the digest column is not generated),
     and `migrate.go`'s plan entry and `SHA256` constant match the file.
4. **R1 fallback edges:** a ledger `host_generation` whose hash does not match,
   one with an unknown field, one failing the host-generation predicate, and an
   older-boot generation. Each gives `ErrNoCapacity`.
   - **Equivalence (review).** For every R1 fixture, the answer with the prior
     row live equals the answer after it is compacted.
   - Include a prior receipt that fails today's smoke predicate but passes
     the host-generation predicate: allowed on **both** paths.
   - Include a prior generation that differs from the current one in the
     preflight policy digest, the helper or the artifacts: refused on both.
   - **Read order:** a reader that runs its live read before a concurrent
     compaction commits and its ledger read after it still finds the pair.
5. **Guards:**
   - deleting an anchor without its ledger row is refused;
   - a ledger insert without a live source, with a different
     `host_generation`, receipt hash or `accepted_at`, or with an unaccepted
     source is refused;
   - a ledger row whose source was not removed fails the deferred FK at
     commit;
   - an update, delete or `TRUNCATE` of the ledger is refused, and so is a
     `TRUNCATE` of `nodes`, of `node_qualifications … CASCADE` and of
     `node_qualification_tombstones … CASCADE`;
   - a ledger insert with a wrong `host_generation_digest` is refused;
   - an `ON CONFLICT` insert that repeats a `challenge_id` fails rather
     than being skipped;
   - a retired row younger than 7 days is refused;
   - a retired tombstone without its `retirement_key` is refused.
6. **Atomicity and timing:**
   - injected failures after the ledger statement, after the delete and at the
     new row's `INSERT`: nothing changes;
   - a pending refusal rolls back the compaction;
   - a row at the 24-h boundary between the two statements, through a test
     hook that sleeps between them: both statements act on the same victim
     list;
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
   fixture. It also covers `migrations/reboot_fence_completeness_integration_test.go`'s
   new exempt entry.
9. **Backup and restore:** the M7-01 local drill with a compacted node, and the
   readers answer the same after the restore.
   *Run in the review of #639* on the lab host (PostgreSQL 16.16 source and a
   separate 16.16 restore server, the server image's own `pg_dump` and
   `pg_restore`, the in-memory artifact backend):
   `TestControlPlaneDisasterRecovery` compacts one accepted generation of the
   source's node before the backup, and after the fenced and the takeover
   restore R1's ledger path, the R2/R3 pair reader and the R4 set return it,
   its ledger row, digest and tombstone are present, the four ledger triggers
   are enabled, and a ledger delete is refused. It passed.

**Mutations, each to be killed:**

- no ledger insert;
- each reader without its ledger branch;
- R1 without the hash check or without the strict decode;
- two clock reads instead of one `now`, or the two statements recomputing
  their victims instead of sharing the list;
- R1 reading the ledger before the live row;
- R1's live path keeping the prior-receipt smoke predicate (the equivalence
  test fails);
- the delete trigger's ledger clause matching by digest or `challenge_id`
  instead of `jsonb` equality;
- a bare `ON CONFLICT DO NOTHING`;
- a retired age of 0 or 24 h;
- the trigger without its ledger clause or with a non-deferred FK;
- `ON CONFLICT` removed (the A → B → A case);
- the tombstone without `retirement_key`.

**Node side:** no retention change. Two small changes:
- the typed refusal text (§4) and its two test expectations;
- one sentence in nodes.md, with a unit test that foreign entries are counted
  and kept.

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

"Never" holds while operator retirements stay below about 1,024 minus the
steady live rows. Retirements of the last 24 h are already among those rows.
*Review:* the first draft said "about 470", which matches neither case. The
correct figures are:
- about 720 retirements more than 24 h old in any 7 days at the crash-loop
  worst case (1,024 − ≈ 300);
- about 860 at the hourly rate (1,024 − ≈ 165).

Above that, the cap is met only until the oldest retirements pass 7 days, so it
heals by itself. It is not permanent.

## 6. Where it lands

- **The release after `REV_S3`, the same one as #632 and #633 (review: a
  release gate, not a preference).**
  - #632 is on `codex/network-retention-integration` and not on `main`, so
    no released control plane has the permanent anchor case yet.
  - Shipping #632 without `0071` would create a release in which a crash loop
    at the rate limit leaves a node `Validating` for good after about 4 days,
    with re-enrollment as the only way out and a false agent log line.
  - If `0071` must slip anyway, §4's in-place compaction still heals a full
    node at upgrade. That release must then carry the nodes.md caveat and the
    `anchors` watch (§4).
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

## Review decisions (#638)

Each reader claim was checked against the code at `6ab00915`. Every
`node_qualifications` query outside the tests was listed with `git grep`.
- Only R1 reads an old receipt body.
- R2, R3, R4 and R5 read the pair or the key only.
- The scripts read the 40 newest rows and the pending ones, without bodies:
  `observe-qualification.sh:591`/`:593` and `observe-terminal.sh:81`.
- The G8 continuity probe (`scripts/lab/m5_continuity.py`) is a guest-unit
  challenge, with no CP qualification rows.
- The M5 transition chain uses only `observe-qualification.sh`. The purge
  tools do not touch the table.
- The other `receipt` readers (`machines/checkpoint_network.go:20`, `machines/network.go:30`,
  `resource_capacity.go:20`, `runtime_profile_capability.go:22`,
  `machines/snapshot.go:319`) join the current row only.

The decisions:

- **R1's narrowing: accepted, with one rule for both paths** (§1.2).
  - Restart no longer re-checks a prior receipt's smoke evidence, live or
    compacted.
  - The prior generation is honoured only through the strict decode, the hash
    binding and today's host-generation predicate.
  - It must also equal, apart from the cgroup inode, the current Ready row,
    which passes the full current predicate and a non-revoked artifact
    policy.
  - No forced re-qualification: the current row is that re-qualification. Use
    is bounded to the current boot.
  - Keeping current-boot anchor bodies for N days is rejected. It would bring
    back hundreds of live rows, and it would keep the answer
    compaction-dependent.
- **7 days for retired rows: kept, as a diagnosis margin only.** Rule 2 alone
  already protects every retired row that recovery can still ask about
  (§1.3). The tombstone keeps every retirement field for good.
- **Recovery at the cap: no operator command.** The upgrade compaction is the
  recovery path (§4), and `0071` is gated into #632's release (§6).
- **Phase 2:** deferred as written. Design it with tombstone retention. At
  about 16 MB a node a year in the hourly worst case, the growth is accepted
  until then.
- **Review fixes in this revision:**
  - the R3 delivery call site;
  - the generated column `PostgreSQL` would refuse;
  - the single victim list and the named conflict target;
  - the trigger's `jsonb` pair match;
  - the `TRUNCATE` paths;
  - R1's read order;
  - the rule numbering (code: 5 retired, 6 anchor);
  - the agent's refusal text;
  - the at-cap-and-rate-limited upgrade case;
  - the retirement figure;
  - the release gate;
  - the missing tests and mutations.
