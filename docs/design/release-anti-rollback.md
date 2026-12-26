# Release anti-rollback (design, REL-05)

Status: **Proposed.** Decisions that belong to the human owner are in §6, and every
section that depends on one is marked **HUMAN**.

Implementation: slices A0–A3 (§4), which need no decision, are implemented in
[#751](https://github.com/Shapehost/shapebox/pull/751), report only. `compat.json` version
2, `internal/securityepoch`, the build epoch check and `--min-security-epoch` (A1); the node
`security-floor.json` and the `security_epoch` heartbeat report (A2); migration 0083, the
start raise, the gauges and the diagnostics field (A3). No start refuses yet: that is A4,
which needs Q2. The `path:line` citations below still refer to the base commit named here.

Base: `codex/network-retention-integration` at `1b00d1c1` (after #734). Every `path:line`
citation is against that commit, and re-checked unchanged at `2a6af8e7` (after #744). On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

Finding: [REL-05](../security/findings-register.md#rel-05) (medium), "Release verification
has no freshness or anti-rollback check". Sources: `docs/operator/known-gaps.md:18`,
`docs/signed-release-archives.md:19`, `docs/supported-versions.md:27`. Also read: the
release compatibility record (#684) and mandatory SBOMs (#730) in
`docs/signed-release-archives.md`, the INS-01 design (`docs/design/node-service-upgrade.md`,
#681) and the code cited below.

## Summary

- **Today.** A validly signed older release verifies, extracts and installs whenever the
  operator names its version. Nothing on a node or on the control plane (CP) records that a
  newer, fixed release has run. The only downgrade guard is the CP's refusal of a database
  with a migration it does not know, and that guard exists only when the fix shipped a
  migration.
- **Proposal.** Each release declares an integer **security epoch** in its signed
  `compat.json` (record version 2), and every binary carries the same number compiled in.
  The epoch rises only when a release fixes a flaw that makes older releases unsafe to run.
  Node and CP each keep a durable, monotonic **security floor**: the highest epoch that has
  run there. A node floor rises only once an upgrade completes (stage 14, after health
  stage 2), so INS-01's automatic rollback never meets it. A release below the floor is
  refused at the node-agent start, the CP start and the upgrade tools. Lowering the floor is an explicit, typed, audited override. The data
  floor of INS-01 (`node_rollback_floor`) is unchanged and never overridable.
- **Not covered.** Freshness: telling an operator that a newer release exists needs a signed,
  time-stamped statement and a distribution channel (Q6). Node or CP host root bypasses any
  tool check, as INS-01 already states for its floor.

## 1. Facts

| # | Fact | Where |
| --- | --- | --- |
| F1 | The signature authenticates bytes to a pinned key. It does not establish that a release is current. | `docs/signed-release-archives.md:7` |
| F2 | The verifier requires the operator's expected version, OS and arch, and refuses a manifest that names another. A mirror cannot swap v1.2 in for a requested v1.4. It also cannot relabel a manifest as an older format under the same signature. | `internal/release/manifest.go:96`, `internal/release/archive.go:52`, `internal/release/format4_test.go:140` |
| F3 | An older signed release verifies when it is named explicitly. There is no freshness or anti-rollback guarantee. | `docs/signed-release-archives.md:19`, `docs/supported-versions.md:27` |
| F4 | `compat.json` version 1 is a signed manifest entry with no epoch field. The strict reader accepts only version 1 and the canonical bytes, and refuses any unknown field. | `internal/release/compat.go:43-57`, `:54`, `:126-140` |
| F5 | `node_rollback_floor` is a data-compatibility floor ("reads every byte this release writes"). It may not be newer than the release itself. | `internal/release/compat.go:91-95`, `docs/design/node-service-upgrade.md:704-709` |
| F6 | The INS-01 floor rule: a downgrade target must be at or above the floor of every release that has run since the target last ran. The floors come from the installed chain's receipts, never from the target. Only the node enforces it. | `docs/design/node-service-upgrade.md:422-428`, `:704-709` |
| F7 | INS-01's anti-rollback is node-local in `upgrade-plan`, and leaves `release verify` unchanged. | `docs/design/node-service-upgrade.md:721-726` |
| F8 | A release without `compat.json` still verifies, and its receipt is byte-identical (no `compat` key). It can be an upgrade source but never a target. | `cmd/shapebox/release.go:95-103`, `docs/design/node-service-upgrade.md:717-718` |
| F9 | Automatic rollback ends at stage 11 (`admission_reopen_intent`). The new node agent first starts at stage 12. | `docs/design/node-service-upgrade.md:770-776` |
| F10 | Release binaries do not know their release version: the build passes `-buildvcs=false` and no version ldflag, so `_build_info` has no VCS revision. | `internal/releasebuild/build.go:253`, `internal/metrics/buildinfo.go:35-47`, `cmd/control-plane/metrics.go:109` |
| F11 | The control plane applies migrations at startup or checks the migrated schema when roles are split. Unknown migrations block startup. The database security floor at startup is report-only. | `cmd/control-plane/main.go:107-111`, `cmd/control-plane/database_role.go:38-50`, `migrations/migrate.go:528`, `docs/operator/upgrade.md:237-251`, `docs/operator/upgrade.md:267-276` |
| F12 | CP rollback is a restore of a pre-upgrade backup into a separate fresh installation. | `docs/operator/upgrade.md:314-318` |
| F13 | The fresh node install pins the node agent by SHA-256 only. The plan has no release identity. Optional plan fields are `omitempty`. | `internal/serviceinstall/plan.go:62-72`, `:291` |
| F14 | The node agent's state directory survives across services and is bind-mounted into the node service. A durable marker there (`revoked.json`) already stops the agent from starting. | `internal/serviceinstall/plan.go:440`, `internal/nodeclient/revocation.go:35-39`, `internal/nodeclient/client.go:393` |
| F15 | The CP already has a fleet lever against a known-bad helper: placement needs an unrevoked artifact policy, which pins the helper hash, and revocation is one-way and audited. | `internal/runtimeartifacts/artifacts.go:14`, `internal/machines/discovery.go:48`, `internal/enrollment/artifact_policy.go:152-158` |
| F16 | INS-01 slices U2 (CP authorization) and U3 (`upgrade-plan`, `upgrade-apply`) are not built. | [INS-01](../security/findings-register.md#ins-01) |

## 2. Threat and constraints

**Threat.** A validly signed older release with a known flaw runs on a node or the CP. The
causes:

- an operator mistake, a stale runbook, or automation pinned to an old version;
- an operator misled into naming an old version;
- a hand restore of old unit files or binaries.

**What the signature already stops (F2).** Forged or modified bytes, a different version
substituted for the one named, and a format downgrade within one release.

**What it does not stop.**

- An explicitly named old release (F3). This design addresses that.
- A withheld newer release (a freeze). The operator never learns that a fix exists. That is
  freshness (Q6).

**Out of scope.** Host root can run any binary. As in INS-01 (F6), every check here is an
interlock against mistakes and misdirection, not a boundary against root.

**Constraints.**

- C1. Do not contradict INS-01. Its floor stays the data floor, read from the chain and never
  from the target (F6). Its automatic rollback before stage 11 stays possible (F9).
- C2. Keep `release verify` able to verify an older release (F7). The verifier has no
  installed state to compare with.
- C3. A release without `compat.json` (REV_S3 and older) keeps verifying with a
  byte-identical receipt (F8). The fresh install path and its journal stay byte-identical
  when no new input is given (F13).
- C4. An older binary cannot enforce a floor that a newer one set. The floor has to block
  through state that the older binary already refuses, or through a check in the newer
  tooling.
- C5. Binaries do not know their release version (F10), so the epoch must be compiled in.

## 3. Proposal

### 3.1 The epoch

- **Record version 2.** `compat.json` version 2 is version 1 plus `security_epoch`, an
  integer from 0 to 65535, placed after `node_rollback_floor`. A version 2 record always
  carries the field, even at 0, and a version 1 record never does. The reader accepts the
  canonical bytes of version 1 or 2. A version 1 record and a release without a record both mean
  epoch 0. An older verifier refuses a version 2 record (F4). That does no harm, because each
  release is verified with its own authenticated `shapebox` companion
  (`docs/signed-release-archives.md:80-82`).
- **Why an integer and not a version.** A fix backported to an older line (v1.3.5 and v1.4.1)
  carries the same epoch. A version floor would wrongly refuse v1.3.5.
- **Meaning.** Epoch 0 until the first security bump, so introducing the mechanism changes
  nothing for any installation. The release author raises it by one when no older release is
  safe to run after this one.
- **Compiled constant.** A constant in a small package that every binary links. The build
  refuses a `--compat` declaration whose epoch differs from the constant in the built source.
  A tracked epoch history (epoch, first release, advisory reference) must end at the constant
  and only increase. A source test checks both.
- The receipt of `release verify|extract` reports the epoch through the existing `compat`
  object.

### 3.2 Where the floor lives

The floor is the highest epoch that has run.

**Node.**

- `security-floor.json` (version, epoch) in the node agent's state directory (F14), written
  atomically like `revoked.json`.
- At start, the node agent refuses if its compiled epoch is below the file. The error names
  both epochs, and the agent exits with a distinct code. The node unit is not changed (C3):
  only the revocation status is in `RestartPreventExitStatus`
  (`internal/serviceinstall/units.go:32-33`), so systemd retries the refusal up to the start
  limit (`StartLimitBurst=5` in 300 s, `:17-18`) and then leaves the unit failed. That is
  fail-closed. A unit change that stops the retries belongs to an INS-01 upgrade.
- If its epoch is higher, the agent raises the file. It never lowers it. **When:** while
  `service-upgrade-pending.json` (INS-01 §3.7) exists without the outcome `completed`, the
  agent checks but does not raise. It raises on the first heartbeat cycle that finds no
  pending record, or one with outcome `completed` (stage 14, after health stage 2). With no
  pending record, for a fresh install or a binary swapped by hand, that is the first start.
- The node agent and helper are one executable, but only the node agent reads the file. The
  helper still starts. A helper without a running node agent gets no grants.
- The upgrade tools also derive the floor from the chain: the highest `security_epoch` over
  every receipt with outcome `completed` (`docs/design/node-service-upgrade.md:871`). That
  differs from the INS-01 data floor on purpose. The data floor counts every release whose
  helper ran, because that helper may have written bytes. The security floor counts only a
  release that passed health stage 2. An override record (§3.3) is part of the chain: the
  chain floor is the override's new epoch, raised by every `completed` receipt written after
  the latest override. Older receipts stay in place for the data floor, which no override
  touches. The effective floor is the maximum of the chain and the file.
- **Lifetime.** The file lives only as long as the agent state directory. Re-using a host
  after revocation removes the whole directory (`docs/operator/nodes.md:257-261`), and a
  fresh install starts a new chain. So a re-enrolled node starts at floor 0, whatever ran
  there before. That includes every node after a fenced CP restore, which revokes all
  nodes (§3.4). After that, only an operator `--min-security-epoch` (A6) or the CP (Q3) can
  assert a floor.

**CP.**

- A single-row table (`security_floor`, `raised_at`), added by a migration that takes the next
  free number at implementation time. A trigger lets it only rise, except through the
  lowering function (§3.3).
- In the `migrations.Apply` transaction, after the schema check, the CP refuses to start if
  its compiled epoch is below the row (`below_security_floor`). If its epoch is higher, it
  raises the row. `shapebox bootstrap` applies migrations too (`cmd/shapebox/main.go:136`), so it
  makes the same check.
- Every CP binary older than this migration already refuses the database by F11. That covers
  C4 for pre-mechanism releases.

### 3.3 Lowering the floor (**HUMAN**, Q2)

Nothing lowers the floor implicitly. The proposed override:

- **Node.** A downgrade plan (`--downgrade`, INS-01) whose target is below the security
  floor also needs `--lower-security-floor`. The operator must type the exact confirmation
  `lower security floor <E> to <e> for <version>`. The new floor `e` is the target's epoch. A
  host-local `shapebox node security-floor-lower` takes the same confirmation for a binary that
  was swapped by hand.
  - Both write an override record (old and new epoch, target, time) under the installer data
    directory and keep it forever, like the INS-01 journals. They write that record first,
    then lower `security-floor.json`. The record resets the chain floor (§3.2), so the
    lowering applies to the upgrade tools as well as to the agent start.
  - With U2, the CP authorization must carry the override. The CP then records
    `node.upgrade.security_floor_override` (administrator actor) through SEC-07's
    `audit.RecordAndCommit`.
  - Without U2, the record is host-local only. That is the same gap that INS-01 §4.3 states.
- **CP.** An administrator route (step-up, like `node-ca-rotation`) lowers the row to a named
  epoch with the same typed confirmation. It records `release.security_floor.lower` in the
  same transaction. The raise at start records `release.security_floor.raise` (system actor).
- **Never overridable.** The data floor (`node_rollback_floor`) and the CP migration guard
  (F11) are about correctness, not policy. A security override does not bypass them.

### 3.4 The upgrade window (consistent with INS-01 Q2)

- The node floor rises only once the apply reaches `completed` (stage 14), that is, after
  the new node agent ran and passed health stage 2 (§3.2). An automatic rollback happens
  before stage 11, so it never meets a raised floor. That stays true if INS-01 Q2 adds an
  automatic rollback on a failed stage 2 (`docs/design/node-service-upgrade.md:862-864`),
  because a failed stage 2 never reaches `completed`. Receipts that end `rolled_back`,
  `node_unverified` or `rollback_failed` do not count.
- After stage 11, a way back needs an operator downgrade plan (INS-01). The plan must pass
  two checks:
  - the data floor of every newer release in the chain, with no override;
  - the security floor, which only §3.3 can lower.
- **A new agent that fails.** If the new agent crash-loops or fails health stage 2, the apply
  stops `node_unverified` and no floor rose. The INS-01 downgrade plan needs only the data
  floor, and no override. If the agent fails later, after `completed`, the floor has risen.
  The way back is a downgrade plan plus the §3.3 override, or a fixed release at or above
  the floor. That is intended. Once a release has passed stage 2, going back to a release
  that is known to be unsafe is the exact decision the override records.
- The CP floor rises at the first start of the newer CP. The CP's way back (F12) restores a
  pre-upgrade backup, and that brings back the older floor. This design does not block that
  path. Q5 asks whether it should.
- **CP restore.** `control-plane-recovery` restores into a separate fresh installation
  (#682, #726). The floor row is ordinary data in the backup, so a restore brings back the
  floor at backup time. A `pg_dump` archive loads table data before it creates
  triggers, so the "only rises" trigger does not block the restore. A backup taken with the
  current release before an upgrade (`docs/operator/upgrade.md:314-318`) therefore holds
  the lower floor, and a DR restore of it runs the older CP, as today. Starting a newer CP on the
  restored database raises the row again. A fenced restore also revokes every node and
  writes fresh authority keys (K1, #698), so every node re-enrolls and starts at floor 0
  (§3.2, lifetime). The CP floor does not reach the nodes in this design (Q3, Q5).

### 3.5 Who can move a floor

Every floor is an interlock against mistakes (§2), not a boundary against any of these:

- **The node agent itself.** `DATA/service-agent` is owned by UID 61002 with mode 0700
  (`internal/serviceinstall/apply.go:229`), and the agent runs as that user
  (`internal/serviceinstall/units.go:21-22`). So a compromised node agent can rewrite
  `security-floor.json`:
  - It can raise it, even to 65535. Every later release then refuses to start on that
    node until the §3.3 override runs. That is a lasting self-denial of service. A
    compromised agent can already stop serving, so this adds only persistence, and host root
    recovers it.
  - It can lower it or delete it. An older binary still needs host root to be installed. The
    chain floor comes from receipts under the root-owned data directory (mode 0700,
    `internal/serviceinstall/apply.go:130`, journals `:204`), so the upgrade tools still
    enforce it.
  - It can report any epoch in its heartbeat. A CP check on the reported epoch (Q3) is only
    as good as the agent's honesty. Artifact-policy revocation (F15) pins hashes and does not
    depend on it.
- **A tenant.** A guest has no path to the host state directory or to the heartbeat. Its
  only route is a host compromise, which is the case above.
- **The CP database.** The trigger binds the CP's queries. It does not bind the role that
  owns the table, which is the role that runs migrations: that role can disable or drop the
  trigger. Nor does it bind a database superuser. Either can lower the row with no audit
  event. As on the node, that is out of scope.
- **Host root.** Out of scope (§2).

### 3.6 Enforcement points

| Point | Check | Without `compat.json` (REV_S3 and older) |
| --- | --- | --- |
| `release verify\|extract` | Report the epoch. Optional `--min-security-epoch N` refuses below `N` (`release_below_security_floor`). No local state is read (C2) | verifies unchanged. With `N ≥ 1`: **refuse** (epoch 0) |
| `service-apply` (fresh) | Optional `release` pin (the extract receipt, `omitempty`). `bin/node-agent` must equal the agent pin. Optional `--min-security-epoch`. A fresh host has no history, so the floor can come only from the operator or the CP | without the pin: byte-identical plan, **warn** that no floor was checked |
| `upgrade-plan`, apply stage 1 (U3) | effective floor (§3.2) against the target's epoch, beside the INS-01 data floor | already refused as a target (`release_compat_missing`) |
| node-agent start | compiled epoch against `security-floor.json`, then raise | a REV_S3 agent has no check and reports no epoch |
| CP start | compiled epoch against the floor row, then raise | an older CP refuses the database through F11 |
| CP fleet (**HUMAN**, Q3) | The node reports its epoch as an optional heartbeat capability (a REV_S3-era CP stores unknown capabilities unread, `docs/design/node-service-upgrade.md:884`). The CP shows it in the node listing and counts nodes below the CP's floor in a gauge. Enforcing more is Q3. Artifact-policy revocation (F15) already works today | reported as `unknown` and counted below any floor ≥ 1. Refuse or exempt is Q4 |

**Refuse vs warn.** A check that a person or tool asked to assert a floor refuses when the
epoch is unknown, because epoch 0 is below every positive floor. A check that only reports
warns. Until the first security bump every floor is 0, so no REV_S3 node, tool or receipt
changes.

## 4. Slices

Each slice is its own reviewed PR. A0–A3 need no human decision.

| Slice | Content | Tests |
| --- | --- | --- |
| **A0** facts | Test-only. Pin F2 and F3: a wrong expected version, OS or arch refuses (the version case exists, `internal/release/release_test.go:104-109`), an older release named explicitly verifies | each refusal fails on a mutation of its comparison at `internal/release/archive.go:52` |
| **A1** record and constant | compat version 2, compiled constant, epoch history and its test, build check, `--min-security-epoch` on verify and extract | golden bytes for both versions; version 1 and absent records give byte-identical receipts; an epoch mismatch refuses the build; fuzz the reader |
| **A2** node floor, report only | node agent writes and raises `security-floor.json` with the §3.2 pending-record rule, logs a refusal it would make, sends the heartbeat capability; CP stores and shows it. The gauge needs the CP floor, so it lands with A3 | crash between check and raise; no raise while a pending record lacks `completed`; capability skew both ways |
| **A3** CP floor, report only | migration, raise at start, status read, `shapebox diagnostics` shows both epochs | PG: monotonic trigger; concurrent starts under the advisory lock |
| **A4** enforcing start | turns the A2 and A3 refusals on, with the §3.3 override and its audit events | needs Q2 |
| **A5** upgrade tools | §3.6 rows for `upgrade-plan` and apply stage 1, receipt epoch | lands with U3; INS-01's R1 → R2 → R3 example extended with epochs; an override resets the chain security floor and leaves the data floor unchanged |
| **A6** fresh install pin | optional `release` pin and `--min-security-epoch` on `service-apply` | plan without the pin is byte-identical |
| **A7** fleet enforcement | per the Q3 and Q4 answers | — |

## 5. Compatibility

- **Releases without `compat.json` and version 1 records.** They verify unchanged, and their
  epoch is 0 (C3). They are refused only where a positive floor is asserted.
- **REV_S3 (`internal/revs3frozen`).** No change. A REV_S3 node reports no epoch, and a
  REV_S3 CP ignores the new capability.
- **Older verifiers.** They refuse a version 2 record, which is acceptable (§3.1). The pinned
  `scripts/release/verify-bootstrap.py` and its successors `verify-bootstrap-v3.py` and `verify-bootstrap-v4.py` do not parse `compat.json`, so they are unaffected.
- **Fresh install.** Byte-identical without the new pin (F13).
- **Migrations.** Next free number at implementation time. Nothing is reserved here.

## 6. Human questions

1. **[security design] Who may bump an epoch (REL-02, D-04).** An epoch bump is signed by the
   release key, like the rest of `compat.json`. Is that enough, or does a bump need a second
   approval? A leaked key that sets epoch 65535 blocks every downgrade until each floor is
   lowered by hand. Must each bump name a published advisory? The reporting channel in
   `SECURITY.md` is still a placeholder.
2. **[security design] Override policy.** Should an override exist at all? If so, may node
   root lower the floor alone (proposed: yes, typed and recorded host-local), or does it
   need a CP authorization (needs U2 and INS-01 Q1)? Is the override one-shot, for the named
   target only, or does it lower the floor for good (proposed: it lowers to the target's
   epoch)?
3. **[security design] Fleet enforcement by the CP.** Options:
   - report only (proposed for beta), with artifact-policy revocation (F15) as the lever;
   - keep nodes below the floor out of `Ready` and placement;
   - also refuse U2 authorizations to targets below the floor.
   INS-01 Q2 still decides whether the CP enforces the *data* floor. This question is only
   about the security floor. A reported epoch is only as honest as the agent (§3.5). The
   answer also decides whether enrollment carries the CP floor to a re-enrolled node, which
   otherwise starts at 0 (§3.2, lifetime).
4. **Releases without an epoch.** Once the floor is 1 or more, should REV_S3 and older nodes
   be refused by any fleet enforcement from Q3, or exempted while the M5 sequence uses them?
5. **CP rollback by restore.** Should restoring a backup whose floor is below a later CP's
   floor need the same override? Should nodes remember the highest CP epoch they have seen
   and refuse a lower CP? A node memory in the agent state directory would not survive the
   re-enrollment that a fenced restore forces (§3.4).
6. **Freshness.** Does beta need a signed, time-stamped "current release and minimum epoch"
   statement, as TUF's timestamp role provides? It needs a signing key (REL-02) and a
   publication location. Without it REL-05 stays partly open after A1–A7.
