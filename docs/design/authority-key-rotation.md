# Node CA and execution-key rotation, and restored-installation authority (design, OPS-05)

Status: **Proposed.** Several decisions belong to the human owner. §8 lists them, and every
section that depends on one marks it **HUMAN**. **K1 is implemented** (fresh authority on
fenced restore, receipt v2, `verify-key-bundle`, `--source-execution-key compromised`). It
takes Q5 as proposed, pending the owner's answer: a fenced restore refuses the key bundle
and never opens it. K1 deviates from §4.3 in two places. The source execution key becomes
verify-only history through the receipt (the CP adds it to its retired keys at startup),
not through an edit of the target configuration. Operator-supplied pre-generated target
keys (`--node-ca-dir`, `--execution-key-file`) are not built. K0 (CA-expiry detection,
[#696](https://github.com/Shapehost/shapebox/pull/696)) is also implemented. **K2 is in part
implemented** (K2a, [#700](https://github.com/Shapehost/shapebox/pull/700)): the CP-side trust set of §2.3. `node_ca_verify_cert_files` holds at
most one verify-only CA, with no key and no default. TLS `ClientCAs` is the active and the
verify-only CA, and only the active CA signs; the enrollment store also refuses a leaf that the
active CA did not sign. `node_certificates.issuer_sha256` (migration 0076) is set at every
insert, is never backfilled, and cannot be changed later. The restored-installation CA pin is
rotation-aware: the receipt's CA must be exactly one member of the set, and after a fenced
restore no member may be the source's CA. **K2b is built**
([#725](https://github.com/Shapehost/shapebox/pull/725)), except `cutover`:
- Migration 0079 adds a durable rotation row (`steady`, `staged`, `cut_over`, with a
  compare-and-set generation) and an append-only list of retired CAs keyed by SPKI.
- `shapebox user node-ca-rotation status|stage|retire` drive it.
- Startup refuses an active or verify-only CA whose key is retired, even re-signed.
- `status` counts usable certificates by `issuer_sha256`.
- An `shapebox_node_ca_rotation_phase` gauge reports the phase.
- The `authority.node_ca.stage` and `.retire` audit events (§6.1) are written with SEC-07's
  `audit.RecordAndCommit` in the command's transaction.

It deviates from §2.7 in four places:
- The read command is `status`, not `plan`, and it has no per-node trust reports, which come
  with K3.
- `retire` takes the CA certificate, because the CP no longer loads it.
- `retire` also works in `steady` (the old CA of the interim replacement) and in `staged`, where
  it abandons the rotation.
- `stage` also refuses a verify-only CA that already signed a node certificate, usable or not.

Not built in K2b: `cutover` (it answered a typed `cutover_unavailable`), and
releasing the restored-installation receipt pin for a retired CA (still not
built).

**K2b `cutover` and K3 are built** (this slice, with the owner's decisions of
2026-12-05, K4: Q4 node-local delivery, Q6 alert only, Q7 refuse with named
exclusions; §8):
- *Node trust set* (§2.4, §2.5; INS-01 §7.3 format 2). `node-ca.pem` is format
  1 (one block, one `active` member) or the canonical format 2 JSON document
  with one or two members of distinct keys, roles `active` and
  `recovery_only`, at least one `active` (`nodepki.ParseNodeTrust`). A pre-K3
  agent finds no PEM block in format 2 and fails closed. The agent accepts a
  new certificate only when `ca_pem` is an `active` member, and verifies it
  under that member alone; the start-time and delivery self-checks select the
  member that issued the installed certificate; recovery verifies the expired
  predecessor under its own issuing member, `active` or `recovery_only`.
- *Steps* (`nodepki.CheckNodeTrustStep`): `stage`, `demote`, `drop`,
  `unstage` as INS-01 §7.3 defines them, with `installed_issuer_required`,
  `trust_set_full`, `trust_member_reused` and `trust_added_not_valid`.
- *Node-local delivery* (Q4): `shapebox node trust-stage`, root on the node, plan
  then `--apply --to-sha256`. It writes a rebind record
  (`node-ca-rebind.json`, public certificates only) and then `node-ca.pem`,
  never `identity.json`. The agent rebinds `node_ca_sha256` at open only
  through a record that names exactly the bound hash and the file's hash,
  carries the old set, and whose step holds with the installed issuer still
  `active` (§2.4 "The state binding", as amended by INS-01 §7.3).
- *Report* (§2.4 "Reporting", INS-01 §7.5): heartbeat capability
  `node_ca_trust` version 1. The CP parses a known version strictly (a
  malformed one refuses the heartbeat) and stores any other version, which
  counts as not staged. [Conflicting trust roles](#conflicting-trust-roles)
  in an existing report count as `unknown_report`.
- *Cut-over* (§2.6, §2.7, Q7): `shapebox user node-ca-rotation cutover
  --from-ca-sha256 H1 --to-ca-sha256 H2 [--exclude NODE]…` moves `staged` to
  `cut_over` only on the CP still running the staged configuration, and only
  when every non-revoked node's latest report lists the successor (by
  certificate and key) as `active`, or the node is named. Migration 0097
  records the exclusions with the cut-over. `status` gains `readiness` (counts
  and up to 64 laggards with a reason) and `excluded`. The audit events
  `authority.node_ca.cutover` and one `authority.node_ca.cutover_exclusion`
  per excluded node are written atomically with it (SEC-07).
- *Startup* (§2.7): in `staged` the CP starts only with the source CA active
  (the swapped configuration is refused until the cut-over is recorded); in
  `cut_over`, with the source or the successor. `retire` in `cut_over`
  (already built) finishes the rotation.

It deviates from the design in five places:
- The rebind record is its own file, `node-ca-rebind.json`, written by
  `trust-stage` directly, not a `node_ca_rebind` field of INS-01's
  `service-upgrade-pending.json`: the INS-01 journal and chain (U3a) are not
  built. On a completed installation, `teardown-plan` and `service-apply`
  replay check the recorded inode and hash of `node-ca.pem`. Even a byte-exact
  `unstage` can leave a different inode. The Linux fixture
  [TestPlanNodeCATrustReceipt](../../internal/nodeteardown/node_ca_rotation_linux_test.go)
  confirms teardown refusal after stage, unstage, restage, rotation followed
  by demotion, and drop. It uses a validated fixture completion, a separate
  agent state directory and a loopback mTLS server. It exercises no installed
  services, installer replay or journal migration. The tool does not restart
  the node unit or check health. The operator restarts the agent.

  The private [receipt comparison](../../internal/nodeteardown/node_ca_divergence.go)
  recognizes a first stage from one PEM and an optional exact unstage in one
  boot. It requires independently retained evidence of the original completion
  and applicable teardown plan, the reviewed successor, and each step's public
  plan, apply time, rebind, file observations and refused teardown plan. The
  overwritten rebind alone cannot establish the sequence. The comparison checks
  consistency only. It cannot authenticate the observations, prove agent health,
  repair the journal or admit teardown. Only the Linux fixture calls it.
- No `--expired-identity` mode: any step is allowed on a node whose
  certificate expired, because the tool does not restart anything; the
  installed-issuer rule still holds, and the rebind happens at the next open
  (`certificate-recovery-prepare`).
- `cutover` counts every non-revoked node, with no heartbeat-freshness rule:
  the report is the latest heartbeat's, and a node that stops reporting the
  successor becomes a laggard again.
- No `ShapeboxAuthorityRotationLaggards` alert or `node.trust.changed`
  observation event (§6); `status` lists the laggards.
- No `trust_format_unsupported` preflight (INS-01 §7.3): the tool does not
  read the installed release's `compat.json`, so it writes a format 2 set on a
  node whose agent is pre-K3, and that agent then refuses to start. Until the
  agent binds an apply, the tool allows only a repeat of it (`rebind_pending`),
  so the way back is by hand: write the record's `from_set` back to
  `node-ca.pem` byte for byte (operator `nodes.md`, "Node trust set").

The rotation is rolling only for nodes that run a K3 agent. **The
identity part of K6 is built** ([#710](https://github.com/Shapehost/shapebox/pull/710)): `KeyIdentity` records the node CA's public-key identity
(`node_ca_spki_sha256`, SHA-256 of the SubjectPublicKeyInfo re-encoded from the parsed key) in manifests, bundle headers and
receipts, and after a fenced restore the startup gate refuses any loaded CA, active or
verify-only, that has the source CA's key. A receipt without the field (older restore, or a
backup from an older release) keeps the certificate-hash comparison, so a CA re-signed with the
source key still passes there. K0's last pin, the helper reading its runtime trust once, is
added too. **The custody-identity part of K6 is built**
([#804](https://github.com/Shapehost/shapebox/pull/804)): `export-keys --identity-output` writes the public
`custody-identity.json` of the bundle (§4.4, "Unexported identity"), and the scheduled backup's
optional `custody_identity_file` compares each verified entry's recorded keys with it, using the
takeover's own bundle comparison. It reports `key_identity` in `status.json`, exits non-zero and
keeps the entry on a mismatch, and exports
`shapebox_backup_key_identity_unexported` for `ShapeboxBackupKeyIdentityUnexported` (§6.2).
K6 implements the takeover warning and v2 overlap bundles. Verified completion of post-takeover rotation remains open. The INS-01 amendment that K3 and
K4 depend on is proposed as a dated addendum, `docs/design/node-service-upgrade.md` §7
(2026-11-27, Proposed). Its code citations are against `52e1c54b`. §2.4, §3.3 and §7.1 below
point to it.

Base: `codex/network-retention-integration` at `9da8dd7f` (after #692). Every `path:line`
citation is against that commit. On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

Finding: [OPS-05](../security/findings-register.md#ops-05), "No node CA rotation; restored
installations share CA and execution keys" (high). Sources: `docs/operator/known-gaps.md:55-56`,
`docs/implementation-tracker.md:551` (M7-01), `:583` (D-04), `:608`, the bodies of
[#332](https://github.com/Shapehost/shapebox/pull/332) ("Open: Key custody D-04, including a
CA/execution-key rotation feature") and [#367](https://github.com/Shapehost/shapebox/pull/367)
("no execution-key or node-CA rotation command"), and
`docs/reports/m7-disaster-recovery-local-drill-2026-11-17.md:110-111`. Also read:
`docs/runbooks/disaster-recovery.md`, `docs/runbooks/control-plane-backup-schedule.md` (#682),
`docs/runbooks/resilience-drills.md` (execution-key rotation drill), `docs/operator/nodes.md`,
`docs/security/threat-model.md`, the SEC-07 design (`docs/design/audit-log.md`, #678) and the
INS-01 design (`docs/design/node-service-upgrade.md`, #681), and the code cited below.

## Summary

- **Two authority keys.** The control plane (CP) holds a **node CA** (certificate and key)
  that issues one-hour node client certificates, and an **execution signing key** (Ed25519)
  whose grants the node's root helper requires for every mutating action
  (`docs/security/threat-model.md:24-25`). Node *leaf* rotation exists and is automatic. The
  two authority keys themselves have no rotation path in the product.
- **A hard deadline nobody alerts on.** `shapebox node-ca-init` created a CA valid for **one
  year**. (Since the K3 lifetime decision of 2026-12-05 a new CA lasts three years by
  default, `internal/nodepki/pki.go:129`; an existing CA keeps its own date, so the cliff
  below still applies to it, only later for new CAs.) The issuer refuses once the CA cannot cover a
  one-hour leaf (`internal/nodepki/pki.go:211-212`). About one year after an installation's CA was made,
  enrollment, rotation and certificate recovery all stop, and every node's certificate
  expires within the following hour. No metric or alert covers the CA's own expiry
  (§1.5). Once that happens, no product path installs a new CA on a node, so every node
  must be revoked, torn down and re-enrolled (§1.2). The review of this design recorded the
  cliff as its own finding,
  [OPS-36](../security/findings-register.md#ops-36) (high, open).
- **Restored installations.** A fenced restore installs the **source's private keys** on the
  target (`internal/cprecovery/restore.go:385-393` at `9da8dd7f`), and the startup gate requires the loaded
  keys to equal them (`internal/cprecovery/receipt.go:134-146` at `9da8dd7f`). The two installations then
  share both authorities for as long as both exist. The node CA copy is the lesser risk: the
  CP also requires each certificate's fingerprint and serial in its own database
  (`internal/enrollment/rotation.go:31`). The execution key copy is the sharper one: a helper
  trusts any grant under its pinned key for its node ID and generation
  (`internal/localhelper/runtime.go:44-51`), and the restored metadata holds the source's
  node IDs.
- **Proposal, in four parts.**
  1. **Fresh authority on fenced restore** (§4, slice K1). A fenced restore generates a
     new node CA and execution key for the target and never installs the source's private
     keys. The source's public identities stay in the receipt as verification-only history.
     This removes the shared authority for the default restore mode with no node change.
  2. **Scheduled node CA rotation with a dual-trust window** (§2). The CP trusts the old and
     new CA, then issues under the new one. Leaf certificates last an hour, so every online
     node moves to the new CA within about an hour of cut-over. The old CA is retired when no
     live node certificate chains to it. Nodes need a **trust set** instead of today's
     single pinned CA hash (`internal/nodeclient/client.go:374-375` at `9da8dd7f`).
  3. **Scheduled execution-key rotation** on the existing `key_id` and
     `retired_public_keys` mechanism (§3). The node helper reloads its trust in place,
     without a restart. A restart ends running machines and moves the node generation. Nodes
     report their trusted `key_id`s, and the CP cuts over only when the fleet is ready.
  4. **Emergency rotation** (§5): an explicit, out-of-band, fail-closed procedure for each
     key, with an optional pre-committed successor key so that an execution-key compromise
     can be answered without visiting every node.
- **Audit and alerts** (§6) hook into SEC-07's action registry and OPS-04's rule files.
- **Rollout.** Nine slices, K0–K8 (§7). K0 (a CA-expiry gauge and alert) and K1 (fresh
  authority on fenced restore) need no node change and are independent. The node slices
  reach installed nodes only through the INS-01 upgrade. REV_S3 nodes cannot take part in a
  CA rotation. They take part in an execution-key rotation only through a drained helper
  restart (§7.3).
- **Not decided here** (§8): key custody (D-04), an HSM or KMS, overlap and lifetime lengths,
  how a new CA reaches nodes, laggard handling, and whether the successor key ships in beta.
  The owner decided custody, the lifetime, CA delivery, the takeover follow-up, laggards
  and the successor key on 2026-12-05 (§8, `docs/decisions-brief.md` K2–K6).

## 1. Today

### 1.1 The node CA

| Fact | Evidence |
|---|---|
| `shapebox node-ca-init` writes `ca.pem` and `ca-key.pem` into a new private directory. Only `ca.pem` goes to nodes | `cmd/shapebox/nodeca.go:28`, `:35`; `docs/operator/nodes.md:1345-1347` |
| The CA is a self-signed Ed25519 root, `MaxPathLenZero`, valid three years by default (one year before the K3 decision of 2026-12-05; `shapebox node-ca-init --validity-years` takes 1 to 3) | `internal/nodepki/pki.go:111-129`, `cmd/shapebox/nodeca.go:18-28` |
| CA keys may be Ed25519 or P-256 | `internal/nodepki/pki.go:58-66`, `:158` |
| Leaves last one hour, client-auth only, SPIFFE URI `spiffe://shapebox/nodes/<id>` | `internal/nodepki/pki.go:224-225` |
| The issuer refuses when `now + 1h` is not before the CA's `NotAfter` | `internal/nodepki/pki.go:217-219`, `:236-238` |
| The CP loads **one** issuer and puts **one** CA in the TLS `ClientCAs` pool; client certificates are optional at the TLS layer | `cmd/control-plane/main.go:110-131` at `9da8dd7f`, `:225-227` at `9da8dd7f` |
| A presented certificate is accepted only if its fingerprint **and** serial are in `node_certificates`, its node is `Validating` and not revoked, and its row is `active` or inside `overlap` | `internal/enrollment/rotation.go:31`, `:50` |
| The CP re-checks every leaf it issues against the CA PEM it returns | `internal/enrollment/rotation.go:103-108` |
| Rotation and recovery receipts store the returned `ca_pem` | `internal/enrollment/rotation.go:212`; `migrations/0005_node_rotation.sql:30` |

So the CA is **necessary but not sufficient** for node authentication. A certificate that
chains to the CA but is not in the database is refused. This matches the threat model's B3
row: "mTLS client certificate verified against node CA and current DB identity"
(`docs/security/threat-model.md:69`).

### 1.2 How a node uses the node CA and the CP's TLS identity

| Fact | Evidence |
|---|---|
| Node trust roots are operator inputs, never fetched | `internal/nodeclient/client.go:418-424` |
| The node authenticates the CP with a **separate** server CA (`server_ca_file`), not the node CA | `internal/nodeclient/client.go:419-421` and `internal/nodeclient/client.go:623-627` |
| `identity.json` binds the server URL and the SHA-256 of **both** CA files. A changed file stops the agent with `node state trust mismatch` | `internal/nodeclient/client.go:343-344` at `9da8dd7f`, `:374-375` at `9da8dd7f` |
| Enrollment and rotation require the first certificate of the returned `ca_pem` to equal the first certificate of the pinned file (DER compare of the first PEM block). Startup and every delivery path re-run the same check on the installed identity | `internal/nodeclient/client.go:697-700` at `9da8dd7f`; `internal/nodeclient/rotation.go:109-111` at `9da8dd7f`; `internal/nodeclient/client.go:419` at `9da8dd7f` |
| The issued leaf must then verify under a root pool built from **every** certificate in the pinned file | `internal/nodeclient/rotation.go:122-126` at `9da8dd7f` |
| Expired-certificate recovery requires the pinned CA to be currently valid, and a completed recovery's CA to equal the pin | `internal/nodeclient/certificate_recovery.go:80-81` at `9da8dd7f`, `:199-200` at `9da8dd7f` |
| The agent rotates within 15 minutes of expiry. The old leaf overlaps for at most five minutes | `internal/nodeclient/rotation.go:285`; `internal/enrollment/rotation.go:197`; `docs/operator/nodes.md:267-271` |
| The installer pins `node-ca.pem` and `server-ca.pem` in the plan, passes them as systemd credentials, and replay compares their hashes | `internal/serviceinstall/apply.go:460-461`, `:366-367`; `internal/serviceinstall/units.go:26-27`; `internal/serviceinstall/replay.go:293-296` |
| `service-apply` refuses a host with any existing installation path, so no product command changes an installed node's inputs | `internal/serviceinstall/apply.go:183-185`, `:329-331` |

The node's node-CA pin is a **self-check** on what the CP hands it. It is not the boundary
that protects the node from a false CP; the server CA and the execution key are. Changing the
pinned file today has exactly one outcome: the agent refuses to start. The only way forward
is re-enrollment with a new node ID (`docs/operator/nodes.md:249-263`). For a whole fleet, that
is written up, not drilled, as the interim
[node CA replacement](../runbooks/node-ca-replacement.md) runbook (OPS-36).

### 1.3 The execution signing key

| Fact | Evidence |
|---|---|
| `shapebox execution-key-init` writes an Ed25519 PKCS#8 key and prints `public_key` and `key_id` | `cmd/shapebox/execution_key.go:41-60` |
| Every grant carries `key_id` = hex SHA-256 of the raw public key, inside the signed payload | `internal/executiongrant/grant.go:51`, `:128-131`, `:199` |
| Verification refuses a grant whose `key_id` does not match the verifying key | `internal/executiongrant/grant.go:215` |
| Generic grants live at most 90 s; checkpoint preparation grants up to 10 min | `internal/executiongrant/grant.go:30`; `internal/executiongrant/checkpoint.go:99`, `:107` |
| The CP signs only with the current key. `execution_retired_public_keys` (at most four) re-verify grants the CP retained earlier and never authorize new execution | `internal/config/config.go:80-83`, `:206-217`; `internal/machines/execution_key_rotation.go:13`, `:55-64` |
| A key replaced for suspected compromise must not be listed. Its retained records then fail closed | `internal/machines/execution_key_rotation.go:22-24` |
| The CP refuses an execution key equal to the node CA key | `cmd/control-plane/main.go:174-176`; `internal/cprecovery/keys.go:165-169` |
| The helper's `RuntimeTrust` pins one `public_key` and up to four `retired_public_keys`, and picks the verifier by the grant's `key_id` | `internal/localhelper/runtime.go:23-31`, `:44-51` |
| The helper reads runtime trust once, at start | `internal/localhelper/server.go:94-95` |
| `runtime-trust.json` is a pinned installer input, checked on replay | `internal/serviceinstall/runtime_config.go:76`, `:93-94`; `internal/serviceinstall/plan.go:65`; `internal/serviceinstall/replay.go:284` |
| Helper requests are decoded strictly: an unknown field is refused | `internal/localhelper/runtime.go:226-227` |

What is still manual (`docs/operator/known-gaps.md:55`;
`docs/runbooks/resilience-drills.md:155-181`):

- no product command performs the rotation;
- staging the new key needs a helper restart;
- side-effecting helper operations re-verify retained records only under the key of the
  current request, so a mixed-key history fails closed (`docs/runbooks/resilience-drills.md:180`);
- the drill has not run on an installed node;
- the only compromise response is to remove the key (`docs/security/threat-model.md:132`).

The helper restart is not cheap. Stopping the helper ends every running microVM in its cgroup.
Any restart moves the host generation (the cgroup inode changes), and a RAM checkpoint binds
the exact generation (`docs/design/node-service-upgrade.md:204-219`). Runtime trust is **not**
part of `HostGeneration` (`internal/hostruntime/generation.go:15-34`). A trust change made
without a restart would therefore keep the generation, the checkpoints and the qualification.

### 1.4 Backup, export and restore

| Fact | Evidence |
|---|---|
| `KeyIdentity` holds active authority identities and optional verification-only identities | `internal/cprecovery/keys.go:41-47` |
| The wrapped bundle holds the node CA certificate and key and the execution private key, AES-256-GCM under a separately held wrapping key | `internal/cprecovery/keys.go:52-56`, `:200-279` |
| Every backup manifest records the live key identity, including the scheduled backups of #682 | `internal/cprecovery/backup.go:189`, `:224`; `docs/runbooks/control-plane-backup-schedule.md:22` |
| Restore refuses a bundle whose identity differs from the manifest | `internal/cprecovery/keys.go:397-399` |
| A fenced restore must use a different `external_origin` | `internal/cprecovery/restore.go:240-241` |
| Fencing revokes all sessions and unconsumed tickets. Fenced mode also revokes every node and retires every node certificate | `internal/cprecovery/restore.go:353-376` |
| After the fencing commit, the restore writes the **source's** private keys to the target's key paths | `internal/cprecovery/restore.go:385-393` at `9da8dd7f` |
| The receipt records one `KeyIdentity`. The CP refuses to start unless its loaded keys equal it | `internal/cprecovery/receipt.go:41` at `9da8dd7f`, `:121-133` at `9da8dd7f`; `cmd/control-plane/main.go:143-150` at `9da8dd7f` |
| The runbook accepts the shared authority only for the drill or decommissioning window | `docs/runbooks/disaster-recovery.md:212-218` at `9da8dd7f`, `:268-270` at `9da8dd7f` |

### 1.5 Observability today

- The CP exports the smallest remaining *leaf* lifetime over non-revoked nodes
  (`cmd/control-plane/metrics.go:201`) and alerts below 600 s
  (`packaging/prometheus/control-plane-alerts.yml:96-97`). The node agent has the same alert
  for its own leaf (`packaging/prometheus/node-agent-alerts.yml:72-73`).
- Nothing exports the **CA's** remaining validity or the execution key's age. The manifest
  records `node_ca_not_after` (`internal/cprecovery/keys.go:158`), but nothing reads it.
- SEC-07 lists `certificate.rotate` and the recovery actions, but no authority-key actions
  (`docs/design/audit-log.md:247-251`).

### 1.6 What a shared copy actually allows

This bounds the risk honestly, so the proposal is not oversold.

- **Shared node CA.** The holder can mint certificates that pass the other installation's
  TLS chain check. They fail its database check (§1.1), so this gives no node impersonation
  without a write to the other installation's database. The CA is defence in depth. Sharing
  it weakens that depth and doubles where the key can leak.
- **Shared execution key.** The holder can sign a grant for any node ID and generation the
  helper accepts. The restored metadata contains the source's node IDs and recorded
  generations. Delivery still needs a path into the helper: a compromised node agent
  (exactly the threat the grant exists for, `docs/security/threat-model.md:129`) or local
  access to the helper socket. With a shared key, compromise of the **weaker-guarded copy**
  (often the drill host) defeats the grant boundary on every node of the original.
- **Custody.** The bundle and wrapping key travel to every restore target, drills included
  (`docs/runbooks/disaster-recovery.md:28-32`).
- **No recovery path.** If either key leaks, the only remedy today is to re-install every
  node with a new identity.

## 2. Scheduled node CA rotation

### 2.1 Design rules

1. **Dual trust, single issuer.** At any moment the CP issues under exactly one CA (the
   *active* CA). During a rotation it **verifies** under at most two: the active one and one
   *verify-only* CA.
2. **The database check stays the authority.** A rotation changes only the chain check. The
   fingerprint, serial, status and revocation checks of `internal/enrollment/rotation.go:31`, `:50` are unchanged.
3. **No leaf protocol change.** Leaves last one hour, so re-issuing under the new CA is the
   existing rotation (`internal/enrollment/rotation.go:119`). The CP simply signs with the
   new issuer and returns the new CA as `ca_pem`.
4. **Trust roots stay operator inputs.** Nodes do not fetch CAs from the CP. This keeps the
   rule at `internal/nodeclient/client.go:387`. A CP-delivered alternative is **HUMAN** (Q4).
5. **Every step is explicit.** No timer moves a rotation forward. A command checks the
   precondition of the next phase and refuses if it is not met.

### 2.2 Phases

| Phase | CP issues under | CP `ClientCAs` | Node trust set | Precondition to enter |
|---|---|---|---|---|
| R0 steady | C1 | {C1} | {C1} | — |
| R1 staged | C1 | {C1, C2} | {C1, C2} on each node as it is staged | C2 created under custody (`shapebox node-ca-init`). CP restarted with C2 as verify-only |
| R2 cut-over | **C2** | {C1, C2} | {C1, C2} | Every non-revoked node reports C2 in its trust set (§2.4), or the operator names the laggards (§2.6) |
| R3 drained | C2 | {C1, C2} | {C1, C2} | No **usable** C1 certificate of a non-revoked node remains: none with `not_after > now` that is `active`, or `overlap` with `overlap_until > now` (the authentication predicate of `internal/enrollment/rotation.go:50`). At least 65 min (1 h leaf + 5 min overlap) since R2 |
| R4 retired | C2 | {C2} | {C2}, C1 kept as *recovery-only* (§2.5) | R3 holds. CP restarted without C1. Bundle re-exported (§4.4). C1 key, and every older bundle that wraps it, destroyed under custody |

R3 counts only usable certificates. An offline node's expired C1 leaf stays `active` in the
database until its recovery completes, because recovery relies on that row
(`internal/enrollment/certificate_recovery.go:55`). Counting every `active` row would hold R3
open until each offline node returns or is revoked, and that would contradict §2.5. Every C1 leaf
issued before R2 expires within an hour, so R3 is reached about an hour after R2 whatever
the offline nodes do.

The overlap that matters is the one between R1 and R2. It is as long as staging every node
takes. R2 to R3 lasts about an hour for online nodes. Whether a rotation must also finish
within a deadline is **HUMAN** (Q3).

### 2.3 CP changes

- **Configuration.** Keep `node_ca_cert_file` and `node_ca_key_file` as the active issuer.
  Add `node_ca_verify_cert_files`: at most one extra CA certificate, verify-only, with no key.
  Validation refuses the active CA itself, a CA whose key equals the execution key, and a
  non-CA certificate. At most one is allowed because two live predecessors would mean a
  rotation started before the last one finished.
- **Startup.** `ClientCAs` becomes {active, verify-only} (`cmd/control-plane/main.go:128-130` at `9da8dd7f`).
  Only the active CA signs (`cmd/control-plane/main.go:120` at `9da8dd7f`, `:127` at `9da8dd7f`).
- **Issuer per certificate.** `node_certificates` gains a nullable `issuer_sha256`, the
  SHA-256 of the issuing CA certificate's DER. It is set at every insert (enrollment,
  rotation, recovery) from the CA the CP signed with. The migration does **not** backfill it.
  A row holds only the leaf (`internal/nodepki/pki.go:224`), and the leaf's issuer name and
  authority key identifier are not the CA certificate's hash, so SQL alone cannot derive the
  column. Legacy rows keep `NULL`, meaning "issued before K2, by the CA active at the
  time".
  - `stage` (R0 → R1) refuses while any **usable** certificate (the R3 predicate) has a
    `NULL` issuer. After the K2 upgrade, every online node re-issues within an hour, so this
    clears by itself. Expired rows of offline nodes do not block it.
  - From then on, the R3 check reads the column over the usable rows only, one or two per
    node. It never parses the PEMs of history.
  - A row whose leaf does not verify under the CA named by its column is a
    database-integrity error (§5.2), not a rotation state.
- **Rotation state.** A singleton row records the phase, both CA identities, the actor, and
  the phase timestamps. The commands in §2.7 are compare-and-set on it, like the maintenance
  transitions (`docs/runbooks/resilience-drills.md:196`).
- **Certificate recovery.** Replacements are issued under the active CA. The CP does not
  check the expired predecessor's chain; it uses the database (`internal/enrollment/certificate_recovery.go:141`).
  So recovery works on the CP side in every phase.

### 2.4 Node changes: a trust set instead of a pin

- **The file.** `node-ca.pem` may hold one or two `CERTIFICATE` blocks within the existing
  16 KiB bound. A strict parser refuses anything else.
- **The state binding.** `identity.json` keeps `node_ca_sha256`, now the hash of the
  canonical trust-set bytes (`internal/nodeclient/client.go:459`). Accidental drift still stops the agent. A
  deliberate change goes through a new root-run local command. *Amended by INS-01 §7.3
  (2026-11-27):* the command is `shapebox node trust-stage --plan P --plan-sha256 H`, a class
  (i-T) apply. The node service is not stopped first; the apply restarts the node unit once,
  with the helper kept. The tool never writes `identity.json`. It writes a `node_ca_rebind`
  record into `service-upgrade-pending.json`, and the agent rebinds `node_ca_sha256` at open
  only when that record names exactly the bound hash and the new file's hash, and carries the old set whose hash is the bound one.
- **Accepting a leaf.** The returned `ca_pem` must equal one *active* CA of the trust set
  (today: the first block of the pin, `internal/nodeclient/rotation.go:109-111` at `9da8dd7f`), and the leaf
  must verify under that CA alone. Today the root pool takes every certificate in the file
  (`internal/nodeclient/rotation.go:122-126` at `9da8dd7f`). K3 must build it from the named active member
  only, or a recovery-only CA (§2.5) would still authorize a new leaf. The startup and
  delivery self-checks (`internal/nodeclient/client.go:419` at `9da8dd7f`) select the member that issued the
  installed leaf, not the file's first block.
- **Reporting.** The heartbeat's capabilities object gains `node_ca_trust`, the sorted list
  of trust-set CA fingerprints. Capabilities are stored raw (`internal/enrollment/store.go:389`),
  so an older CP ignores the field. The report is only what the node agent says. A
  compromised agent can claim C2 without having it, but the only effect is that its own node
  fails closed at R2. Readiness counts a report only if it arrived after the node's latest
  heartbeat that showed a different set.
- **Installer.** The plan's `node-ca.pem` pin stays. INS-01 lists `node-ca.pem` among the
  inputs that are **not** class (i) (`docs/design/node-service-upgrade.md:311-313`). The
  amendment K3 needs is now proposed as INS-01 §7 (2026-11-27). It fits the allowlist's
  rule: the file is read only by the node agent and is not part of the generation
  (`docs/design/node-service-upgrade.md:304-305`). It defines:
  - a no-drain class (i-T) whose only input is `node-ca.pem`;
  - the file's format 2, a JSON document with `active` and `recovery_only` members, which
    a REV_S3 agent refuses;
  - four allowed steps (`stage`, `demote`, `drop`, `unstage`). No step removes or demotes
    the issuer of the installed leaf;
  - the rollback's issuer re-check.

  The trust stage uses the INS-01 upgrade journal and chain, so replay, `upgrade-verify`
  and teardown read one format. There is no separate `trust-stage` journal. K3 therefore
  needs the journal half of U3 (INS-01 §7.8, **U3a**), not class (ii).

### 2.5 Offline nodes

A node's leaf lasts one hour. Any node offline at R2 comes back with an expired leaf and needs
expired-certificate recovery (`docs/operator/nodes.md:1038-1053`) whatever the phase.

| Node was offline… | On return | What the operator does |
|---|---|---|
| after its trust-stage (it holds {C1, C2}) | expired C1 leaf | Normal recovery. The replacement is under C2. The node verifies its expired predecessor under C1 (`internal/nodeclient/certificate_recovery.go:80-81`), which is still in its set |
| before R1 (it holds {C1}), returning before R4 | expired C1 leaf | Stage C2 locally first, then normal recovery |
| before R1, returning after R4 | expired C1 leaf, C1 not trusted by the CP | Same as above. Recovery does not need the CP to trust C1: the CP checks the predecessor by fingerprint in its database, not by chain |
| any, after C1 has **expired** | — | Recovery refuses, because the node requires its CA to be currently valid (`internal/nodeclient/certificate_recovery.go:86`). Re-enroll |

After R4, a node keeps C1 in its set as **recovery-only**. It may verify an expired
predecessor under it but never accepts a new leaf under it. The next `trust-stage` drops it.
This needs a role marker in the trust set, so the file becomes a small JSON document rather
than a bare PEM bundle. The JSON document is the proposal; the bare bundle above is the
minimum. After a compromise (§5.2), C1 is dropped outright and gets no recovery-only role.

**Rollback and downgrade.** Can a holder of the old CA key keep a node trusting it, or bring
it back?

- *The node side.* The trust set changes only through the root-run `trust-stage`. The node
  never fetches a CA (rule 4). A recovery-only C1 verifies only the node's own expired
  predecessor, read from its own state (`internal/nodeclient/certificate_recovery.go:80-86`).
  It never authorizes a new leaf (§2.4). A C1 key holder can therefore neither extend nor
  restore C1's role on a node without root on that node.
- *The CP side.* After R4, C1 is not in `ClientCAs`, so a C1-signed leaf fails TLS before
  the database check. Putting C1 back needs a CP restart with changed configuration, that
  is, CP host root (§5.3). With K2, startup also refuses a configuration that names a CA
  the rotation state records as retired, as active or as verify-only.
- *A takeover restore from a pre-rotation backup.* This would reinstate C1 as active. Every
  node that dropped C1, or holds it only as recovery-only, refuses the leaves such a CP
  issues, so it fails closed (§4.4).

### 2.6 Laggards at cut-over

At R2, a node that does not trust C2 would refuse its next leaf (`issuer pin mismatch`) and go
offline within the hour. That fails closed, but it is an outage. Options:

- (a) refuse R2 until every non-revoked node reports C2. This is the proposal. `--exclude NODE`
  names nodes the operator accepts losing; they are listed in the audit event;
- (b) the CP issues per node, under C1 for nodes that do not report C2. This keeps C1's key
  live after cut-over and makes R3 open-ended.

Proposal: (a). (b) is **HUMAN** (Q7) if operators need it.

### 2.7 Commands

All CP commands are administrator-only, CSRF-protected API routes wrapped by `shapebox user`,
like `node-revoke` (`docs/operator/nodes.md:112-118`).

- `shapebox user node-ca-rotation plan`: phase, both CA identities and expiries, and per-node
  trust-set reports and issuer of the active certificate. Read-only.
- `shapebox user node-ca-rotation stage --verify-ca-sha256 H`: R0 → R1. It records C2's
  identity. The CP must already have been restarted with C2 in `node_ca_verify_cert_files`;
  the command refuses otherwise.
- `shapebox user node-ca-rotation cutover --from-ca H1 --to-ca H2 [--exclude NODE …]`: R1 → R2.
  This one needs a CP restart with C2 as active and C1 as verify-only. The route only records
  the intent, and the CP refuses to start with a swapped configuration without it. Whether
  the CP should hot-swap issuers instead is an implementation choice for K2.
- `shapebox user node-ca-rotation retire --ca H1`: R3 → R4, after the CP restart without C1.

## 3. Scheduled execution-key rotation

### 3.1 What already works

`key_id` is in every signed payload. The helper selects the verifier by `key_id`, and a
retired key verifies only grants it signed itself, within their own lifetime
(`internal/localhelper/runtime.go:39-51`). The CP keeps old retained records verifiable
(`internal/machines/execution_key_rotation.go:55-75`). So the **wire format needs no change**:
no new grant field, nothing a strict REV_S3 helper decoder would refuse
(`internal/localhelper/runtime.go:226-227`).

### 3.2 Phases

K1 is the active key, K2 the new one.

| Phase | CP signs with | CP verifies retained records with | Helper trust | Precondition to enter |
|---|---|---|---|---|
| E0 | K1 | K1 | `public_key`=K1 | — |
| E1 staged | K1 | K1 | `public_key`=K2, `retired`=[K1], node by node | K2 created under custody. Each node staged (§3.3) |
| E2 cut-over | **K2** | K2, K1 | same | Every non-revoked node reports K2 (§3.4), or named exclusions |
| E3 drained | K2 | K2, K1 | same | No non-terminal CP record retains a K1 grant, and the longest grant lifetime (10 min) has passed since E2 |
| E4 retired | K2 | K2 | `public_key`=K2 | E3 holds. K1 removed from CP and helper trust. K1 destroyed under custody |

E1 uses the existing trick: K2 is staged as `public_key` with K1 retired. The helper accepts K1
grants by `key_id` and K2 grants by default (`docs/runbooks/resilience-drills.md:160`).

Once a key is in neither `public_key` nor `retired_public_keys`, its grants are already
refused. `verifierFor` falls back to the current key
(`internal/localhelper/runtime.go:42-50`), and `Verify` refuses the mismatched `key_id`
(`internal/executiongrant/grant.go:215`). So `revoked_key_ids` (§5.1) is not what makes a
dropped key fail. It is a durable, append-only denylist: no reload (§3.3), journal replay or
later stage may trust a listed key again.

A node that never reports K2 blocks E2, as a non-reporting node blocks R2 (§2.6). The
operator either waits for it or names it with `--exclude`. A missing report never counts as
ready.

### 3.3 Staging without a helper restart

- **Reload in place.** The helper re-reads `RuntimeTrust` on a typed local request from root,
  never from the node agent's UID. The helper's main socket admits only the agent's UID
  (`internal/localhelper/server.go:447`). The reload therefore goes on a root-only socket,
  like the operator recovery socket (`internal/localhelper/operator_recovery.go:89`). A
  tenant, a guest or a compromised node agent cannot trigger or shape it. (The one exception
  is the optional K7 promotion in §5.1. It is authorized by a signature, not by the caller.)
  The helper accepts the new document only if:
  - it keeps the node ID;
  - it passes `validRuntimeTrustKeys` (`internal/localhelper/runtime.go:53-67`);
  - it trusts no key in `revoked_key_ids`, and keeps every entry of that list;
  - it is one of three steps:
    - a **staging** step adds exactly one key and demotes the current key to retired;
    - a **retire** step removes retired keys only;
    - an **emergency revoke** step (§5.1) adds exactly one key as current and moves the
      current key, and any named retired keys, into `revoked_key_ids`.

  Anything else needs the full restart path. The host generation does not change (§1.3).
- **Document version.** `revoked_key_ids` (and K7's `successor_key_sha256`) are new fields,
  and the helper decodes runtime trust strictly (`internal/localhelper/runtime.go:114`).
  The document therefore gets a version number. A REV_S3 or older helper refuses a version 2
  document at start. A node downgraded after a revoke fails closed and does not silently
  forget the denylist.
- **Command.** `shapebox node runtime-trust-stage --next-public-key K2` and
  `shapebox node runtime-trust-retire --key K1`. These are root CLIs on the node. They write
  the new document through an installer journal, keeping the installer pin consistent
  (`internal/serviceinstall/replay.go:284`), and then request the reload. INS-01 classes
  runtime trust as class (ii) (`docs/design/node-service-upgrade.md:311-313`), because
  every change goes through a helper restart. An in-place reload keeps the helper and the
  generation, so K4 needs an INS-01 amendment: a reload-only class beside class (i). It is
  now proposed as INS-01 §7.4 (2026-11-27), class (i-R). It specifies:
  - the version 2 document;
  - `trust-check`, `trust-commit` and `trust-status` on a root-only (UID 0, mode 0600)
    socket built like the operator-recovery socket;
  - one trust snapshot per request;
  - a fourth step, `unstage`;
  - `--recover`, which only moves forward: it never restores a backup that trusts a revoked
    key.

  The commands take `--plan P --plan-sha256 H`.
- **Reporting.** The heartbeat capabilities gain `execution_trust`: the `key_id`s the helper
  currently trusts, read from the helper, not from the file. The node agent relays the
  report, so a compromised agent can falsify it. For a scheduled cut-over that is harmless,
  because a false "ready" only makes its own node refuse K2 grants. It is **not** evidence
  after a compromise (§5.1, step 5).

### 3.4 Mixed-key retained records on the helper

Today a side-effecting helper operation re-verifies an embedded retained grant only under the
key of the current request (`docs/runbooks/resilience-drills.md:180`). Proposal: re-verify each retained
grant under the trusted key its **own** `key_id` names, as `verifierFor` already does for
requests. An operation that started under K1 and finishes under K2 then completes. A key in
`revoked_key_ids` (§5.1) is never selected, so records under a compromised key still fail
closed. This changes how the helper judges retained authority, so it needs its own review
gate (K4).

### 3.5 Laggards and offline nodes

A node that does not trust K2 refuses every K2 grant after E2. This fails closed: operations
there fail. When it returns:

- if it was staged before going offline, nothing is needed;
- otherwise the operator stages it, which needs only the public key.

After E4, a node still trusting only K1 refuses all new work until staged. Per-node signing
with K1 for laggards keeps K1's private key live. It is **HUMAN** (Q7), with the same
proposal as §2.6: refuse cut-over by default.

### 3.6 Commands

`shapebox user execution-key-rotation plan|stage|cutover|retire`, with the same shape and rules
as §2.7. `cutover` needs the CP restart with K2 as `execution_signing_key_file` and K1 in
`execution_retired_public_keys`. `retire` needs the restart without K1.

## 4. Restored and cloned installations

### 4.1 The problem, precisely

Before K1, a fenced restore copied the original private keys (§1.4).
Current fenced restores generate new keys (`internal/cprecovery/restore.go:458-461`).
Fencing revokes nodes **in the target database only**
(`internal/cprecovery/restore.go:353-376`). The original nodes still trust their
original installation. A clone made outside the tool may still share its keys.

### 4.2 Options

| Option | What it does | Protects against | Cost |
|---|---|---|---|
| **A. Fresh authority on fenced restore** (proposal) | `restore --mode fenced` generates a new node CA and execution key for the target, or takes operator-supplied ones that it checks differ from the source. It never decrypts the source's private keys. The source public identities are recorded as history | Shared private keys, for good. The key bundle and wrapping key no longer travel to drill targets | Re-enrolled hosts get the new CA and key at install, which re-enrollment already requires (`docs/runbooks/disaster-recovery.md:414-419`) |
| B. Forced rotation after restore | The target starts with source keys, and a rotation (§2, §3) must finish within a deadline | Bounded sharing window | Fenced nodes are all revoked, so there is nothing to rotate *to*. The window has no purpose in fenced mode |
| C. Installation identity binding | A random `installation_id` is put in grants or node state, and nodes refuse another installation's commands | An honest but misdirected CP | Nothing against key compromise: the key holder forges the field. A new grant field breaks REV_S3 helpers' strict decode. Nodes already bind `server_url` and both CA hashes (`internal/nodeclient/client.go:454-461`) |

**Proposal: A for fenced mode.** B only for takeover (§4.3). C is rejected as a security
control. The distinct keys of option A *are* the installation binding. A non-secret
`installation_id` is still useful as an audit epoch label (§6), and costs nothing on the wire.

### 4.3 Option A in detail (slice K1)

- **Keys stage.** In fenced mode the restore reads the manifest's public `KeyIdentity` and
  does not open the bundle. It then generates a fresh CA (`nodepki.CreateCA`) and execution
  key (`executiongrant.GenerateKey`) into the target's configured paths, `0600`, created
  exclusively, after the fencing commit (the same place as `internal/cprecovery/restore.go:385-393` at `9da8dd7f` today).
  `--node-ca-dir` and `--execution-key-file` accept pre-generated material, for custody
  that wants keys made elsewhere.
- **Verification-only history.** The source execution public key is written into the target
  configuration's `execution_retired_public_keys`. Retained records then still verify for
  inspection and cleanup, even though every node is revoked. The source CA certificate is
  kept with the receipt for reference and is not put in `ClientCAs`. A restore made
  *because of* a key compromise (§5.3) must not list the source key. A key replaced for
  suspected compromise is never listed (`internal/machines/execution_key_rotation.go:22-24`).
  So the restore takes `--source-execution-key compromised`, and then the source's retained
  records fail closed.
- **Nodes, in-flight commands and the startup gate.** Fenced mode already revokes every node
  and retires every certificate in the target (`internal/cprecovery/restore.go:372-376`).
  The target can neither deliver to nor authenticate a source node, whatever keys it holds.
  Fresh keys change nothing for those nodes. They keep serving the original, which still
  holds its own keys, so grants it has in flight stay valid there. A host moves to the
  target only by re-enrollment with a new identity and a fresh install, which already writes
  the target's `node-ca.pem` and runtime trust (`docs/runbooks/disaster-recovery.md:414-424`).
  That is the outcome the backup runbook documents for node state, which is not backed up
  and is re-enrolled (`docs/runbooks/control-plane-backup-schedule.md:26`). The only grants
  the target could replay are retained records signed by the source key. They verify only,
  and only for revoked nodes. The startup gate's role is unchanged: refuse to start on keys
  other than those the receipt names. Receipt v2 adds "and not the source's".
- **Receipt v2.** It records `source_keys` (from the manifest) and `keys` (fresh target keys).
  The startup gate (`internal/cprecovery/receipt.go:301-324`) checks the loaded keys against `keys` and
  refuses if they equal `source_keys`. A v1 receipt (takeover, or an older release) keeps
  today's check.
- **Proving the bundle still opens.** A fenced restore never opens the bundle.
  Run `control-plane-recovery verify-key-bundle --backup DIR --keys FILE --wrapping-key FILE`
  inside custody. It checks the bundle against the manifest and installs nothing.
  Both include [inherited signer exclusions](../runbooks/disaster-recovery.md#verification-keys-during-rotation).

### 4.4 Takeover, and backups across rotations

- **Takeover** keeps the source keys, because nodes keep their identities and pins. The
  original is attested fenced (`docs/runbooks/disaster-recovery.md:426-444`), so only one live
  installation holds them. The bundle has nevertheless left custody. After the receipt,
  database and loaded keys pass startup validation, the control plane
  derives `rotation_due` from takeover mode and the presence of either
  active authority. No receipt format change is needed. It warns at
  startup, exports a gauge, and shows the condition on administrator
  node CA rotation status where available. See the
  [alert runbook](../runbooks/alerts.md#shapeboxauthorityrotationdue).
  The owner chose alerting only. The receipt pins the active keys.
  Verifying completion of both rotations and clearing this condition
  across restarts remain open.
- **Backups after a rotation.** A rotation changes the live key identity, so new manifests no
  longer match the old bundle (`internal/cprecovery/keys.go:397-399`). Every change to the active or verification-only
  set requires a fresh export. During overlap, the authenticated v2 header
  carries the additional CA certificate and SPKI hashes and the sorted
  retired execution public keys, including receipt-derived history.
  The private payload contains active material only. The manifest and
  [custody check](../runbooks/control-plane-backup-schedule.md#key-bundle-check)
  use the same identity. Exports without overlap or excluded signers retain v1 compatibility.
- **Old bundles hold the old keys.** A bundle is a wrapped copy of the key. "C1 destroyed"
  (R4) and "K1 destroyed" (E4) are true only once every bundle that wraps it is destroyed
  too. Today a bundle is kept as long as the backups that name it
  (`docs/runbooks/control-plane-backup-schedule.md:22`). After R4 or E4, though, such a bundle
  can only serve a takeover from a pre-rotation backup, and that fails closed (§2.5): the
  nodes no longer accept C1 leaves, nor K1 grants after E4. A fenced restore under K1 does
  not open a bundle at all (§4.3). Proposal: destroy the old bundles with the old key.
  Pre-rotation backups then stay restorable in fenced mode only. **HUMAN** (Q1, custody).
- **Unexported identity.** `export-keys` also writes a public `custody-identity.json`. The
  scheduled backup compares the live identity with it and fails its check with a typed reason
  when they differ, so the operator learns that the newest bundle cannot restore today's
  backups (§6).

## 5. Emergency rotation after compromise

### 5.1 Execution signing key compromised

The impact is root-helper authority on every node trusting K1, through any channel into a
helper (§1.6). The overlap of §3 must not be used.

1. **Stop signing with K1.** Restart the CP with K2 and **without** K1 in
   `execution_retired_public_keys` (`internal/machines/execution_key_rotation.go:22-24`). Retained K1 records
   fail closed from now on.
2. **Contain.** Cordon every node (`docs/operator/nodes.md:1066-1069`) so no new work
   lands where K1 is still trusted.
3. **Re-trust each node.** On each node, as root: `runtime-trust-stage` to K2 with K1 in a
   new `revoked_key_ids` list. Never list it as retired. `verifierFor` and the retained-record
   path (§3.4) refuse a revoked `key_id` outright. Until a node is re-trusted it still accepts
   K1 forgeries. The node visit is the critical path.
4. **Recover stranded records** through the existing explicit recovery paths, family by
   family. Records signed by K1 are untrusted from the suspected leak time.
5. **Uncordon** each node only on the root operator's local confirmation. That is the output
   of the root `runtime-trust-stage` run on that node, read back from the helper's root
   socket. The agent-relayed `execution_trust` report (§3.3) is not enough. An attacker who
   holds K1 and controls a node agent could report "K1 revoked" while the helper still
   trusts K1, and the uncordon would then hand that node new work.

The revoked list is only as fresh as the last node visit. There is no fleet-wide push
without K7. Revocation does not reach back in time. Grants already executed under K1 stay
executed. A K1 grant that has not yet expired (at most 10 minutes, §1.3) is refused from
the moment its node is re-trusted. A one-shot grant already consumed cannot be replayed,
because the helper's root journals refuse a second execution
(`docs/security/threat-model.md:129`).

Optional, to remove the node visit (slice K7, **HUMAN** Q8): each node's runtime trust also
pins `successor_key_sha256`, the hash of an offline-held successor key S. An emergency
**promotion statement** signed by S ("trust S, revoke K1") can then travel over the normal
CP → agent → helper path. A K1 holder cannot forge it. The helper applies it as an
emergency-revoke reload (§3.3). It is the one reload that arrives on the agent's socket,
authorized by S's signature rather than by the caller. This is pre-rotation (commit to the
next key before you need it). It brings its own custody risk:

- **S outranks K1.** A statement signed by S replaces the execution key of every node that
  pins it, over the ordinary channel, with no node visit. Whoever holds S can take the
  whole fleet's grant boundary in one step. S therefore needs custody at least as strong as
  K1's, held offline and apart from the CP host. Its loss is worse than K1's, because the
  only remedy is a root visit to every node.
- **S is dormant.** Nothing uses S until an emergency, so a custody lapse goes unnoticed.
  The custody procedure must check it periodically, without exposing it.
- **After promotion S is online.** S becomes the CP's signing key, so the successor's custody
  ends at that moment. The next successor S′ can be staged only by a root node visit
  (`runtime-trust-stage`). Letting S sign S′ in would make S a permanent root of trust.
- **Statement shape.** The statement names the revoked `key_id` and S's own key, and nothing
  else. Applying it twice changes nothing. A helper that does not pin S's hash refuses it.

### 5.2 Node CA key compromised

The impact is smaller (§1.6): the database check still stops impersonation. Run §2 with no
waiting for laggards. Stage C2, cut over as soon as the reachable fleet reports, and retire C1
right after R3 (about an hour). C1 gets no recovery-only role (§2.5). A node that was offline
across the rotation then cannot verify its expired C1 predecessor
(`internal/nodeclient/certificate_recovery.go:80-86`), so it is re-enrolled. The audit event records the reason `compromise`. Also check
the database for `node_certificates` rows issued by C1 that the CP has no issuance record for
(a forged row needs a database write, so this is a database-integrity question). Nodes that
cannot be reached in time are re-enrolled.

### 5.3 Both keys, or the CP host

CP host root holds both keys and the database. Treat it as a full loss of CP integrity:
- restore with fresh authority (§4.3) onto a clean host;
- re-enroll every node;
- treat every runtime as ambiguous (`docs/runbooks/disaster-recovery.md:414-424`).

Rotation alone is not a remedy.

## 6. Audit and alert hooks

### 6.1 Audit (SEC-07, `docs/design/audit-log.md`)

New actions for the registry (`docs/design/audit-log.md:214`), all **atomic** with the state change:

- `authority.node_ca.stage`, `.cutover`, `.retire`;
- `authority.execution_key.stage`, `.cutover`, `.retire`, `.revoke`;
- `authority.restore.fresh` (written as the first event of the restored chain, alongside
  SEC-07's new epoch, `docs/design/audit-log.md:507-516`).

`details` hold public identities only: CA certificate SHA-256, `key_id`, phase, excluded
nodes, and `reason ∈ {scheduled, compromise, restore, takeover_follow_up}`. Never key bytes.
Node-local `trust-stage` and `runtime-trust-*` commands are host-CLI actions, like a DR
restore (`docs/design/audit-log.md:148`). The CP records them when it first sees the node's changed
trust report, as a node-actor observation event, `node.trust.changed`.

### 6.2 Alerts (OPS-04, `packaging/prometheus/`)

All gauges are bounded and tenant-free, like the existing rules.

| Alert | Signal | Why |
|---|---|---|
| `ShapeboxNodeCAExpiring` | `shapebox_node_ca_remaining_seconds` below a threshold (**HUMAN**, Q3; proposed 60 days warning, 14 days critical) | The one-year cliff (§1.1). Ships first (K0) |
| `ShapeboxAuthorityRotationStalled` | phase ≠ steady for longer than the agreed overlap | Overlaps should not become permanent |
| `ShapeboxAuthorityRotationLaggards` | count of non-revoked nodes not reporting the staged CA or key | Cut-over readiness |
| `ShapeboxAuthorityRotationDue` | `rotation_due` after takeover | §4.4 |
| `ShapeboxBackupKeyIdentityUnexported` | scheduled-backup typed reason (§4.4) | The bundle no longer matches today's backups |
| `ShapeboxNodeGrantUnknownKey` (node) | helper refusals of a grant whose `key_id` is not trusted | A mis-staged node, or a forgery attempt with a revoked key |

Each alert gets a section in `docs/runbooks/alerts.md`, and the rule tests of #676 must name
only registered metrics.

## 7. Rollout

### 7.1 Slices

| Slice | Content | Node change | Depends on |
|---|---|---|---|
| K0 | Tests pinning §1 facts (CA lifetime, single pin, state binding, issuer cliff, trust read once). CA-remaining gauge and alert | no | — |
| K1 | Fresh authority on fenced restore, receipt v2, `verify-key-bundle` | no | Q5 |
| K2 | CP verify-only CA, `issuer_sha256` migration (next free number at merge; K2a took `0076`, so SEC-07 S1 takes a later one), rotation state, `node-ca-rotation` commands, audit events. **K2a built** ([#700](https://github.com/Shapehost/shapebox/pull/700)): verify-only CA, trust set, migration 0076, rotation-aware receipt CA pin. **K2b built** ([#725](https://github.com/Shapehost/shapebox/pull/725)), **its `cutover` built with K3** (migration 0097, Q7 decided) | no | SEC-07 S1 for audit; K2b `cutover` also needs K3's report and Q7 |
| K3 | Node trust set, `trust-stage`, `node_ca_trust` report, recovery-only role, active-only root pool. **Built with K2b `cutover`**, except the INS-01 journal integration (see the status section) | yes | INS-01 U3a (journal, chain and class (i)) to integrate with the installer on installed nodes; the INS-01 amendment for class (i-T), proposed as INS-01 §7.3 (§2.4); Q4 (decided 2026-12-05: node-local) |
| K4 | Helper trust reload on a root-only socket, per-record key selection, versioned runtime trust with `revoked_key_ids`, `execution_trust` report, unknown-key counter | yes | INS-01 U3a; the INS-01 amendment for the reload-only class (i-R), proposed as INS-01 §7.4 (§3.3); review gate for §3.4 |
| K5 | `execution-key-rotation` commands and CP gating | no | K4 |
| K6 | `KeyIdentity`/bundle v2, `custody-identity.json`, scheduled-backup check, `rotation_due`. **Identity part built** ([#710](https://github.com/Shapehost/shapebox/pull/710)): `node_ca_spki_sha256`, and the restore gate refuses the source CA key. **`custody-identity.json` and the scheduled-backup check built** ([#804](https://github.com/Shapehost/shapebox/pull/804): `export-keys --identity-output`, `custody_identity_file`, `ShapeboxBackupKeyIdentityUnexported`). Overlap bundles and the takeover warning are implemented. Verified rotation completion remains open. | no | K2 |
| K7 | Successor key and promotion statement (optional) | yes | Q8, D-04 |
| K8 | Lab drills on lab02: CA rotation R0–R4 with one node offline across R2; execution rotation E0–E4 with a suspended checkpoint and an in-flight transition; fenced restore with fresh authority | — | K1–K5 |

K0 and K1 are worth doing first and alone. K0 makes the outage of
[OPS-36](../security/findings-register.md#ops-36) visible ahead of time. It does not remove
the outage. Only K2 and K3, installed on every node before the CA's expiry, do that. K1
removes the shared authority for the default restore mode, which is the headline of OPS-05.

### 7.2 Tests that must exist

- K1: the target's loaded keys differ from the source's. The startup gate refuses a target
  configured with the source keys. The bundle is not opened in fenced mode (a wrong wrapping
  key still restores). Retained records verify under the source public key.
- K2: a C1 leaf is accepted in R1–R3 and refused in R4. A C2 leaf chaining correctly but
  absent from the database is refused in every phase. `cutover` refuses while a non-excluded
  node does not report C2.
- K3: the agent accepts `ca_pem` from either trust-set member. An edited `node-ca.pem`
  without `trust-stage` still stops the agent. A recovery-only CA verifies a predecessor and
  never a new leaf.
- K2 (offline nodes): an offline node's expired C1 `active` row does not block R3. A `NULL`
  issuer on a usable row blocks `stage`.
- K3 (roots): the root pool for a new leaf holds only the named active member. A
  recovery-only CA in the file does not let a leaf it signed pass `validateIssued`.
- K4: a reload keeps the host generation. A reload that is not a staging, retire or
  emergency-revoke step is refused. A reload request from the agent's UID is refused, as is
  a document that re-trusts or drops a `revoked_key_ids` member. An operation started under
  K1 completes under K2. A `revoked_key_ids` member is refused even with a valid signature.
  A version 2 document is refused by a version 1 decoder.

### 7.3 Compatibility with REV_S3 nodes

- **Grant wire format: unchanged.** REV_S3 (`3cadf7d1`) helpers already select by `key_id`
  among retired keys. PR #368 (`15f485d3`) is an ancestor of `3cadf7d1`. So a REV_S3 node
  verifies K1 and K2 grants correctly once staged. What it lacks is the in-place reload. It
  can be staged **only** by editing `runtime-trust.json` by hand and restarting the helper,
  which is the drill's procedure (`docs/runbooks/resilience-drills.md:160`). The restart ends
  running machines and moves the generation (§1.3). The hand edit also diverges from the
  installer pin, so replay sees a changed input (`internal/serviceinstall/replay.go:284`).
  On an installed node, drain it first, or upgrade it (INS-01). The staged document must
  stay version 1, with no `revoked_key_ids`, because a REV_S3 helper refuses unknown fields
  (§3.3). REV_S3 nodes therefore cannot take part in an emergency revoke except by
  dropping K1 outright (§3.2).
- **Node CA: REV_S3 cannot rotate.** Its agent binds one CA hash and refuses a different
  `ca_pem` (`internal/nodeclient/client.go:374-375` at `9da8dd7f`, `internal/nodeclient/rotation.go:109-111` at `9da8dd7f`). At R2 such a node fails closed
  within the hour. It must be upgraded before R1, or excluded and re-enrolled.
- **Heartbeat reports.** New capability keys are stored as JSONB (`internal/enrollment/store.go:403`). A REV_S3 CP
  ignores them, and a new CP treats a missing report as "not staged".
- **Restore.** Receipt v2 is read only by the CP release that wrote it. A v1 receipt keeps
  today's behaviour.
- **Frozen files are not edited.** `internal/revs3frozen` gains only test uses, if any.

## 8. Open human questions

Items marked **[security design]** decide security properties.

1. **[security design] Key custody (D-04).** Where do the node CA key, the execution key, and
   the K7 successor key live?
   - (i) files on the CP host (today);
   - (ii) a separate signer process or host;
   - (iii) HSM or KMS.

   Who holds the wrapping key and the bundles, and who may run a rotation? Are old bundles
   destroyed with the key they wrap (§4.4, proposed)? This design works with (i). It does
   not choose. **Decided 2026-12-05 (K2):** (i) files on the CP host for beta, the wrapped bundle and
   the audit public key held off-host by the owner, old bundles destroyed with their key;
   keep Ed25519 (Q2); a separate signer or HSM before production.
2. **[security design] HSM or KMS.** If (iii), the algorithm matters. Both keys are Ed25519
   today. `nodepki` already accepts P-256 for the CA (`internal/nodepki/pki.go:58-66`). The execution grant is
   Ed25519 only. Is changing the grant algorithm acceptable? It is a wire change for every
   helper.
3. **[security design] Lifetimes and overlap.**
   - The CA lifetime: one year, hard-coded, until the owner's decision of 2026-12-05
     (K3): new CAs now last three years by default (`--validity-years` 1 to 3), existing
     CAs keep their date, and the 60/14-day alert thresholds stay. Built.
   - The rotation cadence for each key.
   - The maximum R1→R4 and E1→E4 windows.
   - The CA-expiry alert thresholds.
   - Existing installations
     ([OPS-36](../security/findings-register.md#ops-36)). A longer default lifetime helps
     only CAs created after the change. An installation whose CA expires before K2 and K3
     reach its nodes has one supported path: a new CA, then revoke, teardown and
     re-enrollment of every node before the expiry. Is that acceptable as the interim
     procedure, and who tracks each installation's date? The procedure is written, using
     K2a's verify-only CA for the switch, and drilled in a container only (not on
     installed hosts,
     [report](../reports/ops36-node-ca-replacement-container-drill-2026-12-04.md)):
     [node CA replacement](../runbooks/node-ca-replacement.md).
4. **[security design] How a new CA reaches nodes.** Operator-delivered by a node-local
   command (proposed; keeps "never fetch trust roots")? Or CP-delivered, signed by the old
   CA key? CP delivery removes a node visit, but lets a CA-key holder push a CA of its own.
   The INS-01 amendment (`docs/design/node-service-upgrade.md` §7.3) covers only operator
   delivery. CP delivery would need a class of its own. **Decided 2026-12-05 (K4, batch A of
   `docs/decisions-brief.md`): node-local operator command; nodes never fetch trust roots.**
   Built as `shapebox node trust-stage` (status section).
5. **Fenced restore without the bundle.** Accept that a fenced drill no longer opens the
   bundle on the target, with `verify-key-bundle` run in custody instead (proposed)? Or keep
   opening it without installing it? K1 (#698) adds two **[security design]** parts. (a) The
   `--source-execution-key` default is `retained`, as §4.3 implies. Should a fenced restore
   default to `compromised`, or require the flag? A restore after a compromise that omits it
   keeps the source key as a verify-only retired key. (b) The CP derives that retired key from
   the receipt, so a later suspicion of the source key cannot be acted on by editing
   `execution_retired_public_keys`; the protected receipt must change.
   Is a supported way to change the disposition needed? **Decided 2026-12-05 (K5):** (a) the
   flag is required, with no default (built: a fenced restore without it refuses before it
   reads anything, and the refusal lists both choices); (b) yes, as a later slice. The [offline procedure](../runbooks/disaster-recovery.md#suspected-source-signer-after-fenced-restore) prepares a one-way change for independent review.
6. **[security design] Takeover follow-up.** Must a takeover be followed by a rotation of both
   keys, and within what deadline? Is it enforced (the CP refuses new enrollments after the
   deadline) or alerted only (proposed)? **Decided 2026-12-05 (K4): alert only.** K6 reports retained
   authority on startup and through metrics and administrator status (§4.4).
7. **Laggards.** Refuse cut-over until the whole fleet reports (proposed), with named
   exclusions? Or sign per node with the old key or CA, keeping it live longer?
   **Decided 2026-12-05 (K4): refuse cut-over until every enrolled node reports, with named
   exclusions.** Built for the node CA (`cutover --exclude`, recorded with the cut-over and
   in its audit events); the execution-key cut-over (K5) takes the same rule.
8. **[security design] Successor key (K7) in beta.** Without it, an execution-key compromise
   means visiting every node as root while nodes are cordoned. With it, S is a fleet-wide
   trust-replacement key that outranks K1, and it sits dormant in custody (§5.1). Which risk
   is acceptable for beta, and who holds S? **Decided 2026-12-05: no K7 in beta.**

The review settled the former question 9 (how to register the one-year CA cliff). It is
recorded as its own finding,
[OPS-36](../security/findings-register.md#ops-36) (high, open), because it is an outage risk
on every installation, not only restored ones. Its severity is a proposal, like every
register severity.

## Conflicting trust roles

On 14 December 2026 a disposable PostgreSQL 16.16 test reproduced a false
readiness count of one out of one nodes. The same successor had both
`role` and `ROLE` in a heartbeat. The old decoder read the last value as
`recovery_only`. After PostgreSQL stored the report in `jsonb`, the field
order changed and the same decoder read `active`.

At `a94c05fdc`, [report parsing](../../internal/nodepki/nodetrust.go)
requires exact field names and rejects duplicate fields for version 1.
The [cut-over test](../../internal/enrollment/node_ca_cutover_integration_test.go)
checks each step with two disposable authorities and no exclusions.

| Report | Result |
|---|---|
| New heartbeat with conflicting roles | Heartbeat refused |
| Earlier stored report with conflicting case variants | `unknown_report`, zero ready, cut-over refused |
| Fresh heartbeat with recovery-only successor | `not_trusted` |
| Fresh heartbeat with active successor | One ready, cut-over succeeds |

An invalid heartbeat leaves the last accepted report in place. Check
heartbeat freshness and confirm the installed trust set before cut-over.
For an ambiguous stored report, obtain a fresh heartbeat from a corrected
agent. PostgreSQL discards exact duplicate keys during storage, so this
check cannot reconstruct such duplicates in historical data.

With `SHAPEBOX_TEST_DATABASE_URL` set to an isolated, disposable database,
these commands passed on macOS arm64 with Go 1.27.3. The second command
ran 15 tests three times. The private server stopped after the run.

```sh
go test -p 1 -race -count=3 ./internal/nodepki ./internal/executiongrant ./internal/enrollment
go test -p 1 -race -count=3 -tags integration -timeout=5m \
  -run '^Test(NodeCA|IssuerRecorded|VerifyOnlyCA|LegacyCertificate)' ./internal/enrollment
```

Installed rotation under faults and restored fleet recovery still need
[L10](../plans/completion/delegation.md#l10) and
[L12](../plans/completion/delegation.md#l12) evidence.
