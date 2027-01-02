# Node service upgrade (design, INS-01)

**Partial implementation, 2026-12-13.** See [current status and S08 handoff](#8-current-status-and-s08-handoff)
for the accepted decisions, state transitions and initial offline validation. No upgrade command is available.
The summary and §§1–7 preserve the original design and historical open questions. Where they differ,
§8 supersedes them, including the **HUMAN** markers, old lab plans and trust staging proposals.

Base: `codex/network-retention-integration` at `ab472fdb` (after #678). Every `path:line`
citation is against that commit. On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit. Review re-checked them at `4b974971`, which changes only
`docs/implementation-tracker.md` after `ab472fdb`, so they are unchanged.

Finding: [INS-01](../security/findings-register.md#ins-01), "No node-service upgrade;
service-apply refuses existing paths" (blocker). The register's next action is "Implement
node upgrade". Beta-blocker row 8 of the register covers node and control-plane upgrade
together. This design covers the **node services**. It covers control-plane ordering only
as far as a node upgrade depends on it (§2.5). Sources read: `docs/operator/known-gaps.md:42-64`,
`docs/supported-versions.md:27`, `docs/signed-release-archives.md:86`, `:101`,
`docs/operator/upgrade.md` (added by #354),
`docs/runbooks/checkpoint-transition-handoff.md`, `docs/runbooks/linux-user-workflow.md:11-12`,
`:216-219`, the frozen `docs/runbooks/m5-lab02-installed-transition.md` (read only),
`docs/runbooks/host-stack-upgrades.md` (#664) and the code cited below.

## Summary

- **Today.** Only a fresh install of a node exists. `shapebox node service-apply` refuses a host
  that has any installation path (`internal/serviceinstall/apply.go:181-185`). Replay
  accepts only the same plan digest (`internal/serviceinstall/replay.go:86`, `:94`). No
  command moves an installation to a new release. Every security fix needs a fresh
  installation (`docs/supported-versions.md:27`).
- **What exists.** The M5 work built most of the pieces, but as one-run lab tools pinned to
  lab02:
  - a same-boot helper handoff A → B with a kill barrier and recovery
    (`scripts/lab/checkpoint_transition_handoff.py`);
  - a typed checkpoint transition that carries one suspended machine across that handoff;
  - a single node-unit restart (route 2, #603);
  - a node-agent renewal path that no longer exits on a failed renewal (#596, #606).

  The product adds the installer's drain verifier, the maintenance plan and the CKP-22
  host-stack sanction.
- **Five facts shape every upgrade.**
  1. The node agent and the helper are **one executable**. The helper refuses to serve a
     node process that runs a different file (`internal/hostruntime/resource_envelope_linux.go:119`).
     So a "node-agent-only" binary upgrade does not exist. Every binary change is a helper
     change, and therefore a new node generation.
  2. Running microVMs live in the **helper's unit cgroup**
     (`internal/hostruntime/cgroup.go:3`). A helper restart ends them.
  3. A transition admits only a checkpoint in **`resume_retryable`**
     (`internal/machines/checkpoint_transition_admission.go:98`). M5 had to manufacture
     that state with a lab fault. An ordinary `suspended` checkpoint cannot be carried
     across a helper change today.
  4. A stopped machine may restart on a new generation **only if the cgroup inode alone
     changed** (`internal/machines/restart_generation.go:74-84`). Its restart also
     requires the same artifact manifest (`internal/machines/restart.go:108`). After a
     helper, Firecracker, kernel or boot change, every retained stopped machine on the node
     is refused restart (`ErrNoCapacity`).
  5. Node certificates last one hour (`docs/operator/nodes.md:267`). A node agent that is
     down for longer needs expired-certificate recovery (#605).
- **Proposal.** Add a node-side `shapebox node upgrade-plan` → `upgrade-apply --plan-sha256` →
  receipt, separate from `service-apply`. It:
  - verifies the signed release;
  - takes the installer lock;
  - stages the new release beside the old one;
  - stops the node, then proves the helper holds no KVM workload, then stops the helper;
  - swaps the unit and preflight files by journaled renames, and starts helper then node;
  - checks health in two stages.

  It rolls back automatically only **before node admission reopens**, the same boundary
  the handoff tool uses. A control-plane half, `shapebox user node-upgrade-authorize`, gives a
  short-lived signed authorization that binds the maintenance plan's verdict, the node and
  the target artifacts. This closes the known gap that "the installer still does not
  consult the control-plane maintenance plan" (`docs/operator/known-gaps.md:43`).
- **First product scope.** Classes (i), (ii) and (iv) **on a drained node**:
  - no running machine;
  - no RAM checkpoint;
  - stopped machines kept (needs slice U6 to make them restartable).

  Carrying suspended machines (class iii) needs a new transition predecessor. That is a
  security-design decision (Q4), so it is a later slice.
- **Not in scope.** Control-plane upgrade and rollback, uninstall, the inventory-agent front
  end (`shapebox node install --apply-plan`, since removed: INS-44), cross-host moves of RAM checkpoints and a
  product rename (D-03 changes install paths, so a rename is a reinstall).

## 1. Today

### 1.1 What `service-apply` does and why it refuses existing paths

`shapebox node service-plan --config C --output P` builds a plan, and `shapebox node service-apply
--plan P` applies it (`cmd/shapebox/main.go:71-72`, `cmd/shapebox/services.go:37-68`). `BuildPlan`
pins every input by SHA-256, observes the host and runs the upgrade preflight
(`internal/serviceinstall/plan.go:162-255`). The digest covers the whole plan
(`internal/serviceinstall/plan.go:256`). The single executable is installed content-addressed at
`/opt/shapebox-services/releases/<sha256>/node-agent`, and both units name it
(`internal/serviceinstall/units.go:11`, `:23`, `:76`). The forwarding unit names it too
(`internal/serviceinstall/forwarding.go:111`).

`Apply` (`internal/serviceinstall/apply.go:108-285`):

1. requires Linux root, a valid plan, the reboot-recovery directories and the account
   (`:110-132`);
2. takes the **installer lock**, an exclusive non-blocking `flock` on `DATA`
   (`internal/serviceinstall/apply.go:133-137`, `internal/serviceinstall/platform_linux.go:53-64`);
3. re-observes the host and requires the same machine, data directory, device, inode and
   mount, and status `PreflightPassed` (`internal/serviceinstall/apply.go:138-144`, `:105-107`);
4. **replays** if `DATA/service-install` exists (`:148-152`). Replay requires exactly
   `intent.json` and `complete.json` (`internal/serviceinstall/replay.go:68`), the same plan digest in both
   (`internal/serviceinstall/replay.go:86`, `:94`) and every installed file at its recorded device, inode, owner,
   mode and hash (`internal/serviceinstall/replay.go:30-57`). It then re-checks live health. It never changes a
   byte;
5. otherwise **refuses any existing installation path**: config root, release root, agent
   state, both unit files, the older installer's paths and `/var/lib/shapebox-node`
   (`internal/serviceinstall/apply.go:181-185`). It also refuses foreign units or drop-ins (`:186-194`);
6. runs the **upgrade preflight**: the drain verifier over the runtime workspace
   (`internal/serviceinstall/apply.go:197`, `internal/serviceinstall/upgrade_preflight.go:33-42`,
   `internal/serviceinstall/forwarding_runtime_linux.go:256-312`);
7. writes the intent, every file exclusively (`O_EXCL`), the units, `daemon-reload`, start
   helper then node, the health check (`internal/serviceinstall/replay.go:127-218`) and `complete.json`
   (`internal/serviceinstall/apply.go:204-293`).

**Why it refuses existing paths.** The installer's ownership proof is the journal. Every
file it owns was created exclusively under one intent and recorded by inode and hash. A
path that existed before the intent might belong to someone else: a hand install, a half
removal or another tool. Adopting it would mean guessing ownership. The fail-closed answer
is `existing installation path requires explicit reconciliation`, with no override. The
same rule makes a second plan with a new digest fail (`ErrRecoveryRequired`,
`internal/serviceinstall/plan.go:33`). The journal holds one intent, so a second intent has nowhere to go
(`internal/serviceinstall/replay.go:68`).

The preflight's refusals (`internal/serviceinstall/upgrade_preflight.go:18-25`) are `ErrUpgradeRuntimeNotDrained`
and `ErrUpgradeCheckpointDependency`. `service-plan` checks them too (`internal/serviceinstall/plan.go:248`). Today
they protect only a fresh install over a reused workspace, because no upgrade path exists.

### 1.2 What the M5 installed transition provides

The frozen M5 step-5 runbook (`docs/runbooks/m5-lab02-installed-transition.md:30-67`) proves
one same-boot transition on installed lab02 services:

- **Generation B beside A.** B is a second signed release whose binary differs from A's only
  by a marker (`docs/runbooks/m5-lab02-installed-transition.md:143-177`). It is staged into its own
  content-addressed release directory next to A's.
- **Same-boot handoff** (H, `docs/runbooks/m5-lab02-installed-transition.md:1730-1853`;
  `docs/runbooks/checkpoint-transition-handoff.md`). The tool:
  1. closes node admission;
  2. journals a temporary `Restart=no` on the helper;
  3. freezes the helper cgroup and inventories every task's descriptors, refusing KVM VM
     and vCPU descriptors and `/dev/kvm` (`scripts/lab/checkpoint_transition_handoff.py:391-431`);
  4. `cgroup.kill`s it while frozen, stops the helper, swaps the two unit files and
     `preflight.json` atomically, starts helper B, records admission-reopen intent and
     starts the node (`:520-565`).

  Before admission reopens, a failure is rolled back by the tool itself. After that,
  automated recovery is refused (`:462`). The receipt says `runtime_acceptance: false` and
  `fresh_target_qualification_required: true`.
- **Preflight digest version 2** (#587). The self-relative pin makes a node-agent re-pin to
  the running helper's own release leave the preflight digest unchanged
  (`docs/m5-transition-preflight-digest.md:345-391`). Without it, W5 stopped at I.2.
- **Target qualification and policy.** The restarted node reports a new generation and
  qualifies again. The operator registers artifact policy B, which equals A except for
  `helper` (H.3, H.4).
- **Checkpoint transition.** Policy approval for the exact pair, preparation, node
  acceptance, admission, launch, continuity, collection and cleanup (I–K,
  `docs/checkpoint-transition-api.md`, `docs/checkpoint-transition-execution.md`).
- **Node unit restart, route 2** (#599, #603; `docs/runbooks/m5-lab02-installed-transition.md:10560-10671`).
  It runs `reset-failed` and `start` once on a `failed/failed` node unit. It refuses unless
  the helper is `active/running` and requires the helper's `MainPID` and `InvocationID`
  unchanged at the end (`helper_kept=yes`). It has a bounded monotonic observation, an
  explicit gate (two deferred heartbeats from one PID, `NRestarts=0`) and never a second
  start.
- **Renewal fixes.**
  - #596: the agent stays up while qualification awaits recovery.
  - #606: H2 and H3 are non-fatal.
  - #620, #624, #625: malformed or unknown-key challenges.
  - #628–#639: history and anchor retention.

  #605 found that a node down past its one-hour certificate cannot come back without
  recovery.

### 1.3 Other pieces that already exist in the product

| Piece | Where | What it gives an upgrade |
|---|---|---|
| Release verification | `shapebox release verify\|extract` (`cmd/shapebox/release.go:22-107`); `internal/release/archive.go:94`, `:251` | Signed manifest (Ed25519, domain-separated), exact version, OS and arch, per-file size and hash, and extraction into a new directory only. No automatic anti-rollback check. An operator can assert a floor with `--min-security-epoch N`. Node and CP floors are reported, not enforced (REL-05 A0–A3) (`docs/supported-versions.md:27`; `cmd/shapebox/release.go:40-44`) |
| Trust bootstrap | `scripts/release/verify-bootstrap-v4.py` (format 4, the shapebox release; `verify-bootstrap-v3.py`, formats 1–3, and `verify-bootstrap.py`, format 1 only, are kept for pre-rename releases); `docs/signed-release-archives.md:105` | Authenticates the `shapebox` companion before it runs |
| Installer lock | `internal/serviceinstall/platform_linux.go:53-64` | Excludes a concurrent install, sanction or disarm |
| Drain verifier | `internal/serviceinstall/forwarding_runtime_linux.go:256-312` and the three history verifiers it calls | Proves that the workspace holds only terminal, verified, collected history. r4 uses the same verifier |
| Maintenance plan | `GET /v1/nodes/{node}/maintenance-plan`; `internal/machines/node_maintenance.go:527` | `upgrade.allowed` is true only when the node is cordoned, its heartbeat is current and no machine blocks. Advisory only: no installer reads it (`docs/operator/upgrade.md`, "Maintenance plan") |
| Drain-only mode | `shapebox user node-maintenance-set` (#368) | `draining` still allows same-host resume, snapshot and publication |
| Host-stack sanction | `shapebox node host-stack-sanction [--disarm]` (`cmd/shapebox/host_stack.go:20-97`; `internal/serviceinstall/host_stack.go:85-141`, `:152-172`, `:209-268`) | A drained, re-observed baseline write under the installer lock. `--disarm` is the escape hatch. Every heartbeat compares the stack, and the CP holds resumes and suspensions while it is `changed` or `unverified` (`docs/runbooks/host-stack-upgrades.md`) |
| Health check | `internal/serviceinstall/replay.go:127-218` | Units active under owned fragments, no drop-ins, UID and GID of both main processes, node memory |

### 1.4 Facts that constrain every upgrade

1. **One executable.**
   - Fact: both units run the same `node-agent` file (`internal/serviceinstall/units.go:11`). With a resource
     envelope, the helper requires `/proc/self/exe` to be
     `/opt/shapebox-services/releases/<HelperSHA256>/node-agent`
     (`internal/hostruntime/resource_envelope_linux.go:95-106`). It also requires the node process's
     executable to be that same file (`:119`). The generation validity check requires
     `NodeExecutableSHA256 == HelperSHA256` (`internal/hostruntime/generation.go:39`).
   - Consequence: a node agent cannot run a newer binary than its helper. **Recommendation:
     keep this.** It is a security property: the privileged helper serves only the exact
     approved release. Splitting the executable would need a second artifact pin, a second
     preflight self-pin rule and a new envelope binding. It would only save a helper restart
     that a drain already makes safe. Rejected for this design.
2. **Running machines end with the helper.** The delegated workload root is the helper's own
   unit cgroup (`internal/hostruntime/cgroup.go:3`, `Delegate=cpu memory pids` at `internal/serviceinstall/units.go:73`). The helper
   unit sets no `KillMode`, so systemd's default `control-group` applies: stopping the
   helper, or its main process exiting before a `Restart=on-failure` restart, kills every
   Firecracker process in that cgroup. No product path re-adopts a running microVM after a
   helper restart. The installed dead-resume fixture states that it "does not claim a
   running peer ... survives helper loss" (`docs/checkpoint-dead-resume-recovery.md:11`).
   Route 2 (#603) is not such a path: it restarts only a `failed` node unit and requires
   the helper's `MainPID` and `InvocationID` unchanged (`helper_kept`). A node-unit restart
   alone does not end machines. The node unit `Requires=` the helper, so the reverse is not
   true: a helper restart also restarts the node.
3. **The generation moves on every helper restart.** `HostGeneration` includes
   `HelperSHA256`, `BootID`, `Kernel`, `CPUIdentitySHA256`, the cgroup inode, artifacts and
   `PreflightPolicySHA256` (`internal/hostruntime/generation.go:15-34`). A restart with the same binary still
   changes the cgroup inode. A RAM checkpoint binds the exact generation, and the CP refuses
   an ordinary resume on any other generation (`internal/machines/checkpoint_resume.go:41`).
4. **Transition predecessor.** Transition admission selects `state='resume_retryable'` only
   (`internal/machines/checkpoint_transition_admission.go:98`): after a claimed, never-launched ordinary
   resume that was retired (`docs/checkpoint-helper-upgrade-compatibility-design.md:29-31`).
   That design already calls extending it to "an ordinary never-attempted suspended
   checkpoint" "a separate reviewable admission change" (`:32-33`).
   An ordinary resume on the new generation is refused at admission (`ErrNoCapacity`,
   `internal/machines/checkpoint_resume.go:41-43`). It is never claimed, so it never produces that
   predecessor. Transition preparation also requires `NOT c.maintenance`
   (`internal/machines/checkpoint_transition_preparation.go:163`).
5. **Stopped machines.** `Start` reuses the previous command's template and artifacts and
   needs an unrevoked policy whose manifest equals them *and* equals the node's qualified
   artifacts (`internal/machines/restart.go:108`). A different generation is honoured only when it equals the
   prior one apart from the cgroup inode (`internal/machines/restart_generation.go:74-84`). That comparison is
   whole-struct (`reflect.DeepEqual` after zeroing only the inode), so every other field
   difference is refused, including fields added later. The inode must also really differ,
   and an identical generation returns early (`:24-26`). After a reboot the
   only typed path for retained roots is recovery-only reboot retirement
   (`docs/checkpoint-reboot-retirement.md`, "Authority and retained-root registration").
   Snapshot creation is generation-bound as well. It requires the node's reported
   generation to equal the command's generation (`internal/machines/snapshot.go:308`). So
   after a helper change, without U6, a stopped machine can be neither restarted nor
   snapshotted. The CP's delete path does not check the node's current generation, but its
   grant carries the create command's generation (`internal/machines/deletion.go:244`).
   Review did not establish whether the new helper completes such a delete. U0 pins it
   before the operator procedure (U4) says delete is the way out.
   **U0 answer (#684).** After a helper-only change the delete completes. The CP signs the
   grant with the create command's generation and accepts the completion, and the node
   agent and the helper check the grant against that command, not the current generation
   (`internal/localhelper/runtime_delete.go:46`). The new helper's delete binds only the
   command hash and the smoke profile hash (`internal/hostruntime/persistent_delete.go:100`),
   and the profile does not name the executable. After a change to any profile field
   (Firecracker, jailer, kernel, root or data image, runtime profile, network mode, ...)
   the new helper refuses with `ErrProfileConflict` and keeps the disks. The CP delete
   then stays pending, with the node retrying it, until the old profile is back. So for
   class (iv) and any other artifact change, U4 must say to delete stopped machines
   *before* the change.
6. **Templates and policies.** A template names one artifact policy
   (`internal/machines/admission.go:146`), and templates are insert-only
   (`internal/machines/store.go:351`). A node qualified on new artifacts is `Ready` only
   once some unrevoked pool policy equals them (H.4). New machines on it need a template
   that names that policy.
7. **Certificates.** One hour, rotated within 15 minutes of expiry (`docs/operator/nodes.md:267-271`).
8. **Strict readers.** Every release-to-release note in `docs/operator/upgrade.md` ("Rollback
   limits") is a strict reader that refuses newer bytes:
   - allow-probe retry receipts;
   - tenant-pool tombstones;
   - retired routes;
   - qualification retention;
   - the version 1 and 2 preflight digests.

   So the order of upgrade and the rollback floor are per-release facts. Nothing records
   them in machine-readable form today.

### 1.5 What is still manual or lab-only

- The handoff, release staging, route-2 restart, journal observers and r4 teardown are
  one-run lab payloads, byte-pinned to lab02 and its boot.
- The node unit, its restart and the stack check have never run on a production-shaped
  host under a product command.
- Re-pointing templates and policies to a new helper is hand-run `shapebox user` input that the
  M5 runbook derives from a previous response (H.4).
- Deciding the release order (CP first or node first) exists only as prose in
  `docs/operator/upgrade.md`.
- The drain and upgrade drills (`docs/runbooks/resilience-drills.md`) have not run on an
  installed node.
- The installer never consults the maintenance plan.

## 2. Upgrade classes

The classes are ordered by what survives. The **plan** decides the class from the
difference between the installed plan and the target. The operator does not choose it.
A plan whose difference fits no class is refused.

| Class | What changes | Generation | Running machines | Suspended RAM checkpoints | Stopped machines | Drain | First release |
|---|---|---|---|---|---|---|---|
| (i) node unit only | node-only inputs (allowlist §2.1); same executable | unchanged | survive | survive | survive | no | U3 |
| (ii) helper/agent release, drained | the executable (and so the helper) | new | must be stopped first | none allowed | kept; restartable only with U6 | yes (cordoned, `upgrade.allowed`) | U3 |
| (iii) helper release carrying checkpoints | the executable, with suspended machines kept | new | must be stopped or suspended | carried by one transition each | as (ii) | partial | U7 (**HUMAN** Q4) |
| (iv) host stack | kernel, microcode, Firecracker/jailer, reboot | new (stack + boot) | must be stopped | none allowed (boot and stack binding) | as (ii); after a reboot only with U6′ | yes | U5 |
| (v) ordering | CP and nodes across releases | — | — | — | — | — | U1–U2 |

### 2.1 Class (i): node unit only

**What it is.** A restart of `shapebox-node.service` with the same executable. A
node-agent-only *binary* upgrade does not exist (§1.4.1). The inputs that may change are
an allowlist, each read only by the node agent and none part of the generation:

- `server-ca.pem`: CP TLS trust rotation, for the 30-day development certificates
  (`docs/operator/known-gaps.md:56`);
- `publication-credentials.json`: credential rotation.

Each of these changes a plan digest. A change to any other input is class (ii) or is
refused: `node.json` (identity, pool, CP origin), `node-ca.pem`, `helper.json`,
`preflight.json`, the smoke profile, runtime trust and the resource policy (its node
`MemoryMax` is also part of the helper's resource envelope, so of the generation). A changed `node.json` origin or pool
is a re-enrollment and is refused (no upgrade class). §7 moves `node-ca.pem` and runtime trust into two no-drain classes.

**Preflight.**

- The installed chain verifies (§3.8).
- The plan's helper unit, helper bytes and release are byte-equal to the installed ones.
- The node certificate has at least 30 minutes left (§1.4.7).
- The installed release itself carries `compat.json` (U3 or later). Stage 2 waits for the
  agent's ack file (§3.5), and only a U3 agent writes it. A class (i) change on an older
  installed release is refused as `release_compat_missing`.
- The CP authorization is not required (**HUMAN** Q1 decides whether to require it anyway).

**Drain:** none. **Running machines** keep running: the helper is untouched, and the apply
checks the helper's `MainPID` and `InvocationID` before and after, as route 2 does
(`helper_kept`). **RAM checkpoints** keep their generation. **Stopped machines:** unaffected.

**Procedure.** Write the new input with a journaled rename, then `systemctl restart
shapebox-node.service` once. Health stage 2 (§3.5) follows.

**Rollback.**

- Automatic, before the new agent's first accepted heartbeat: restore the input, then run
  one `reset-failed` and one `restart`. This runs at most once per apply. It is the only
  exception to the single-start rule (§4.1), and it is safe for one reason. The executable
  is unchanged, so the agent that restarts writes only formats it already wrote before the
  apply. If that restart also fails stage 2, the apply stops at `rollback_failed` and
  nothing else runs.
- After that, operator-confirmed: a class (i) plan back to the old input.

**Failure modes.**

| Failure | State left | Fail-closed property |
|---|---|---|
| The new input is refused by the agent (bad CA) | node unit restarting under systemd's own `Restart=on-failure`, at most 5 per 300 s, then `failed` | helper untouched; machines unaffected; the CP sees missed heartbeats (heartbeat staleness, not revocation) |
| The helper changed during the apply | apply stops with `helper_changed`, does not roll back | someone else acted; operator review |
| Down more than one hour | expired certificate | needs expired-certificate recovery (INS-08 tickets), not a new enrollment |

### 2.2 Class (ii): helper/agent release on a drained node

**What it is.** A new signed release whose `bin/node-agent` differs. The helper hash, the
artifacts, possibly the profile and the generation all change. This is the class that ships
security fixes, and it is the minimum that closes INS-01.

**Preflight** (all before any side effect, and again under the lock in apply):

1. **Release.** `release.Verify` of the target against the **pinned** trusted key and the
   explicit version, OS and arch. The extracted `bin/node-agent` hash equals the plan's
   artifact, and the release's compatibility record (§3.2) admits this pair.
2. **Host.** `installer.Observe` reports `PreflightPassed` on the same host, data and mount
   (`internal/serviceinstall/apply.go:138-144`). Host memory still validates.
3. **Installed chain.** The installed chain verifies (§3.8). Every installed file matches
   its last receipt.
4. **Drain.** The drain verifier passes on the workspace with no exemption. This is the same
   predicate as the fresh path and host-stack sanction. It accepts a kept stopped machine
   only as `persistent-disks/<op>` with a matching verified `persistent/<op>.stopped.json`
   (`internal/serviceinstall/forwarding_runtime_linux.go:471-503`). It refuses non-empty `runs/` and
   `persistent-restarts/` (`:465-470`, `:524-529`). A checkpoint that a CKP-103 refusal
   settle (#674) returned to `resuming` is not terminal history, so it fails this check.
   An active checkpoint already blocks `upgrade.allowed` (`internal/machines/node_maintenance.go:452-453`).
   The refusal settle is at `internal/machines/checkpoint_resume_retirement_refusal.go:106`. Such a
   checkpoint is never a class (iii) predecessor either, because it is not
   `resume_retryable`.
   The early runs (plan, and apply stage 1) are only early refusals. They run while the
   node agent is still up, so a command the CP admits after them could still create
   runtime state. The **binding** run is stage 5 (§3.4), after the node agent has stopped.
   The helper acts only on node-agent requests, so the workspace can no longer gain
   runtime state.
5. **CP authorization** (§3.1, **HUMAN** Q1). Unexpired and signed. It binds the node ID,
   the node's current reported generation, `upgrade.allowed = true` at issue, the target
   artifact manifest, an unrevoked pool policy equal to that manifest, and the class.
6. **Certificate.** At least 30 minutes left.
7. **No KVM workload.** After the node stops (apply step 5), no task in the helper cgroup
   holds `/dev/kvm` or a KVM VM or vCPU descriptor. This is a Go port of the handoff
   inventory (`scripts/lab/checkpoint_transition_handoff.py:391-431`).

**Drain:** yes. Before the plan:

1. `node-maintenance-set` `active → draining`;
2. resume-then-stop or stop every machine, following the plan's choices;
3. `draining → cordoned`;
4. `upgrade.allowed` must be true (`internal/machines/node_maintenance.go:527`).

**Running machines:** none may exist. The authorization requires `upgrade.allowed`, the
drain verifier requires terminal runtime state, and the KVM inventory proves it locally.
The tool never stops a machine itself (§4.1, Q3).

**RAM checkpoints:** none may exist. `ErrUpgradeCheckpointDependency` refuses them.

**Stopped machines:** their disks stay. Their restart after the upgrade is refused
(§1.4.5) until **U6** adds a reviewed rule (§3.10). Until then the plan prints
`stopped_machines_restart_refused: N` from the authorization's snapshot. The operator must
acknowledge it explicitly in the plan (`--acknowledge-stopped-restart-refused`). The
alternative is to snapshot and publish each machine first and restore it later. This must
happen before the upgrade, because snapshot creation is generation-bound too (§1.4.5). This is a
**HUMAN** question (Q3b).

**Procedure.** §3.4 in full.

**Rollback.**

- **Automatic** only between `helper_stopped` and `admission_reopen_intent`, that is, while
  the new node agent has not yet started. Restore both units, `preflight.json` and the
  forwarding unit from the journal backups, `daemon-reload`, start the old helper, verify
  stage 1 against the *from* generation (equal except the cgroup inode) and start the old
  node.
- A release whose compatibility record says `helper_start_writes_state: true` disables even
  this. Its new helper may have written bytes the old one refuses (§1.4.8).
- After admission may have reopened: **no automatic rollback** (Q2). The operator writes a
  new class (ii) plan to the old release, plus `--acknowledge-downgrade`. The downgrade
  target must be at or above the `node_rollback_floor` of **every release that has run on
  the node since that target last ran**. The floors are read from the `compat.json`
  digests recorded in the installed chain's receipts (§3.7), never from the downgrade
  target. An older release cannot know what a newer one wrote. Example: after R1 → R2 →
  R3, a downgrade to R1 needs R1 ≥ floor(R2) and R1 ≥ floor(R3).

**Failure modes.**

| Failure | State left | Fail-closed property |
|---|---|---|
| Release, chain, drain, authorization or KVM check fails | nothing changed (before intent) | refusal names the check |
| Crash before `swap_intent` | new release staged, old units installed, helper possibly stopped | Keep the staged release. Require a reviewed recovery path before restarting services. |
| Crash between `swap_intent` and `admission_reopen_intent` | units in old or new form, helper stopped or new | Only an eligible rollback can restore and verify the old forms. A state writer, unsafe floor or unrecognized file requires retention and operator review. |
| New helper fails stage 1 | rollback if eligible, otherwise keep admission closed | The new node agent has never run. Preserve both releases and the journal if the helper may have written incompatible state. |
| Rollback's old helper fails stage 1 | both releases on disk, helper down, node closed | stop at `rollback_failed`; no further unit action; operator review. The CP sees a stale heartbeat. Machines: none (drained) |
| New node agent fails stage 2 | new release running, node unit maybe restarting | no automatic action (route 2 rule). Receipt `node_unverified`. Operator chooses fix-forward or a downgrade plan |
| Node qualifies but stays `Validating` | node up, not Ready | no pool policy equals the new artifacts. The authorization should have caught it; register the policy |
| Down more than one hour | as class (i) | — |

### 2.3 Class (iii): helper release carrying suspended RAM checkpoints

**What it is.** Class (ii), but some machines stay suspended and are carried to the new
helper by the existing typed transition, one per checkpoint. The transition diff allows the
helper hash and the cgroup inode to change, and nothing else
(`docs/checkpoint-helper-upgrade-compatibility-design.md:11-31`). The RAM compatibility
record must be exactly equal. So the class applies only when the target release declares
the same snapshot format and `transition_from` includes the installed helper (§3.2).
Otherwise only class (ii) applies.

**Blocker.** Admission accepts only `resume_retryable` (§1.4.4). A checkpoint that was
simply suspended before the upgrade has no admissible predecessor. Two options:

- **(a)** A new **upgrade predecessor**: a typed, CP-recorded "carry intent" per checkpoint,
  written before the handoff. It binds the source generation, the authorization and the
  approved pair. After the helper change it makes the checkpoint admissible without a
  manufactured resume attempt. This changes the frozen-reviewed transition contract (G12
  reviewed `resume_retryable` only), so it needs its own security review. **HUMAN** (Q4).
- **(b)** No class (iii) in the product: resume and stop, or delete, before a class (ii)
  upgrade.

**Recommendation:** (b) for beta and (a) as slice U7 after review. The blocker is shipping
fixes, not keeping RAM across them.

**If (a) is chosen, the procedure:**

1. Approve the transition policy for the exact helper pair
   (`checkpoint-transition-policy-approve`).
2. Register policy B, the CP authorization with `class: iii`, and one carry intent per kept
   checkpoint.
3. Leave the node `draining`. Running machines are stopped, or suspended and then carried.
4. Run the apply (§3.4) with the drain verifier in *carry* mode: the only non-terminal
   history it admits is exactly the checkpoints named by the authorization.
5. Target qualification, then the node back to `active`. Preparation requires that
   (`internal/machines/checkpoint_transition_preparation.go:163`).
6. Per checkpoint: preparation, acceptance, admission, launch, then collection or cleanup.

**Rollback.** None automatic once the helper has stopped. Even the old binary restarted
gives a new cgroup inode and so a new generation. Getting back needs a transition A → A′
too. A failure leaves each carried checkpoint `suspended` on the old generation, `stranded`
in the maintenance plan, with its existing explicit recovery and delete choices.

**Failure modes:** those of class (ii), plus the transition's own typed stops
(`docs/checkpoint-transition-execution.md`). Never a reboot between handoff and cleanup
(`docs/runbooks/m5-lab02-installed-transition.md:534-546`). A reboot leaves the root with no typed
recovery (multi-generation reboot contract, steps 3+ not implemented).

### 2.4 Class (iv): host stack (kernel, microcode, Firecracker/jailer)

**What it is.**

- **Firecracker/jailer pins** live in the installed smoke profile and the artifacts, so a
  change to them is a release change. It goes through the installer
  (`docs/runbooks/host-stack-upgrades.md`, last paragraph of "Doing a host package upgrade
  safely").
- **Kernel and microcode** come from the distribution and usually need a reboot. The tool
  never installs packages or reboots.

**Tie to CKP-22.** The sanction already refuses to write a baseline unless the workspace
is drained, and it re-observes the stack after the drain check (`internal/serviceinstall/host_stack.go:85-141`).
Class (iv) wraps that in a plan:

1. **`upgrade-plan --host-stack` before the change.** Requires drained, cordoned and the
   authorization (`class: iv`). It records the current baseline digest, the `declared_fields`
   the operator expects to change (from `kernel`, `cpu_fingerprint_sha256`,
   `firecracker_sha256`, `jailer_sha256`) and whether a reboot is expected.
2. **The operator changes the packages and reboots if needed.** For Firecracker/jailer, the
   plan is a class (ii) plan with new profile pins and runs §3.4.
3. **`upgrade-apply` after the change.** It needs a **second** authorization (`class:
   iv-sanction`). The first one is void by now: the reboot changed the generation and may
   have outlasted the expiry. The CP issues the second one only if the node is still
   cordoned with `upgrade.allowed`, reports `host_stack` `changed` (or `unverified`), and its
   changed fields are within the plan's `declared_fields`. The authorization binds the plan
   digest. Under the lock, the apply observes the stack, requires
   `changed_fields ⊆ declared_fields` and a drained workspace, and calls the existing
   `sanctionHostStack` (`internal/serviceinstall/host_stack.go:85`). The baseline is then `replaced`. A changed
   field that was not declared refuses, with nothing written. Then the node re-qualifies
   (new boot, new generation).

The plan adds one thing to the sanction: a stack change must be the one that was planned.
The sanction alone blesses whatever it observes.

**Drain:** yes. **Running machines:** none (a reboot kills them anyway). **RAM
checkpoints:** none survive. They bind the boot ID and the stack (`docs/operator/upgrade.md`,
"Suspended RAM checkpoints restrict host changes"). No transition covers a stack change.

**Stopped machines:**

- After a reboot, the restart rule refuses them (§1.4.5). The typed path is reboot
  retirement (recovery-only).
- Without a reboot (a Firecracker-only change), the artifacts differ, so the same
  refusal applies.
- A rule for a cold restart from disks across a sanctioned stack change is **U6′** (Q3b).

**Rollback.** The tool does not boot old kernels.

- Kernel: the operator boots the old kernel, and a second plan declares the reverse fields.
- Firecracker: a class (ii) plan back to the old pins.
- An out-of-band change made without a plan keeps today's guard and choices: restore,
  drain, disarm, cold restart, requalify (`docs/runbooks/host-stack-upgrades.md`,
  "Recovering after an unsanctioned upgrade"). **`--disarm` stays the only escape**, and the
  upgrade tool never disarms.

**Failure modes.**

| Failure | State left | Fail-closed property |
|---|---|---|
| Undeclared field changed | baseline unchanged, guard `changed` | resumes and suspensions held by the guard; operator replans or restores |
| Workspace not drained at apply | baseline unchanged | `ErrUpgradeRuntimeNotDrained`; the guard holds |
| Reboot took more than one hour | expired certificate | certificate recovery |
| Kernel fails installer preflight (`NeedsReboot` or `Blocked`) | nothing written | refused at observation |

### 2.5 Class (v): CP-first vs node-first, and the skew window

**Default: CP first.**

- Every CP reader of node bytes is strict. A newer node can send fields an older CP
  refuses (the allow-probe retry receipt is refused `400 invalid_request`,
  `docs/operator/upgrade.md`, "The renewal smoke's allow-probe retry").
- Migrations are forward-only, and an older CP cannot start on a newer schema
  (`migrations/migrate.go`; `docs/operator/upgrade.md`, "Control plane").
- New node endpoints answer `404` or `403 invalid_origin` on an older CP, and nodes
  tolerate that by design (0070, 0074 notes).

So the rule is:

1. Back up the CP with the current release, then upgrade the CP. Its new optional features
   stay off.
2. Upgrade nodes one at a time (classes i–iv).
3. Only after every node of the pool runs the new release, turn on node-side opt-ins (for
   example `qualification_allow_probe_retry`, which is a host change itself).

**Node first** is allowed only when the release's compatibility record says
`cp_min_schema_version` ≤ the running CP's schema version. A pure helper bug fix with no
new wire bytes is the typical case. The authorization carries the CP's schema version, so
the node-side plan checks this without CP credentials.

**Skew window.** `docs/supported-versions.md` has no skew statement. Its OPEN DECISIONS
(`:32-37`) leave the support window to the owner. Proposal (**HUMAN** Q5):

- nodes run the CP's release N or N−1, never newer than the CP;
- the CP refuses authorization for a target outside that window.

**Enforcement already exists.** A node is `Ready` only while some unrevoked pool policy
equals its qualified artifacts (`migrations/0008_qualification_retirement.sql` view, H.4).
Revoking N−2's policy takes such nodes out of placement. The proposal adds no new skew
mechanism. It names policy revocation as the control, and the maintenance plan reports each
node's helper hash against the pool's policies.

**Mixed pools.**

- Templates are insert-only and name one policy (§1.4.6). During a rolling upgrade,
  templates naming policy A place only on A nodes. New templates naming B are needed for B
  nodes.
- This is operator work per template. A "policy succession" (a template follows an
  approved A → B lineage) would remove it, but it changes placement authority. It is a
  later slice and **HUMAN** Q6.

## 3. Mechanism

### 3.1 Commands

New commands, all local root on the node unless marked CP:

| Command | Side | Effect |
|---|---|---|
| `shapebox user node-upgrade-authorize --origin HTTPS --state-dir PATH [--ca-file PATH] --node N --class ii --target-artifacts FILE --review-sha256 HEX --request KEY` | CP, platform administrator | The [client and opt-in handler](upgrade-issuer-storage.md#requesting-a-reviewed-grant) support class (ii). The issuer rechecks the plan and the unrevoked target policy in the same transaction. The client verifies the signed authorization (execution key, signing domain `linux_node_service_upgrade`, expiry ≤ 30 min). A reviewed replay on the same key and input returns identical bytes. Writes nothing on the node. |
| `shapebox node upgrade-plan --installed-plan P --config C --release DIR --authorization A --output NEW` | node | Read-only. Verifies the release, the installed chain, the authorization against the installed `runtime-trust.json`, and the drain and stack. Writes a new plan file and prints its digest |
| `shapebox node upgrade-apply --plan NEW --plan-sha256 HEX` | node | Mutating. Refuses unless `HEX` equals the plan's digest. That digest is the value the operator reviewed, so a plan rewritten after review is refused (the G6 command-hash pattern) |
| `shapebox node upgrade-apply --recover --plan NEW --plan-sha256 HEX` | node | Proposed general recovery (§3.6). The [available command](../operator/upgrade.md#recover-a-witnessed-swap-after-reboot) takes the original installation plan and independent evidence for one interrupted swap. |
| `shapebox node upgrade-verify --plan CURRENT` | node | The general chain check is planned. The [available command](../operator/upgrade.md#verify-an-installed-rollback-after-reboot) requires the original plan, recovery directory and four review digests for a single rollback |

**Why separate commands and not a `service-apply` mode.**

- The fresh path and its `service-install/` journal are byte-stable. Frozen M5 tooling
  (the G3 install tool, r4) and replay's exactly-two-files rule (`internal/serviceinstall/replay.go:68`) depend on
  them.
- An upgrade needs its own journal, its own rollback stages and its own refusal set.
- Keeping them apart means this work changes no fresh-install byte.

**Why a CP authorization** (**HUMAN** Q1).

- It is a **safety interlock**, not a security boundary. Node root can always bypass it.
- It makes the node-side tool consume the CP's drain verdict instead of an operator's
  reading of it. It binds that verdict to the exact node, generation and target. It carries
  the CP schema version for the skew check, and it leaves a CP-side record with an actor
  for SEC-07.
- It reuses existing pieces: the CP already signs execution grants, and the installed helper
  already pins the verifying keys (`runtime-trust.json`, `internal/serviceinstall/runtime_config.go`).
- Alternative: the operator passes a saved maintenance-plan JSON, which the tool checks for
  node, generation and age. It is unsigned, so it guards only against mistakes.

**Authorization binding rules** (all part of Q1, a **[security design]** question):

- **Signing domain.** The authorization uses its own domain-separation string, not the
  execution-grant domain (`internal/executiongrant/grant.go:132`). It is also not a new
  `Scope` in the execution-grant `Payload`. No helper of any release can then decode it as
  an execution grant, and no execution grant can pass as an authorization. (A REV_S3 helper
  would refuse an unknown scope anyway, at `validPayload`, `internal/executiongrant/grant.go:133`.) The CP key
  that signs it is the online execution key. A CP compromise can therefore mint
  authorizations. It still cannot mint a release, which needs the offline release key
  (Q7). That is the reason the authorization is an interlock and not a boundary.
- **Freshness.** It expires 30 minutes or less after issue. The node checks the expiry
  with its own clock and refuses a clock skew larger than 5 minutes against the
  authorization's `issued_at`. The binding check is re-run at apply stage 1 and again
  at stage 5, under the lock.
- **Single use.** The node refuses an authorization whose digest any upgrade journal
  already names, whatever that journal's outcome. A retry after `rolled_back` or a
  recovered crash needs a new authorization. In most cases the old one could not be
  reused anyway: a rollback restarts the helper, so the generation has moved (§1.4.3).
- **Node binding.** The authorization binds the node ID, which must equal the enrolled
  identity in the agent state. It also binds the node's current reported generation,
  which must equal the live generation from the helper probe at stage 1. An authorization
  for one node never verifies on another.
- **When the CP's verdict changes between authorize and apply.** The apply does not
  contact the CP, so it cannot learn that the verdict changed. Two rules cover this. (1)
  The CP **voids** an open authorization if the node's maintenance mode leaves
  `cordoned`, any machine is placed on the node, or a heartbeat reports another
  generation. Voiding is recorded (`node.upgrade.voided`, §4.3). (2) The node-side binding
  check is the stage-5 drain and KVM inventory after the node agent has stopped (§2.2
  item 4). A voided authorization cannot stop an apply that is already running. If the
  node later reports completion of a voided authorization, the CP **records** the report
  with `authorization_state: voided`. It does not refuse it, because refusing would lose
  the only actor record of a change that has already happened. The maintenance plan then
  shows the node as `service_upgrade: unauthorized_completion` for operator review.

### 3.2 Release input and the compatibility record

The release is verified and extracted by the existing `release.Extract` into a new protected
directory (`internal/release/archive.go:251`). The plan records:

- the manifest digest and signature digest;
- the trusted key ID;
- version, OS and arch;
- the `bin/node-agent` entry (size, SHA-256);
- the receipt's manifest bytes.

`upgrade-plan` reads only the extracted `bin/node-agent` and one new signed file. It never
fetches a key and never trusts a key named by the release (`docs/signed-release-archives.md:86`, `:101`).

**New: `share/agents-cloud/compat.json`** (`share/shapebox/compat.json` from release format 4,
rename slice R5). It ships as an ordinary signed-manifest file
entry, like the SBOMs, so the **manifest format does not change**. It turns the prose
release notes into checks:

```json
{"version": 1,
 "release": "v1.4.0", "source_commit": "<40 hex>",
 "cp_min_schema_version": NN,
 "node_rollback_floor": "v1.3.0",
 "helper_start_writes_state": false,
 "preflight_digest_version": 2,
 "snapshot_format": "<id>",
 "transition_from": ["<helper sha256>", "..."]}
```

- The values are illustrative. `cp_min_schema_version` is the number of the newest
  migration the release needs, whatever number that migration gets at its own
  implementation time (§5.1).
- `release` and `source_commit` must equal the manifest.
- Every field is required. The strict reader refuses a missing field, an unknown field and
  a null. In particular `helper_start_writes_state` has no default.
- `node_rollback_floor` is the oldest release whose node agent and helper read every byte
  this release writes. A downgrade plan below it is refused. **Where it is enforced:**
  `upgrade-plan`, and again at apply stage 1 under the lock. Both run on the node, against
  the floors of every newer release recorded in the chain (§2.2), because only the node
  has that history. The CP does not enforce it. A node root that bypasses the tool also
  bypasses the floor. That is the same limit as the authorization, and it is stated in Q2.
- `helper_start_writes_state` must be true if starting the new helper on a drained
  workspace changes any byte there: a migration, a prune or a new journal. U1 checks the
  declaration mechanically. A release test starts the helper on a drained fixture
  workspace, compares a full tree hash (paths, modes, owners, bytes) before and after,
  and fails if the declared value is `false` while the tree changed.
- `transition_from` lists the helper hashes that a class (iii) carry may come from, and only
  with the same `snapshot_format`.
- An older release without `compat.json` can be an upgrade *source*, with its facts taken
  from the target's record. It can never be a *target* (refused `release_compat_missing`).

**Anti-rollback.**

- `upgrade-plan` refuses a target older than the installed release unless the plan says
  `--downgrade` and the floor admits it. The installed release is known from the chain.
- This is a node-local check. It does not change `release verify`, which still verifies an
  older release when named explicitly (`docs/supported-versions.md:27`).

### 3.3 The upgrade plan

```
UpgradePlan {
  version: 1, created_at, class,
  from: { plan_sha256, receipt_sha256, release, helper_sha256, generation_sha256 },
  target: Plan,                      // a complete, ordinary v1 serviceinstall.Plan
  release: { manifest_sha256, signature_sha256, key_id, version, os, arch,
             node_agent: {size, sha256}, compat_sha256, compat },
  authorization: { sha256, node_id, class, expires_at, cp_schema_version } | null,
  stack: { baseline_sha256, declared_fields, reboot_expected } | null,   // class iv
  acknowledgements: [ "stopped_restart_refused", "downgrade" ],
  changes: [ {path, from_sha256, to_sha256, kind: unit|preflight|input|release} ],
  plan_sha256
}
```

- `target` is a **plain `Plan`**. `Plan` gets no new field, so every existing reader decodes
  it. `host-stack-sanction --plan target.json` and `network-recover` keep working on an
  upgraded installation, and `target.Digest` is an ordinary plan digest.
- `changes` is the complete byte difference. The class is computed from it: a change outside
  the class's allowlist refuses.
- For class (ii), `preflight.json` may change only the node-agent self pin, to the target's
  own self pin. The version 2 preflight digest is then unchanged (the handoff rule,
  `docs/runbooks/checkpoint-transition-handoff.md:32-39`). Any other preflight change makes
  it a profile change, with its own generation consequences, which the plan prints.

### 3.4 Apply (class ii; the other classes are subsets)

All steps run under the installer lock (`lockData`), held for the whole apply. Each stage is
one exclusively created, `fsync`ed record in the upgrade journal:
`DATA/service-upgrade/<NNNN>-<plan_sha256>/`, root 0700. It is a new sibling of
`service-install/`, which is never touched.

| # | Stage record | Action | Refuses / stops when |
|---|---|---|---|
| 1 | — | Re-run every plan preflight (§2.2) under the lock | anything differs from the plan |
| 2 | `intent` | Record plan digest, the from-receipt digest, both release hashes and backups of every file in `changes` (exact bytes, mode, owner) | an earlier upgrade journal is incomplete (`ErrRecoveryRequired`) |
| 3 | `staged` | Create `releases/<target sha>/` and `node-agent` exclusively, mode 0555, `fsync`, re-hash. The old release is untouched | the directory exists (a staged leftover means `--recover`, never reuse) |
| 4 | `admission_closed` | `systemctl stop shapebox-node.service`; wait for `inactive`, `MainPID=0` | timeout; any other unit action seen |
| 5 | `helper_quiescent` | Read the helper unit; freeze its cgroup; inventory: no `/dev/kvm`, no KVM VM or vCPU descriptor, no task outside the helper's own processes; thaw. Then the **binding** drain verifier run, including `ErrUpgradeCheckpointDependency` (§2.2 item 4), and the authorization's expiry and generation check again | any KVM descriptor, a threaded cgroup, a drain or checkpoint refusal, or an expired authorization → thaw, start the node once, stop with `runtime_present` or the named refusal (nothing swapped; the generation is unchanged because the helper never stopped) |
| 6 | `helper_stopped` | `systemctl stop shapebox-helper.service`; observe the cgroup empty | the cgroup not empty after `TimeoutStopSec` |
| 7 | `swap_intent` | Record that the renames below are about to run | — |
| 8 | `swapped` | Write each new file as `<name>.upgrade-<digest>` and rename over the old: helper unit, node unit, forwarding unit, `preflight.json`. Then `fsync` the directories, `systemd-analyze verify` each unit, `daemon-reload`, and check `FragmentPath` and no drop-ins (as `internal/serviceinstall/apply.go:247-263`) | a verify or override → rollback |
| 9 | `helper_started` | `systemctl start shapebox-helper.service` | start fails → rollback |
| 10 | `helper_verified` | Health stage 1 (§3.5) | fails → rollback |
| 11 | `admission_reopen_intent` | **Point of no automatic return.** First create and `fsync` the journal record, then write `service-upgrade-pending.json` into the agent state (§3.7). Recovery treats a record that exists in any form, even empty or undecodable, as reopened. A pending file without the record cannot occur, because the record comes first | — |
| 12 | `node_started` | `systemctl start shapebox-node.service` | start fails → stop `node_unverified` |
| 13 | `node_verified` | Health stage 2 (§3.5) | fails → stop `node_unverified` |
| 14 | `completed` | Write `receipt.json` and replace the pending record by rename with one that adds the receipt digest and outcome (§3.7) | — |

**What the steps borrow.**

- Steps 4–6 are the handoff's barrier, simplified. The node is stopped first, so no smoke
  microVM or launch can start between the inventory and the stop. The helper starts
  microVMs only on node-agent requests. The handoff froze and `cgroup.kill`ed because it
  had to prove absence *and* kill without systemd thawing first. Here the drain verifier
  and the CP authorization have already proven no runtime, and the inventory is a second,
  local check. A plain `systemctl stop` then suffices, with no `Restart=no` edit to the
  unit (one fewer journaled file form).
- The forwarding unit is rewritten to the new release path but **not restarted**. It is
  `RemainAfterExit` and runs again at the next boot (as in H.2). The old release stays on
  disk until no unit names it. Old releases are never deleted by the apply. Their removal
  is a later explicit command.

**The four renames.** They are not one atomic operation. The journal makes them
recoverable: each file is in exactly its old or its new byte form (both hashes are in the
intent), and `--recover` restores the old forms while admission has not reopened. Both
services are stopped across the renames, so no process observes a mixed set.

### 3.5 Health check

**Stage 1 (helper, before admission).** Within 60 s, monotonic:

- the existing helper checks (`internal/serviceinstall/replay.go:159-212`);
- `/proc/<MainPID>/exe` is the same file as `releases/<target>/node-agent`;
- a generation probe over the helper socket returns a valid generation with:
  - `HelperSHA256 = target`;
  - `PreflightPolicySHA256` equal to the plan's expectation (unchanged for a self-pin-only
    change);
  - stack fields equal to the pre-swap observation (class ii) or within `declared_fields`
    (class iv);
- the forwarding unit is still `active/exited` if planned.

**Stage 2 (node, after admission).** Within 180 s:

- the existing node checks: UID and GID, memory (`internal/serviceinstall/replay.go:159-219`);
- one `MainPID` over every read, `NRestarts=0`;
- the executable is the target;
- no `node agent failed`, exit or revocation line in the unit's journal since `node_started`
  (route 2's gate, reusing `node-journal.sh`'s redaction rules);
- the agent writes `service-upgrade-ack.json` after its **first accepted heartbeat on the
  new generation**: the CP answered 200, and the sequence and generation are recorded.

`Ready` is not part of the node-side receipt. It needs qualification and policy. The CP side
reports it (§3.7). Service health is not enrollment, qualification or Ready
(`internal/serviceinstall/plan.go:480`, last default action).

### 3.6 Rollback and recovery

- **Automatic rollback** (stages 8–10 failed). Write `rollback_intent`, then:
  1. stop the helper if it runs;
  2. stage a verified copy of each original with its recorded mode and owner, then rename that copy over the live file. Keep every journal backup intact for interrupted recovery.
  3. `daemon-reload`, then start the old helper;
  4. stage 1 against the from-generation (equal except the cgroup inode);
  5. start the old node, then stage 2 **in the source release's form**. A source release
     without `compat.json` (REV_S3 and older) writes no ack file and reports no
     `service_upgrade` capability. For it, stage 2 is the ack-less gate only: one `MainPID`,
     `NRestarts=0`, no failure line, and route 2's journal heartbeat gate (#603);
  6. write `rolled_back`.

  The staged release is kept. A failure in the rollback writes `rollback_failed` and stops.

  **Why the boundary is stage 11 and why it is safe.** Before stage 11 the new node agent
  has never run. So no enrollment, certificate rotation, renewal history, agent journal or
  agent-state byte exists in the new format, and the CP has received nothing from the new
  release. The only new-release code that ran is the helper (stages 9–10). Its writes are
  covered by `helper_start_writes_state`, which is mechanically checked (§3.2). A release
  that declares `true` loses automatic rollback. After stage 11 the new agent may have
  written state in a format the old agent refuses (`docs/operator/upgrade.md`, "Rollback
  limits"). The CP may also have stored new-format heartbeat fields. So the only way back
  is an operator downgrade plan above the floor. If a release under-declares
  `helper_start_writes_state`, the old helper's strict readers (§1.4.8) are expected to
  refuse the new bytes at rollback stage 1. The apply then stops at `rollback_failed` on a drained node, with both releases and the
  journal retained. That is fail-closed. No machine is affected, because none runs.
- **No automatic rollback** for:
  - class (iii), once the helper has stopped (§2.3);
  - a target with `helper_start_writes_state: true`;
  - anything after `admission_reopen_intent`.
- **`--recover`** reads the journal. Before `admission_reopen_intent` it completes the
  rollback. After it, it refuses with `admission may have reopened; retain for operator
  decision`, as the handoff does (`scripts/lab/checkpoint_transition_handoff.py:462`). It only verifies
  and prints. A byte of a changed file that matches neither recorded form refuses with
  everything retained.
- **Operator-confirmed rollback** is a new plan to the older release (`--downgrade`, floor
  check). It goes through the same apply, with its own authorization. The question of
  whether a failed stage 2 should instead roll back automatically is **HUMAN** Q2.

### 3.7 Receipt, CP report and chain

- **`receipt.json`.** Version, plan digest, from-receipt digest, class, both release
  hashes, the authorization digest, every changed file's new record (device, inode, mode,
  owner, hash, as `record` in `internal/serviceinstall/apply.go:41-49`), stage timestamps, both generation
  digests, the outcome (`completed`, `rolled_back`, `node_unverified`, `rollback_failed`)
  and `ready: "not_claimed"`. The receipt holds no secret: the ticket and credentials are
  never hashed into it (the installer rule, `internal/serviceinstall/replay.go:300-304`).
- **CP report.** At stage 11, before the node starts, the apply writes
  `service-upgrade-pending.json` (0400, agent-owned) into the node agent's state directory,
  in the same way the sanction writes the baseline (`docs/runbooks/host-stack-upgrades.md`,
  "What the guard does"). It names the authorization and plan digests. The new agent sends it
  as an optional heartbeat capability, `service_upgrade: {authorization_sha256, plan_sha256,
  receipt_sha256?, outcome?}`, and writes `service-upgrade-ack.json` after the first accepted
  heartbeat. Stage 2 waits for that ack. At stage 14 the apply replaces the record by rename
  with one that adds the receipt digest and outcome. The agent reports it until a heartbeat
  reply says the CP recorded it. An apply that stops before stage 11 writes no record, and
  the CP's row expires (`node.upgrade.expired`).
  - **Skew-safe:** a REV_S3-era CP stores unknown capabilities unread (same document).
  - The CP marks the authorization row `completed` with the node-reported receipt digest and
    the new generation. `node-maintenance-plan` shows `service_upgrade` (pending, completed,
    unverified, and whether the node is Ready on a policy).
- **Chain.** `upgrade-verify` checks `service-install/complete.json` (the fresh install),
  then each `service-upgrade/<NNNN>/receipt.json` in order. Each receipt's `from` must equal
  the previous receipt, and the newest receipt's records must match the live files. A gap,
  a fork (two receipts from one parent) or an incomplete journal refuses.

### 3.8 Existing commands on an upgraded installation

| Command | Behaviour after this design |
|---|---|
| `service-apply --plan ORIGINAL` | Under the DATA and unit directory locks, a `service-upgrade/` directory blocks fresh installation and replay with `ErrUpgradedInstallation`. Preserve the records. The [existing verifier](#read-back-a-rollback-on-the-recovery-boot) only covers a first witnessed rollback on its recovery boot |
| `host-stack-sanction --plan` | Takes the newest `target` plan. Its checks (installed profile equals the plan pin) are unchanged |
| `network-recover` | Unchanged, same boot. It reads the forwarding config, which an upgrade does not change |
| r4 teardown (frozen, `TEARDOWN_SHA` pinned) | **Refuses** an upgraded installation: it sees an unexpected `service-upgrade/` and a second release. This is correct and fail-closed. Teardown of upgraded installs is a follow-up (§5.3) |
| `checkpoint_transition_handoff.py` (frozen lab tool) | Unchanged. It remains the M5 proof tool and is not the product path |

### 3.9 Reused and new

| Need | Reused | New |
|---|---|---|
| Verify the signed release | `release.Verify`/`Extract`, verify-bootstrap, the pinned key | `compat.json` as a signed file entry; the plan-time anti-rollback check |
| Installer lock | `lockData` | — |
| Drain proof | drain verifier (`drainedWorkspaceExcept`), `upgrade.allowed` | CP authorization (signing domain, table, CLI); *carry* mode only in U7 |
| Stage beside the old release | content-addressed `releases/<sha>/`, `exclusive`, `recordPath` | upgrade journal and backups |
| Swap atomically | unit rendering (`renderUnits`, `networkUnit`), `systemd-analyze verify`, override check | journaled rename set, `--recover` |
| Stop and restart | the handoff barrier logic; route 2's single-start rule and gate | Go KVM inventory; no `Restart=no` edit |
| Health | `inspectHealthy`, `verifyNodeMemory`, generation probe | stage-1 generation equality; agent ack file |
| Host stack | `sanctionHostStack`, the CKP-22 guard, `--disarm` | `declared_fields` check |
| Report | heartbeat capabilities (host-stack pattern) | `service_upgrade` capability; maintenance-plan field |
| Stopped machines | `authorizeRestartGeneration` | U6 rule (§3.10) |

### 3.10 Restart across an approved upgrade (U6, U6′)

Without U6, a class (ii) upgrade leaves every stopped machine on the node unable to start
(§1.4.5). U6 is still a proposal and needs review (Q3b).

**U6 (helper change, same boot).** `authorizeRestartGeneration` also accepts a prior
generation that differs only in:

- `HelperSHA256`, `Artifacts.Helper` and `ResourceEnvelope.NodeExecutableSHA256` (all three
  equal to the new helper);
- the cgroup inode;
- `PreflightPolicySHA256` (only for a self-pin-only change: v2 makes it equal anyway).

It accepts this only if a **completed** node-upgrade authorization row for this node binds
exactly that from-to pair. The restart command then names the target pool policy, whose
manifest must equal the old one except `helper`. This is a cold boot from retained disks:
no RAM is restored, which is what makes the rule plausible. It still changes which helper
binary drives a tenant's disk, so it is a security-design change.

**U6′ (boot or stack change).** The same, additionally for `BootID` (and the stack fields
in `declared_fields` under a `replaced` sanction tied to a completed class (iv)
authorization). Stopped machines whose disks were not touched by reboot retirement only.
It interacts with the multi-generation reboot contract
(`docs/design/multi-generation-reboot-contract.md`). It must not admit a root that reboot
registration would refuse.

## 4. Safety rules

### 4.1 Never automatic

The tool and the CP half **never**:

- delete, move, alter, cold-start or resume a checkpoint, or relocate one to another node;
- change a node's generation with a suspended RAM checkpoint present outside a class (iii)
  carry the CP authorized per checkpoint;
- stop, suspend or delete a machine. The drain is the operator's typed CP operations (Q3);
- disarm the host-stack guard or write a baseline other than through `sanctionHostStack`
  after a drained, declared stack change;
- re-enroll, rotate the node identity, rewrite `node.json`'s identity, consume or rewrite
  the ticket, or touch `service-agent/` beyond the two upgrade files and, in class (iv)
  only, the baseline that `sanctionHostStack` writes;
- delete a release directory, a backup or a journal. Retention and garbage collection are
  separate explicit commands later;
- run a second start of a unit after a failed start (route 2 rule). Only systemd's own
  `Restart=on-failure` acts. The one bounded exception is class (i)'s single
  restore-and-restart with the unchanged executable (§2.1);
- roll back after node admission may have reopened;
- fetch a key, follow a key named by a release, or accept a release without `compat.json`
  as a target;
- adopt a foreign unit, drop-in or path. Foreign state refuses exactly as in the fresh path.

### 4.2 Two-step where destructive

- **Plan, then apply bound to the reviewed digest.** `upgrade-apply` needs `--plan-sha256`.
- **Explicit acknowledgements** are recorded in the plan and so in its digest:
  - `stopped_restart_refused` (until U6);
  - `downgrade`;
  - for class (iii), the per-checkpoint carry list.
- **CP authorization before plan.** It expires in 30 minutes or less and is bound to the
  current generation. A heartbeat that reports any other generation voids it for further
  applies. The CP still accepts the completion report of exactly the planned change: the
  new generation's helper hash equals the authorized target.
- **Kernel and microcode:** declare first, change, then sanction only the declared fields.

### 4.3 Audit (SEC-07, #678)

The SEC-07 design (`docs/design/audit-log.md` §2.5) places host-local root actions out of
the CP chain. Its Q9 asks whether host tools should sign and import their receipts. This
design gives the upgrade a CP-side actor anyway.

**CP events** (to be added to the SEC-07 action registry, slices S3 and S4):

| Event | Actor | Details |
|---|---|---|
| `node.upgrade.authorize` | administrator | node, class, from generation, target artifact digest, authorization digest, expiry |
| `node.upgrade.reported` | node | outcome, receipt digest, new generation |
| `node.upgrade.expired` | system | an authorization that no node ever reported |
| `node.upgrade.voided` | system | an open authorization voided by a maintenance-mode change, a placement or another reported generation (§3.1); the cause is the `reason_code` |

`node.upgrade.authorize` is an atomic event (SEC-07 §4.1). A refused authorize is an admin
mutation refusal, so it is on SEC-07's "record refusals" list (§4.2). `node.upgrade.reported`
is a node-actor completion event, written in the transaction that marks the row, like the
CKP-103 refusal settle (`checkpoint.retire.refused`). It carries
`authorization_state` (`open` or `voided`). For class (iv), the `iv-sanction`
authorization and its report are the actor record for the sanction. SEC-07 records a sanction
made without this tool only as the `node.host_stack.changed` observation (SEC-07 §2.5).
Disarm stays host-local and out of this design, because the upgrade tool never disarms.
The drain steps before an upgrade are already SEC-07 events: `node.maintenance.set`,
`machine.stop`, `artifact_policy.create` and `template.register`.

Related events SEC-07 already plans to record: artifact-policy revoke and transition-policy
approval (class iii).

**Node side.**

- The upgrade journal and receipts are kept forever (never pruned) and hold only digests.
- `upgrade-verify` re-checks them.
- If SEC-07 Q9 says yes, the receipt is signed and imported. This design leaves room for
  that: the receipt digest already reaches the CP through the heartbeat.

**Gap stated.** Until SEC-07 S3 lands, the authorization row is the only actor record, and
it is a mutable state row.

## 5. Rollout

### 5.1 Slices

Each slice that adds a migration takes the next free number at its own implementation
time. This design reserves no number. OPS-05 K2a ([#700](https://github.com/Shapehost/shapebox/pull/700)) took `0076`, and the
SEC-07 S1 slice (`docs/design/audit-log.md` §6) follows the same next-free-number rule, so
no number needs settling now. Whichever slice lands later takes the next free number then.
`00NN` below is a placeholder. Every slice is its own reviewed PR.

| Slice | Content | Lab? | Tests |
|---|---|---|---|
| **U0** facts | Test-only. Pins the facts this design relies on: §1.4.1 envelope refusal, §1.4.4 admission state, §1.4.5 restart and snapshot refusal after a helper change and after a boot change, and whether delete of such a stopped machine still completes, §1.4.6 template-policy binding, a helper restart ending a microVM in its cgroup | source-only (root-gated hostruntime parts on the Mac Colima VM; PG parts on the lab host) | the tests themselves; each fails on a deliberate mutation of the cited predicate |
| **U1** `compat.json` | Release build writes and signs it as a manifest entry; `release verify` reports it; schema and strict reader | source-only | golden bytes; a manifest without it still verifies (old releases); tampered bytes refuse; reproducibility of two builds |
| **U2** CP authorization | Migrations [0099 and 0100](upgrade-issuer-storage.md) (authorization rows, idempotency, outcomes, expiry index); [class (ii) authorization client](upgrade-issuer-storage.md#requesting-a-reviewed-grant) and separately enabled handler; signing domain `linux_node_service_upgrade` (§3.1); `service_upgrade` capability reader; maintenance-plan field | source-only (PG on the lab host) | per class predicate (cordoned, `upgrade.allowed`, policy present, schema); idempotent replay; expiry; generation change, maintenance-mode change out of `cordoned` and a placement on the node each void it; a completion report of a voided authorization is recorded as `voided`, not refused; an execution grant does not verify as an authorization and an authorization does not verify as an execution grant (both directions, including the REV_S3 helper's `validPayload`); authorization matrix row (admin only; node, member and owner refused); cross-node: a node cannot complete another node's authorization |
| **U3** node upgrade, classes (i) and (ii) | `upgrade-plan`, `upgrade-apply`, `--recover`, `upgrade-verify`; journal; Go KVM inventory; stage 1 and 2; `ErrUpgradedInstallation`; agent ack file and capability | source + **lab** | Unit: class derivation from `changes`; each preflight refusal; digest binding. Fake systemd and filesystem: crash at every stage record (14 stages × before/after write) then `--recover` reaches `rolled_back` or the documented refusal; a byte matching neither form retains. Real systemd in the disposable container (the `run_m5_delivery_systemd.sh` pattern on systemd 255 and 257): full apply, stage-1 failure rollback, stage-2 failure stop, KVM-holding fake refusal (`/dev/full` identity as in the handoff tests). Mutation: ≥ 20 named mutants (lock removal, skipped re-hash, swapped stop order, missing `fsync`, rollback past stage 11, health deadline) all killed |
| **U4** docs and runbook | `docs/operator/upgrade.md` procedure per class; `known-gaps.md`, `docs/supported-versions.md:27` rewritten after the lab drill | — | doc link check |
| **U5** class (iv) | `--host-stack` plan and apply around `sanctionHostStack`; `declared_fields`; the `iv-sanction` authorization | source + **lab** | Unit: undeclared field refuses with nothing written; drained check before write; re-observation. Lab: Firecracker pin change as class (ii) plus sanction; a kernel reboot drill only if the owner accepts a lab02 reboot window (Q8) |
| **U6** restart across helper change | §3.10 rule | source-only (PG) then **lab** | PG: restart admitted only with a completed matching authorization; every other generation field difference refused (whole-struct comparison kept); revoked policy refused. Lab: stopped machine restarts after the U3 drill with its disk marker intact |
| **U6′** restart across boot or stack | §3.10 | source + **lab** | as U6, plus reboot-registration interplay tests |
| **U7** class (iii) carry | carry intent, drain-verifier carry mode, transition admission predecessor | source + **lab** | needs a security review first (Q4); the M5 W-sequence shape for one carried machine |

### 5.2 Lab drill (U3, then U5 and U6) on lab02

Run on its own fresh installation after the M5 step-5 sequence has ended with its W6
teardown, never on the M5 proof installation. Lab02 is serialized
(`docs/runbooks/milestone-execution-order.md`), and the M5 runbook forbids other changes
during its windows. The parent capacity pre-check and lab-host drain apply as in M5 A.G and
A.P.

1. Build and sign releases R1 and R2 (R2 differs by a marker; both carry `compat.json`).
   Verify both with the independent bootstrap.
2. Fresh install of R1, Ready, with one machine created, stopped and kept, and one deleted.
3. Drain: `draining`, stop, `cordoned`, `upgrade.allowed`.
4. Register policy R2; run `node-upgrade-authorize` (class ii).
5. Run `upgrade-plan`, review, then `upgrade-apply --plan-sha256`. Expect `completed`, the
   ack, Ready on R2 within 10 minutes, and the CP row `completed`.
6. `upgrade-verify` passes. `service-apply --plan ORIGINAL` gives `ErrUpgradedInstallation`.
7. **Rollback drill.** A second authorization to R3, built with a deliberate stage-1 failure
   (helper exits at start). Expect `rolled_back`, R2 running again, generation equal except
   the cgroup inode, and the journal kept.
8. **Crash drill.** `kill -9` the apply at `swapped`, then `--recover`. Expect `rolled_back`.
9. **Refusal drill.** Run an authorization while a machine runs (refused at the CP) and a
   plan with a suspended checkpoint (refused `ErrUpgradeCheckpointDependency`). Nothing
   changes.
10. With U6: the kept stopped machine starts on R2 with its disk marker.
11. Teardown with an upgrade-aware teardown tool (§5.3). Parent comparison is equal.

Evidence follows the M5 rules: one send per payload, pinned payloads, no secrets, and
`private/` evidence never opened by reviewers.

### 5.3 Interaction with frozen REV_S3 material, and follow-ups

- `REV_S3` (`3cadf7d1`) is frozen and in use by the M5 W1″–W6 sequence. Nothing here ships
  in it or changes its behaviour: the slices land in a later release.
- U3 leaves the fresh `service-plan` and `service-apply` paths, the `Plan` type and the
  `service-install/` journal byte-identical. A test compares a fresh plan, intent and
  receipt with golden bytes taken at the base commit.
- REV_S3 supplied the original v1 plan and journal example with a v2
  preflight digest. The [rename decision](rename-shapebox.md) requires
  reinstall across names. Its pre-rename archive cannot serve as a
  Shapebox upgrade source.
- **Frozen files are not edited.** Proposed follow-ups instead:
  1. **r5 teardown or product uninstall** that understands `service-upgrade/` and multiple
     releases. Frozen r4 refuses them, which is correct.
  2. **An M5 runbook note** in a new dated file (not `m5-lab02-installed-transition.md`):
     the product upgrade does not replace the handoff tool for the M5 proof.
  3. **`internal/revs3frozen`** gets no change. A U2 test uses it to show that a REV_S3 CP's
     strict readers ignore the `service_upgrade` capability. Capabilities are stored raw;
     the test confirms it.
  4. **`docs/operator/upgrade.md`, `known-gaps.md` and `supported-versions.md`** change only
     after the U3 drill (U4), not in this design PR.

## 6. Open human questions

Items marked **[security design]** decide security properties. The others are operational.

1. **[security design] CP authorization required?**
   - Must every class (ii)–(iv) upgrade carry a CP-signed authorization (proposed)?
   - Or does an operator-supplied maintenance-plan file suffice for beta?
   - Is class (i) exempt (proposed: yes)?
   - The authorization is an interlock, not a boundary against node root.
   - The binding rules to confirm (§3.1) are:
     - a separate signing domain under the CP's online execution key. The alternative
       is a dedicated authorization key, which ties into key custody (Q7, D-04);
     - expiry ≤ 30 minutes, with a 5-minute clock-skew bound;
     - single use per node;
     - node and generation binding;
     - voiding on a maintenance-mode change, a placement or another generation;
     - a completion that arrives after voiding is recorded, not refused.
   - Is a re-check of the CP verdict at the moment of apply needed? It would mean an
     online node → CP call from root `shapebox` before stage 4, so an apply could not run
     without the CP. Proposed: no. The stage-5 local drain check is the binding guard.
2. **[security design] Automatic vs operator-confirmed rollback.**
   - Proposed: automatic only before node admission reopens (stages 8–10).
   - After that, operator-confirmed: a downgrade plan above the floor.
   - Alternative: also roll back automatically on a failed stage 2. This needs a per-release
     guarantee that the new agent wrote nothing the old agent refuses, which
     `docs/operator/upgrade.md` shows is often false.
   - The rollback floor and `helper_start_writes_state` are per-release declarations
     signed with the release key and enforced only on the node, by the tool (§3.2). Is a
     tool-side check enough? Or must the CP also refuse to authorize a downgrade below a
     floor it records from earlier completion reports?
3. **Whether a node upgrade may restart running machines.**
   - Proposed: never. The upgrade refuses while any machine runs, and the operator drains
     with typed stops.
   - Alternative: the CP half issues typed stops for the operator (`--stop-running`), still
     never the node tool.
   - Any restart of the helper ends running microVMs (§1.4.2), so "keep them running across
     a helper upgrade" is not available.
   - **3b. [security design] Stopped machines across a helper or boot change (U6, U6′).**
     May a retained stopped machine cold-boot from its disks under a new helper or after a
     reboot, given a completed authorization? Or must operators snapshot, publish and
     restore, or delete, before every such upgrade?
4. **[security design] Carrying suspended machines (class iii).**
   - Proposed: not in beta.
   - If wanted: a new typed upgrade predecessor (carry intent) for transition admission.
     It needs a review like G12, because it widens the reviewed `resume_retryable`-only
     contract.
5. **Supported skew window.**
   - Proposed: nodes at the CP's release N or N−1, never ahead.
   - Enforced by revoking older artifact policies, and by CP refusal of out-of-window
     authorizations.
   - Also: how long N−1 is allowed. This ties to support-window OPEN DECISIONS 1–3 in
     `docs/supported-versions.md`.
6. **Template and policy succession in mixed pools.** Keep insert-only templates, so
   operators register new templates per release (proposed for beta)? Or design a policy
   lineage that templates follow (changes placement authority; **[security design]**)?
7. **[security design] Signing-key custody dependency (REL-02, D-03, D-04).**
   - Upgrade verification is only as good as the pinned release key. Today only a disposable
     test key exists (REL-02). Until D-04 decides custody and distribution, no upgrade can
     be production-supported.
   - Proposed: U1–U3 may land and be drilled with test keys, but the operator procedure (U4)
     states this.
   - Release-key rotation (a new pinned key that the node must accept for a later upgrade)
     needs its own procedure. Is it in scope for beta?
   - D-03 (product name) changes install paths, so a rename release is a reinstall, not an
     upgrade. Confirm.
8. **Lab reboot window.** May U5's kernel drill reboot lab02? Every M5 window forbids it. The
   drill would need its own window after M5 W6.
9. **Old release retention.** How many old release directories, journals and backups to keep
   on a node (proposed: all, until an explicit prune command), and whether a prune needs a
   CP authorization too.

## 7. Addendum (2026-11-27): trust staging without a drain (OPS-05 K3, K4)

Status: **Proposed.** Design only, like the rest of this document. It amends §2.1, §3.6 and
§4.1 for two inputs that §2.1 keeps out of class (i): `node-ca.pem` and runtime trust
(`docs/design/node-service-upgrade.md:311-313`). OPS-05 slices K3 (node CA trust set) and K4
(in-place helper trust reload) depend on it (`docs/design/authority-key-rotation.md` §2.4,
§3.3, §7.1). Code citations in this section are against `codex/network-retention-integration`
at `52e1c54b` (after #757). The citations above §7 keep their own base.

Why now. K2a and K2b ([#700](https://github.com/Shapehost/shapebox/pull/700),
[#725](https://github.com/Shapehost/shapebox/pull/725)) built the CP half of a CA rotation.
`cutover` stays refused (`internal/enrollment/node_ca_rotation.go:67` at `c6fdae096`) because no node can
hold two CAs. The interim procedure ([#720](https://github.com/Shapehost/shapebox/pull/720),
`docs/runbooks/node-ca-replacement.md`) is the only path. It takes every node out of service
at the switch. With this amendment, a trust change on an installed node needs neither a drain
nor a new release.

### 7.1 What the code does today

| Fact | Evidence |
|---|---|
| The node agent reads both CA files once, when the client opens, with a 16 KiB bound, and never fetches a trust root | `internal/nodeclient/client.go:418-424`, `:563-565` |
| `identity.json` binds the SHA-256 of the exact `node-ca.pem` bytes. Any other bytes stop the agent with `node state trust mismatch` | `internal/nodeclient/client.go:361` at `52e1c54b`, `:376` at `52e1c54b`, `:391-392` at `52e1c54b` |
| Enrollment and rotation accept a returned `ca_pem` only if its first PEM block equals the first block of the pin. The leaf then verifies under a pool of **every** certificate in the file | `internal/nodeclient/client.go:714-717` at `52e1c54b`, `:728` at `52e1c54b`; `internal/nodeclient/rotation.go:109-113` at `52e1c54b`, `:122-126` at `52e1c54b` |
| Every start re-checks the installed leaf against the same pin, in `EnsureEnrolled`. Historical recovery does the same at open | `internal/nodeclient/client.go:1002-1022`; `internal/nodeclient/rotation.go:109-113` at `52e1c54b`; `internal/nodeclient/client.go:484` |
| Expired-certificate recovery requires the pinned CA to be currently valid, and the replacement's `ca_pem` to equal the whole file | `internal/nodeclient/certificate_recovery.go:80-81` at `52e1c54b`, `:199-200` at `52e1c54b` |
| The node unit receives `node-ca.pem` as a systemd credential. A changed file reaches the agent only through a node-unit restart | `internal/serviceinstall/units.go:27` |
| The helper loads runtime trust once, in `Serve`, and copies it by value into the runtime handler. The reboot-recovery policy copies `PublicKey` again | `internal/localhelper/server.go:94-95`, `:146`, `:153`, `:157`; `internal/localhelper/runtime.go:96` |
| `ServeHistoricalRecovery` loads its own copy once | `internal/localhelper/historical_recovery.go:51` |
| Runtime trust is decoded strictly: an unknown field, trailing bytes or an invalid key refuses | `internal/localhelper/runtime.go:104-121`; `:53-68` |
| The verifier is chosen by the grant's `key_id`; an unknown `key_id` falls back to the current key, which then refuses | `internal/localhelper/runtime.go:44-51` |
| The helper's main socket admits only the node agent's UID. The operator-recovery socket is owned by root, mode 0600, and admits only UID 0 | `internal/localhelper/server.go:447`; `internal/localhelper/operator_recovery.go:57`, `:61`, `:89` |
| The installer pins `node-ca.pem` and `runtime-trust.json` in the plan, writes them under the config root (root, mode 0600) and compares their hashes on replay. It reads runtime trust through its own strict mirror of the helper's type | `internal/serviceinstall/plan.go:66`, `:74-75`; `internal/serviceinstall/apply.go:419-420`, `:429-430`, `:522`; `internal/serviceinstall/replay.go:284-292`; `internal/serviceinstall/runtime_config.go:55-59`, `:68-87` |
| No upgrade class exists in code. `service-apply` refuses any existing installation path | `internal/serviceinstall/apply.go:181-185` |
| The ordinary CP heartbeat checks `host_generation_sha256`, `host_stack` and known node CA trust reports. It stores the capabilities as JSONB with a 16 KiB input bound. A malformed checked field refuses the whole heartbeat | `internal/enrollment/store.go:335`, `:343-349`, `:352-356`, `:362-366`, `:403` |
| The agent builds capabilities each heartbeat and posts them | `internal/nodeclient/client.go:888`, `:963` |

### 7.2 Two new no-drain classes

The plan still derives the class from `changes` (§3.3). A trust change is always its **own**
apply: a plan that changes a trust input together with any other input is refused
(`trust_change_not_alone`). That keeps each rollback rule below about one file.

| Class | Input | What restarts | Generation | Machines and checkpoints | Drain | CP authorization |
|---|---|---|---|---|---|---|
| (i-T) node trust set | `node-ca.pem` only | the node unit, once; helper kept (`helper_kept`, §2.1) | unchanged | survive | no | not required (as class (i), Q1) |
| (i-R) runtime trust reload | `runtime-trust.json` only | nothing; the helper reloads in place | unchanged | survive | no | not required |

Both keep the executable, so §2.1's reasoning for its one bounded rollback restart still
holds. Neither is a release change: neither consumes a `compat.json` target, moves a rollback
floor or writes a new release directory (§7.6).

Both run under the installer lock and use the upgrade journal of §3.4 with a reduced stage
set (§7.3, §7.4). They are the first users of that journal, so K3 and K4 need only the
journal, chain and class (i) half of U3, not class (ii). §7.8 calls that half **U3a**.

### 7.3 Class (i-T): which `node-ca.pem` changes are allowed

**Format 2.** The file becomes a small JSON document. It keeps the installed name
`node-ca.pem`, the plan's `node_ca` pin and the credential line
(`internal/serviceinstall/units.go:27`), so `Plan` and the units are unchanged (§3.3). The name
is historical.

```json
{"version": 2,
 "members": [{"role": "active", "certificate_pem": "-----BEGIN CERTIFICATE-----..."},
             {"role": "recovery_only", "certificate_pem": "..."}]}
```

- At most two members, within the existing 16 KiB bound. Roles are `active` and
  `recovery_only`. A member's identity is the SHA-256 of its SubjectPublicKeyInfo, as in K2b's
  retired list (`internal/enrollment/node_ca_rotation.go:95`). Two members with one key are
  refused.
- Each member is one `CERTIFICATE` block: a self-signed CA, `IsCA`, path length zero.
- The strict K3 reader decides by the first non-space byte. A bare PEM bundle is format 1 and
  means one `active` member. Format 1 with more than one block is refused by K3, because its
  roles are unknown.
- Why JSON and not PEM headers: a REV_S3 or pre-K3 agent ignores PEM headers and would
  treat a `recovery_only` member as a full root (`internal/nodeclient/rotation.go:122-126` at `52e1c54b`).
  A JSON document is not PEM, so such an agent fails closed at its first pin comparison
  (`internal/nodeclient/client.go:714-717` at `52e1c54b`; `internal/nodeclient/rotation.go:109-113` at `52e1c54b`).
  That holds because a JSON string cannot carry a raw newline, so no `-----BEGIN` line in the
  document ends a PEM header line and `pem.Decode` finds no block. The K3 writer emits the
  canonical compact form, and a K3 test pins `pem.Decode` returning nil on it (§7.8).

**Allowed steps.** Every step is one of these, checked against the installed set (from the
chain's newest record) and against the issuer of the installed leaf, read only from the
agent state:

| Step | Change | Phase (OPS-05 §2.2) |
|---|---|---|
| `stage` | add exactly one new `active` member, and drop any `recovery_only` member | R0 → R1 |
| `demote` | an `active` member that did not issue the installed leaf becomes `recovery_only` | R4 |
| `drop` | remove a `recovery_only` member, or (compromise, OPS-05 §5.2) a non-issuing `active` member | R4, §5.2 |
| `unstage` | restore byte for byte the set recorded before this node's latest `stage` | abandon at R1 |

**Invariants, for every step.**

- At least one `active` member, and the issuer of the installed leaf is an `active` member
  (`installed_issuer_required`). This keeps the start-time leaf check passing
  (`EnsureEnrolled`, `internal/nodeclient/client.go:1002-1022`).
- The tool reads only the `certificate_pem` of the agent state, never logs or journals it,
  and never reads the key. A compromised agent can lie in its own state, but the only
  effect is that its own node fails closed.
- **Preflight** (`trust_format_unsupported`): the installed release's `compat.json` lists
  format 2 in `node_ca_trust_formats` (§7.6). Otherwise the tool refuses before any side
  effect, instead of letting a pre-K3 agent fail at the restart and roll back.
- An added CA is currently valid and covers at least one leaf (`now + 1h` before `NotAfter`).
  Members kept from the installed set are not re-checked for validity: recovery has its own
  validity rule (`internal/nodeclient/certificate_recovery.go:85-86`).
- **Never** add two members in one step, add a member as `recovery_only`, promote a
  `recovery_only` member to `active`, or add a member whose SPKI an earlier `demote` or `drop` in the chain
  removed from `active` (`trust_member_reused`). A CA that left `active` that way can come
  back only by re-enrollment. A member removed by `unstage` may be staged again.
- **Never** remove or demote the installed leaf's issuer. A node with a C1 leaf that missed
  R2 gets `stage` (C2 beside C1), then expired-certificate recovery under C2, then a later
  `demote` or `drop` (OPS-05 §2.5).
- **A compromised issuing CA** is no exception. The way off it is the OPS-05 §5.2 sequence:
  `stage` the replacement, get a leaf under it (rotation, or recovery), then `drop` the old
  CA. A node that cannot get a leaf under the replacement is re-enrolled. No step lets a node
  drop the CA that its own leaf chains to, because the node would refuse its own identity at
  the next start. Until the drop, the node still trusts the old CA, but only for its own
  leaf, which the CP also checks by fingerprint (OPS-05 §1.6).

**Node-side validation and atomic replace.** `shapebox node trust-stage --plan P --plan-sha256 H`
runs as root. `trust-stage` has the plan-then-apply shape of §3.1, and the plan names the step.

| # | Stage record | Action |
|---|---|---|
| 1 | — | Under the lock, re-run the step check above and the chain check (§3.8) |
| 2 | `intent` | Record the from and to set digests and a backup of the old bytes (mode, owner) |
| 3 | `staged` | Write `node-ca.pem.upgrade-<digest>` exclusively, `fsync`, re-read and re-validate it |
| 4 | `rebind_intent` | Write `service-upgrade-pending.json` (§3.7) with a new field `node_ca_rebind: {from_sha256, to_sha256, from_set}`. `from_set` is the old file's bytes (public certificates only). The record has no `authorization_sha256`, because trust applies need none, so the U2 `service_upgrade` reader accepts its absence for (i-T). The running agent ignores the record, because the file on disk still has the bound hash |
| 5 | `swapped` | Rename over `node-ca.pem` and `fsync` the directory. Then `systemctl restart shapebox-node.service` once, checking the helper's `MainPID` and `InvocationID` before and after |
| 6 | `node_verified` | Health stage 2 (§3.5), which now also requires the agent's `node_ca_trust` report digest to equal `to_sha256` |
| 7 | `completed` | Receipt and pending record, as stage 14 |

**State binding.** OPS-05 §2.4 had `trust-stage` rewrite `node_ca_sha256` in `identity.json`.
That breaks §4.1, under which the tool never writes agent state beyond the two upgrade
files. Instead the **agent** rebinds. At open, if the file's hash differs from the bound one
(`internal/nodeclient/client.go:459-460`), the agent accepts it only if all of these hold:

- the pending record names exactly `from_sha256` (the bound hash) and `to_sha256` (the
  file's hash), and its `from_set` hashes to `from_sha256`. The agent cannot read the old
  file any more, so it takes the old set from the record;
- the new set passes the step check from `from_set`, except `trust_member_reused`, which
  needs the chain and only the tool checks;
- the installed leaf's issuer is `active` in the new set.

The agent then rewrites `identity.json` with the new hash atomically (write, `fsync`, rename,
`fsync` the directory) and continues. A crash before the rename leaves the old binding and
the same record, so the next open repeats the rebind. In every other case it refuses as
today, so drift, a hand edit without a matching record and a replayed old record still stop
it.

The record is **not** an authenticator. The agent's UID owns its state directory, so it can
write the record, and it can already write `identity.json` itself. Neither gives it trust:
`node-ca.pem` is root-owned, mode 0600 under the config root, and reaches the agent only as
a systemd credential (`internal/serviceinstall/apply.go:419-420`;
`internal/serviceinstall/units.go:27`). The rebind only decides whether the agent accepts a
file that root put there. It is an anti-drift check, the same role the hash binding has
today.

**Expired installed leaf (offline node, OPS-05 §2.5).** Such a node cannot pass the class (i)
30-minute validity rule (§2.1) or health stage 2, which needs an accepted heartbeat. Only a
`stage` is allowed on it, as `trust-stage --expired-identity`:

- Preflight: the installed leaf is expired (not merely short), the node unit is not active
  (the operator stopped it, as expired-certificate recovery requires,
  `docs/operator/nodes.md`, "Expired-certificate recovery"), and the step is `stage`. The
  validity rule is waived; every other check stays.
- Stages 1 to 4 as above. Stage 5 swaps the file and does **not** start the node unit.
- Stage 6 becomes `staged_offline`: the file and the pending record are in place and the
  journal is closed with that outcome. The receipt records `identity: "expired"`, and the
  chain accepts it as a link.
- The rebind then happens at the agent's next open, which is
  `node-agent certificate-recovery-prepare`: it goes through the same open and its trust pins
  (`internal/nodeclient/certificate_recovery.go:40-45`). Recovery under the staged CA follows,
  then the operator starts the node unit. Its first heartbeat reports `node_ca_trust`.
- No automatic rollback, because nothing was restarted. The way back is an `unstage` plan,
  allowed while the leaf is still the expired C1 one.

**Rollback.** §2.1's one automatic restore-and-restart applies, with one extra check. Before
the restore, the tool re-reads the installed leaf from the agent state. If that leaf's issuer
is not `active` in the **old** set, the agent has already rotated under the new CA. The tool
then stops at `rollback_refused_trust` and keeps the new set. That fails closed toward the
larger set, which still authenticates the node. Restoring a set also writes the reverse
`node_ca_rebind`. After `completed`, the way back is an `unstage` plan. An `unstage` after
cut-over makes the node refuse its next leaf (`issuer pin mismatch`), which fails closed.

**What changes in the agent (K3).** Pin comparison and root pool use the named `active`
member only, so the root pool is no longer every certificate in the file
(`internal/nodeclient/rotation.go:122-126` at `52e1c54b`; `internal/nodeclient/client.go:728` at `52e1c54b`). A
`recovery_only` member verifies only the agent's own expired predecessor
(`internal/nodeclient/certificate_recovery.go:80-86` at `52e1c54b`). Recovery accepts a replacement whose
`ca_pem` is one `active` member, not the whole file (`:199-200` at `52e1c54b`). The `nodeCA` byte slice appears on
22 lines of non-test `internal/nodeclient` files. K3 replaces them with one typed set.

### 7.4 Class (i-R): runtime trust reload (K4)

**Version 2 document.** It adds `version: 2` and `revoked_key_ids` (at most 64 hex
`key_id`s, append-only). K7's `successor_key_sha256` is not part of this amendment. A K4
helper reads version 1 (no `version` field) and version 2. A REV_S3 or pre-K4 helper refuses
version 2 at start, because its decoder is strict (`internal/localhelper/runtime.go:114`), and
so does the pre-K4 installer mirror (`internal/serviceinstall/runtime_config.go:55-59`). Both
fail closed and never silently forget the denylist.

**Allowed reload steps** (OPS-05 §3.3), checked by the **helper** against its in-memory trust,
not against the file:

| Step | Change |
|---|---|
| `stage` | add exactly one key as `public_key`, and demote the current key to retired |
| `retire` | remove retired keys only |
| `revoke` | add exactly one key as `public_key`. Move the current key and any named retired keys into `revoked_key_ids` |
| `unstage` | restore the document recorded before this node's latest `stage`, only if `revoked_key_ids` is unchanged since |

Invariants: the same `node_id`; `validRuntimeTrustKeys` (`internal/localhelper/runtime.go:53-68`);
no trusted key's `key_id` in `revoked_key_ids`; every earlier `revoked_key_ids` entry kept. The
current key is never removed except by `revoke`, which replaces it, or `unstage`, which
returns to the key it replaced. A first K4 `stage` on a version 1 document writes version 2
with an empty list. Anything else needs the class (ii) restart path.

**Root-only reload path.** The K4 helper opens a second root socket beside the
operator-recovery socket, built the same way: owned by root, mode 0600, and served only to
UID 0 (`internal/localhelper/operator_recovery.go:57`, `:61`, `:89`). It has three typed requests,
each decoded strictly:

- `trust-check {path, sha256, from_sha256}`: the helper reads the candidate through
  `trustedPath`, validates the step from its current trust, and answers. It changes nothing.
- `trust-commit {sha256, from_sha256}`: the helper re-reads the canonical path, requires its
  hash to equal `sha256` and its in-memory hash to equal `from_sha256`, re-validates the step,
  and swaps one immutable trust snapshot. If the in-memory hash **already** equals `sha256`
  and the canonical file hashes to `sha256`, it changes nothing and answers
  `already_committed`. That covers a commit whose answer was lost and a helper that restarted
  after `swapped` and loaded the new file. Any other in-memory hash refuses.
- `trust-status`: the current document's digest, version, `key_id`s and revoked ids.

The node agent's UID cannot reach this socket (`internal/localhelper/server.go:447`). A
tenant, a guest or a compromised agent can neither trigger a reload nor choose its bytes.
(K7's signed promotion is the one future exception, OPS-05 §5.1. It is not in this
amendment.)

**Snapshot rule.** Each request takes the trust snapshot once and uses it for every
verification, including retained-record re-verification (OPS-05 §3.4). A request that started
before a commit finishes under the old snapshot. Today the handler and the reboot-recovery
policy hold copies (`internal/localhelper/server.go:146`, `:153`, `:157`), and handlers read
`h.trust` on 142 lines in 45 non-test files. K4 moves all of them to the snapshot.
`ServeHistoricalRecovery` keeps its read at start (`internal/localhelper/historical_recovery.go:51`)
and gets the new trust by its own restart, because it runs only in recovery mode.

**Apply.** `shapebox node runtime-trust-stage|retire|revoke|unstage --plan P --plan-sha256 H`:

| # | Stage record | Action |
|---|---|---|
| 1 | — | Under the lock: the chain check, then `trust-check` on the candidate. A pre-K4 helper has no root trust socket, so this refuses before any side effect (`trust_format_unsupported`) |
| 2 | `intent` | Record the from and to digests. A backup of the old bytes is kept for audit only (below) |
| 3 | `staged` | Write `runtime-trust.json.upgrade-<digest>` exclusively, mode 0600 (`internal/serviceinstall/runtime_config.go:94`), `fsync`, `trust-check` it |
| 4 | `swapped` | Rename over `runtime-trust.json`, `fsync` the directory |
| 5 | `committed` | `trust-commit`; then `trust-status` must report the new digest, the same `MainPID`, `InvocationID` and generation |
| 6 | `completed` | Receipt |

**Recovery moves forward only.** After `swapped`, `--recover` re-issues `trust-commit`, and
accepts `committed` or `already_committed` alike. It then runs the stage 5 `trust-status`
check (digest, `MainPID`, `InvocationID`, generation; after a helper restart, the new
`MainPID` and `InvocationID` are recorded, not compared), and writes `committed` and
`completed`, so a trust change that took effect never leaves an incomplete journal. It never
restores the backup: after a `revoke`, the backup trusts the revoked key. Before `swapped`, it
discards the staged file. A helper that restarts between `swapped` and `committed` loads the
new file, which already passed `trust-check`. Divergence therefore always resolves to the file
on disk. A refused commit stops at `commit_refused` and leaves the file in place. A helper
restart then loads that file, so the operator must fix forward or `unstage`. The helper's
in-memory trust is unchanged until a commit succeeds.

**No automatic rollback** for (i-R). The commit is the atomic unit. The way back after a
`stage` is an `unstage` plan, never after a `revoke`.

### 7.5 Trust reports (K3, K4)

Both reports are heartbeat capabilities, next to `host_stack`
(`internal/nodeclient/client.go:943`). The CP parses them strictly, as it does `host_stack`
(`internal/enrollment/store.go:352-366`). A malformed report of a known `version` refuses
the heartbeat with `ErrInvalid`, and a missing report means "not staged". A report whose
`version` the CP does not know is stored and also counts as "not staged". Otherwise a later
agent that raises the report version would lose every heartbeat, and with it Ready, on a CP
that has not been upgraded yet. Because of that rule and because a REV_S3 CP stores the
reports unread, the K3 and K4 CP readers and agents can land in either order.

- `node_ca_trust: {version: 1, set_sha256, members: [{spki_sha256, cert_sha256, role}],
  installed_issuer_spki_sha256}`. It is built from the set the agent loaded at open, so it
  reflects what is in force, not what is on disk. K2b's `cutover` counts a node as ready when
  its latest report lists the staged CA's SPKI as `active`. Excluded nodes are named (OPS-05
  §2.6, Q7).
- `execution_trust: {version: 1, trust_sha256, key_ids, revoked_key_ids}`, read by the agent
  from a new read-only `trust-status` view on the helper's main socket. It is relayed by the
  agent, so it is not evidence after a compromise. OPS-05 §5.1 step 5 uses the root socket's
  `trust-status` instead.
- Both together stay far below the 16 KiB capability bound (`internal/enrollment/store.go:335`).
  A REV_S3 CP stores them unread.

### 7.6 Rollback, floors and the REL-05 security floor

- **Trust applies are not releases.** Their receipts name the unchanged executable. They
  carry no new `compat.json`, so they leave `node_rollback_floor` (§3.2) unchanged. They
  also leave the REL-05 security floor unchanged
  ([node floor](release-anti-rollback.md#summary), originally #745). While a trust apply's pending record
  lacks a valid terminal report, the REL-05 rule "check, do not raise" applies. It is harmless, because the
  epoch is the same.
- **A release downgrade must still read the trust files.** A class (ii) downgrade plan
  (§2.2) gains a third check after the data floor and the security floor. The target's
  `compat.json` must list the installed trust formats in two new fields:
  - `node_ca_trust_formats`, for example `[1, 2]`;
  - `runtime_trust_versions`, for example `[1, 2]`.

  REL-05 defines compat version 2 as version 1 plus `security_epoch` only, with canonical
  bytes (`docs/design/release-anti-rollback.md` §3.1). Neither is built. This amendment
  proposes that REL-05 A1 adds both fields to version 2, always present like
  `security_epoch`. If A1 lands first, the fields need compat version 3 instead. A
  version 1 record, or a release without one, means `[1]` for both. Otherwise the plan is refused with `trust_format_unreadable`
  before any side effect. A REL-05 security override does not bypass this check, because
  it is about correctness.
- **Making a node downgradable again.** The operator `unstage`s to format 1 where a step
  allows it: one `active` CA, and a runtime trust with no revoked ids. A node with
  `revoked_key_ids` cannot go below K4 at all. Dropping the denylist is not a step. That is
  fail-closed and intended: the denylist is monotonic, like the security floor, and no
  override moves it.
- **If the tool is bypassed** (node root swaps in a REV_S3 binary), the REV_S3 helper refuses
  the version 2 document and the REV_S3 agent refuses the format 2 set at start. The node fails
  closed. It never falls back to wider trust.
- **The chain.** Trust receipts are links in the §3.7 chain like any other. `upgrade-verify`
  checks the newest trust file against the newest trust receipt. Upgrade-aware teardown (§5.3)
  sees one journal format, not a separate trust journal.

### 7.7 Amendments to earlier sections

- **§2.1.** The list of inputs that are not class (i) loses `node-ca.pem` and runtime trust.
  They move to classes (i-T) and (i-R) under the rules of §7.3 and §7.4. A change outside
  those steps stays refused (no class). A hand-edited file keeps failing closed at agent open
  or helper start.
- **§3.6.** Automatic rollback for (i-T) gains the issuer re-check (§7.3). (i-R) has none,
  and its `--recover` moves forward only (§7.4).
- **§4.1.** The tool may write `node_ca_rebind` inside `service-upgrade-pending.json`. It still
  never writes `identity.json`. It never restores a runtime-trust backup.
- **§5.1.** U3 splits into U3a and U3 (§7.8).

### 7.8 Slices, tests and what remains human

- **U3a** (new, split from U3): the journal, the chain, `upgrade-plan`, `upgrade-apply`,
  `--recover`, `upgrade-verify`, `ErrUpgradedInstallation` (§3.8), health stage 2 with the
  agent's ack file, and class (i), with no class (ii), no Go KVM inventory and no drain. It
  needs U1, because class (i) preflight requires the installed release's `compat.json`
  (§2.1). K3 and K4 depend on U3a, not on all of U3. U3 keeps class (ii) and its lab drill.
  The §5.1 row for U3 is read with this split.
- **K3** adds format 2, the agent rebind, `trust-stage`, `node_ca_trust` and active-only roots.
  Tests: a format 2 set with a `recovery_only` member is refused by the format 1 reader, and
  `pem.Decode` finds no block in it; `trust_format_unsupported` on a pre-K3 installed release;
  a rebind with a `from_set` that does not hash to `from_sha256` refuses; a crash between the
  rebind's write and rename repeats it; `--expired-identity` refuses on a live leaf, on an
  active node unit and for any step but `stage`, and its rebind happens in
  `certificate-recovery-prepare`; each
  forbidden step refuses with its typed reason; rebind refuses a record whose `from_sha256`
  is not the bound hash; a crash at each stage record, then `--recover`; the rollback refusal
  after a rotation under the new CA; `helper_kept` across the restart.
- **K4** adds version 2, the root socket, the snapshot rule, `execution_trust` and the four
  steps. Tests: a request from the agent's UID on the root socket is refused; a reload keeps
  `MainPID`, `InvocationID` and generation; an in-flight request finishes under its snapshot;
  `--recover` after `swapped` commits and never restores, and completes on
  `already_committed` (lost answer; helper restart after `swapped`); an `unstage` after a `revoke`
  refuses; a version 1 decoder refuses version 2.
- **CP readers** (K2b, K4 CP half): a malformed known-version report refuses the heartbeat;
  an unknown version is stored and counts as not staged.
- **Downgrade check** (with REL-05 A5): `trust_format_unreadable` for a target without the
  compat version 2 fields.
- **HUMAN, unchanged by this amendment.**
  - OPS-05 **Q4**, how a new CA reaches nodes. This amendment covers only operator delivery
    by a root command on the node. A CP-delivered CA would be a new class with its own signed
    statement, and is not designed here. *Decided 2026-12-05: node-local operator command.*
  - OPS-05 **Q7**, laggards. It decides what K2b's `cutover` does with a node whose report
    lacks the staged CA. It changes nothing on the node. *Decided 2026-12-05: refuse, with
    named exclusions.* K3 and the cut-over are built without U3a: `trust-stage` writes its
    own rebind record (`node-ca-rebind.json`) instead of `node_ca_rebind` in the pending
    record, and no journal (`docs/design/authority-key-rotation.md`, status section).
  - INS-01 **Q1**, **[security design]**. Proposed: trust applies need no CP authorization,
    like class (i). The authorization is an interlock, not a boundary against node root, and
    the emergency `revoke` must not wait on a CP that may be compromised. The cost: a node
    root can change node trust with no CP record until the next heartbeat report. The
    owner decides.

### 7.9 U3a: nothing substantive is decision-free yet (2026-11-27)

Status: **finding, no code.** An attempt to implement the decision-free part of U3a (§7.8)
found that U3a has no input it can change without a human or design decision. The journal,
chain, `upgrade-verify`, `ErrUpgradedInstallation` and ack file are mechanisms for class (i).
Without a class (i) input that may change, nothing would ever write a journal, so the code
would be unused and would fix the journal format before its first real user (K3 or K4)
exists. U3a stays unimplemented. Here is why each class (i) input is blocked.

| Input | Why it cannot change today | Needs |
|---|---|---|
| `server-ca.pem` (§2.1) | The agent binds the SHA-256 of the server CA bytes in `identity.json`, as it binds the node CA (`server_ca_sha256`, set at first open, `internal/nodeclient/client.go:439`). At every open it refuses other bytes with `node state trust mismatch` (`internal/nodeclient/client.go:454-455`). `TestNodeStateBindsBothCAFileHashes` pins this for the case "server CA replaced" (`internal/nodeclient/ca_pin_test.go:59`, `:92`). §2.1 missed this, and §7.3 designs a rebind only for `node-ca.pem`. A class (i) apply would restart the agent into that refusal. The tool may not write `identity.json` (§4.1), so it would need an agent-side rebind like `node_ca_rebind`. The server CA is what authenticates the CP to the node (`docs/design/authority-key-rotation.md` §1.2), so changing it with no CP authorization is a **[security design]** choice | a server-CA rebind design (a §7.3 analogue), then INS-01 **Q1** |
| `publication-credentials.json` (§2.1) | The plan and receipts never hash credentials, and the installer promises "no in-place rotation" (`internal/serviceinstall/plan.go:497`). A journal could back the old file up only by copying the secret, and no design covers that | its own design |
| `node-ca.pem`, `runtime-trust.json` | Classes (i-T) and (i-R) are K3 and K4, not U3a (§7.8) | K3, K4; OPS-05 **Q4**, **Q7**; INS-01 **Q1** |
| any input, without a CP authorization | §2.1 and §7.2 propose that class (i) needs none. That is the open part of Q1, "Is class (i) exempt?" (§6) | INS-01 **Q1** |

A failed stage 2 also has no decided handling. §2.1 proposes one automatic
restore-and-restart, and Q2 decides rollback policy.

**What unblocks U3a.** Q1 answered for class (i) and trust applies, plus either (a) a
server-CA rebind design, reviewed, which makes `server-ca.pem` the first class (i) input,
or (b) K3 or K4 landing together with U3a's journal, so the first real user fixes the
journal format. Classes (ii)–(iv) stay in U3 and U5.

## 8. Current status and S08 handoff

U2 evidence includes the [internal issuer and restore tests](../reports/upgrade-storage-2026-12-13.md),
locked genesis at `c41d179b4`, terminal journal review at `f63a27602`
and offline proposal review through `33210d111`. The earlier portable CLI change
`08eb68f65` does not enable host qualification on another OS. The [operator guide](../operator/upgrade.md)
still requires fresh installation. The [M5 track](../decisions-brief.md#m5-track-status-refreshed-6-dec)
ended with teardown. Its specific same-boot transition does not qualify carrying
suspended machines through a general upgrade. INS-01 and CKP-09 remain open.

### Restore a witnessed swap on the recovery boot

The [supervised recovery command](../operator/upgrade.md#recover-a-witnessed-swap-after-reboot)
accepts a new rollback decision for the first interrupted class (ii)
swap on Linux amd64. The operator's independent intent commitment and
checkpoint bind the old boot. The decision also binds the new boot.
The CLI checks both signed releases, the original installation, the
seven-stage prefix ending in `swapped` and the live files before
appending `rollback_intent`. It never starts the candidate.

The [recovery observer](../../cmd/control-plane/upgrade_recovery.go)
runs beside the CLI under the same trusted supervisor. The children
authenticate the other process and executable on a private inherited
socket. The control plane reads the database in a new repeatable-read
transaction for each request. It checks the original grant and issuer
head, node certificate, cordon, absence of allocations and any accepted
qualification. A change of generation must void the grant for that reason.
The old grant cannot start a second upgrade. The CLI reserves the full
helper and node startup budgets before changing the journal.

The [writer](../../internal/serviceinstall/upgrade_reboot_receipt_linux.go)
checks the restored service invocations and the first new heartbeat
against the previous sequence and epoch. It requires the same accepted
qualification in later database snapshots before and after the durable
append. If the last check or output fails, a receipt may already exist.
Preserve the journal and require a separate readback. The command does
not admit the node, report a terminal event or retire a marker.

The operator still needs independent custody of the original evidence
and a trusted process supervisor. The command does not create the
checkpoint, recover another stage or handle an already started service.
See the [installed evidence](../reports/upgrade-installed-supervised-recovery-2027-01-02.md).

### Read back a rollback on the recovery boot

The [ordinary Linux CLI](../operator/upgrade.md#verify-an-installed-rollback-after-reboot)
can verify a single recovered class (ii) swap on amd64. It takes the
original installation plan and four independent digests. The checkpoint
binds the installed plan, the previous boot, the reserved owner and the
interrupted stage. The command recomputes the recovery decision against
the running boot and the operator's prior commitment. It checks the
historical authorization at the original intent time. That check grants
no permission to use the authorization again.

The verifier holds the existing owner and installation locks. It reads
the installation and upgrade journals, the restored files, backups and
both release executables. It checks disabled startup and verifies the
running processes, mount and restored generation against the receipt.
It requires two identical journal scans around the live checks. A
heartbeat can update the agent directory during observation. If only
that directory's metadata changes on the same device and inode, the
verifier can repeat the live checks once under the original locks and
deadline. Any journal change or a second unstable observation refuses
verification.

The [installed test](../reports/upgrade-installed-reboot-verification-2027-01-02.md)
also checked the accepted qualification independently at the control
plane. The local command does not query it. A platform administrator can
obtain the qualification digest through the [maintenance plan](../operator/upgrade.md#maintenance-plan).
Only the administrator read adds this projection. The locked assessment
used by the issuer and maintenance mutations stays unchanged. Within the
same repeatable-read snapshot, the projection binds the current node,
heartbeat, certificate, challenge and epoch, checks the qualification
receipt and verifies one corresponding audit row and its hash. This
check does not verify the entire audit chain. The service invocation
appears only if the latest heartbeat supplies it. Once a later heartbeat
omits it, the plan retains the current qualification without repeating
the old invocation. Rollback confirmation still requires the actual
restart heartbeat. A matching digest alone cannot prove recovery.
The [installed qualification test](../reports/upgrade-installed-recovery-qualification-2027-01-02.md)
compared the source and restored observations at epochs 1 and 2.

The general chain check in
§3.7, recovery of other interruptions and upgrade execution are still
outside this command.

### Startup during an interrupted swap

The installed class (ii) rehearsal only accepts plans with automatic
startup disabled. A service can still be started by another unit. The
[manager check](../../internal/serviceinstall/upgrade_startup_manager_linux.go)
requires both unit files to be disabled and both loaded units to be free
of unexpected dependencies, aliases, drop-ins and jobs. The node's
requirement on its own helper is expected.

The [disk check](../../internal/serviceinstall/upgrade_startup_disk_linux.go)
also inspects `/etc/systemd/system` before systemd has reloaded changes.
It refuses matching drop-ins and entries for either service in direct
`.wants`, `.requires` or `.upholds` directories. It holds the directories
and watches for changes across the manager query. Unreadable state,
lost watches and inventories above 1,024 entries or 64 dependency
directories refuse the attempt. The caller still needs exclusive
control over other writers, manual starts and other unit search paths.

The [installed test](../reports/upgrade-installed-abrupt-reset-2027-01-02.md)
refused a newly added startup link before reserving an attempt. In a
clean installation, after a witnessed `swapped` checkpoint and an
abrupt guest reset, neither service ran until rollback. The observer
matched the original disks, the 18 file records and the operator's
intent before approving recovery on the new boot. Installations with
enabled units and interruptions before the checkpoint remain outside
the tested path.

### U0–U5 transitions and evidence

U numbers identify delivery slices. The numbered stages in §3.4 are the durable
boundaries within U3. Each row describes what would allow the next step.

| Slice | From → to | Implemented and still required | Refusal or retry |
|---|---|---|---|
| U0 | Installed → constraints established | Source and unit tests pin the shared agent/helper executable, cgroup ownership and generation constraints. Real process and systemd observations remain. | Keep services unchanged if ownership or a compatible generation cannot be established. |
| U1 | Candidate → authenticated target | Format 4 signs `share/shapebox/compat.json` through the manifest. The strict v1/v2 reader, builder and epoch checks exist. The [CI fixture](../ci.md#linux-amd64-archive-test) exercises a tracked test declaration. The [offline verifier rehearsal](../reports/ins01-upgrade-candidate-2026-12-29.md) covers a signed test target and an incompatible Android candidate. Require the actual candidate declaration and [installed startup observations](upgrade-interruption-review.md#helper-startup-observations) before qualification. | Absence can pass standalone verification but cannot qualify a target. Correct the input and repeat read-only verification. |
| U2 | Cordoned, drained node → authorized attempt | The [internal class (ii) issuer](upgrade-issuer-storage.md) verifies a signed release, maintenance, policy and schema, signs and audits one durable grant, and supports replay, invalidation and bounded expiry. The [opt-in TLS handler](upgrade-issuer-storage.md#administrator-transport-for-class-ii) binds an administrator session to a separately reviewed proposal. Independent witness provisioning, single-writer deployment, broader refusal auditing, completion and CP floor recording remain open. | Matching retries require a current head and return the original bytes. Changed inputs conflict. A completion after voiding must preserve both records. |
| U3 | Authorized attempt → reviewed plan → intent → closed admission → verified helper → reopen intent → verified node → receipt | Offline checks cover class (ii) proposal authority, release compatibility and replay against both witnessed histories. S08 owns the plan builder, chain verification, locked apply, post-stop drain, exclusive ownership checks, ack and recovery. | Before intent repeat validation. Once intent exists use recovery only. See the outcomes below. |
| U4 | Rehearsed candidate → supported procedure | No accepted procedure. Require reviewed interruption and rollback evidence, actual release-key custody and a candidate-specific installed rehearsal before publishing support. | Keep the current operator warning. Keep old releases until explicit prune. |
| U5 | Declared stack change → verified baseline | The existing [stack guard and sanction](../runbooks/host-stack-upgrades.md) remain separate. Class (iv) authorization, declared-field comparison, re-observation and reboot rehearsal remain. | Refuse undeclared drift or any checkpoint dependency. A reboot needs its own owner-approved window. |

The [owner's December decisions](../decisions-brief.md#upgrade-and-release) exempt
class (i) from CP authorization. The agent-side server CA rebind and publication
credential changes still need their own designs. Node CA staging already uses its
own rebind record (§7.8). Classes (ii)–(iv) require CP authorization with no
online apply recheck. **Class (iii) is excluded in beta.** Never automatically
restart a running machine. Retain stopped disks. Until U6, require explicit
acknowledgement of refused restart. U6 may later admit an authorized cold boot
on the same boot after completion. Cross-boot restart still needs separate
review. Templates remain insert-only. The helper unit already renders
`OOMPolicy=continue`.

### Signed inputs and pre-intent check

[The internal consumer](../../internal/serviceinstall/upgrade_plan_authority.go)
checks a helper-only class (ii) change. It has no side effects or CLI caller.
Its inputs separate the following authorities.

1. The offline release key authenticates the archive. S08 must supply the
   paired manifest and compatibility record from `release.VerifyWithCompat`
   using a separately pinned key, version, OS and architecture. Never decode
   these from plan claims. The consumer rehashes the canonical manifest,
   binds the compatibility bytes and executable entry, and requires preflight
   digest v2. The release key stays separate from every CP key.
2. The online execution key signs the canonical JSON of
   `upgradeAuthorizationPayload` prefixed by `linux_node_service_upgrade/v1`
   and one NUL byte. The envelope is compact Go JSON in declared field order,
   with no newline and an unpadded base64url Ed25519 signature. Only the active
   installed runtime trust key can authorize a new attempt. Require a valid
   runtime-enabled source plan matching the reviewed source digest and hash
   the exact trust bytes against that plan's pin. The SHA-256 of
   the complete canonical envelope identifies single use. An execution grant
   cannot substitute for it.
3. The CP signs the unique authorization ID, key ID, class, enrolled node,
   source generation, target release manifest digest, unrevoked pool policy
   ID and exact runtime artifacts, cordoned maintenance verdict, stopped count,
   CP schema, release N and its actual predecessor, issue time and expiry.
   The issuer verifies pool membership, policy status, release order and
   maintenance in one transaction. The offline check can only establish what
   the CP signed. Require positive lifetime at most 30 minutes, issue time
   at most five minutes ahead of the node clock and current time strictly
   before expiry. Require at least 30 minutes of node certificate life.
   Both N and N−1 must meet the signed schema minimum. Do not infer the
   previous release by version arithmetic.
4. The operator reviews the complete §3.3 plan including source receipt,
   generation, target plan, exact changes, signed input digests and explicit
   acknowledgements. S08 must recompute the full digest against an independently
   supplied `--plan-sha256`, derive class from actual changes and allow only
   the self-pin change to preflight. Pass that plan's projection as
   `upgradePlanBinding`. The CP signature covers its authorization. It does
   not sign local paths, file diffs or operator choices.

Call `validateUpgradePlanAuthority(binding, rawEnvelope, evidence, now)` at
planning and under the installer lock before intent. Populate
`upgradePlanEvidence` independently from the verified installed chain, active
runtime trust, enrolled identity, valid certificate, current installer
observation and live helper generation. The host, DATA, boot and generation
must agree. Supply each consumed envelope digest and its signed authorization ID,
including rolled-back attempts. A nil map, an interrupted journal or a different receipt head
requires recovery. S08 must refuse missing, forked or unreadable records
before constructing evidence. A successful return only passes this one check.
Live process identity and cgroup enforcement, file ownership, drain,
exclusive runtime ownership, credential and trust-format compatibility
still need their own checks. The current v2
compatibility record adds only the epoch. The trust fields proposed in §7.6
are absent.

For rollback, refuse equal SemVer precedence including build-metadata ties.
An older target needs explicit acknowledgement. Supply the highest data
floor of **all helpers that ran**, including failed attempts. Independently
supply the effective [security floor](release-anti-rollback.md) from the
node file and completed chain. Reject an unknown floor. Neither a downgrade
acknowledgement nor the target's own declared floor can lower either check.
The [K7 decision](../decisions-brief.md#keys-and-custody) allows a separate
typed, recorded host-local security override. This slice implements no
override, changes no floor and leaves fleet reporting unchanged.

For installations with a resource policy, the [offline host check](../../internal/serviceinstall/upgrade_plan_authority.go)
requires the observed `MemTotal` to equal the installed plan's recorded
total and [validates the memory budget](../../internal/serviceinstall/memory.go)
against it, even without a resource envelope. The [locked review](../../internal/serviceinstall/upgrade_issuer_next_linux.go)
checks the fresh host observation as well as the earlier proposal evidence.
These checks use supplied observations and cannot establish that the node
and helper processes are running under the intended cgroup limits.

The pre-intent check requires the helper cgroup device and inode. With
a resource envelope, the observed generation must also match the policy,
host memory, capacity and qualification reserve. The
[envelope probe](../../internal/hostruntime/resource_envelope_linux.go)
needs the running node process. Always repeat it after startup before
admission reopens.

### Resource continuity with the node stopped

The [private Linux diagnostic](../../internal/serviceinstall/upgrade_continuity_linux.go)
checks class (ii) installations with a verified pre-intent resource envelope.
It returns no generation, qualification or authority to proceed. It derives
the phase from the authenticated journal prefix and checks grant and
certificate deadlines through the second observation.

| Last record | Required helper |
|---|---|
| `admission_closed` before stage 5 | Original PID, process start time, executable digest and delegated cgroup device and inode |
| `helper_started` before stage 10 | Later process start and exact target digest. The delegated cgroup can survive or be recreated on the same cgroup filesystem. |

Both observations require the original boot and host memory total, the
expected unit files without drop-ins, a running helper and an inactive,
dead node with zero main PID. The node's configured memory and swap limits
must still match. If systemd removes the node cgroup, require an empty
`ControlGroup` and direct evidence that the directory is absent under the
same `system.slice`. A remaining node cgroup must have its expected path,
effective limits, empty process list and no populated or frozen subtree.
The reader compares the cgroup identities across reads and checks the
original memory and swap controls on the ancestors and helper hierarchy.
The supervisor must contain only the observed helper PID. The persistent
and smoke branches must be unpopulated and thawed.

A process list covers only direct members. Each observation therefore
enumerates the helper directory and requires exactly the three named child
groups. Those groups and the remaining node directory must be leaves.
The check uses pinned directories, rejects links and limits each listing
to 256 entries, including controller files. Other units can share
`system.slice`. A pending freezer request can precede the frozen event,
so every checked group below the hierarchy root must show both
`cgroup.freeze=0` and `frozen 0` in `cgroup.events`.

On 16 December, twelve added fixture cases per stage passed incorrectly
before these checks. They covered foreign descendants, an alias, excess
entries, freezer state and a branch added between observations. After the
change, all 86 continuity cases passed in three runs of the 81 Linux ARM64
upgrade tests without skips.

Four more cases per stage cover a replaced supervisor directory with
identical files and PID, a backward clock step, a certificate falling
below the 30-minute margin while the grant remains valid, and ambiguous
process start times. Stage 5 refuses a later start with the original PID.
Stage 10 refuses a new PID with the original start tick. All 94 cases
passed three times on Linux ARM64 with all container capabilities
dropped. The clock and certificate tests use simulated time.

The [Linux fixtures](../../internal/serviceinstall/upgrade_continuity_linux_test.go)
exercise the comparison with signed test plans, temporary directories
and synthetic process and unit observations. The live filesystem guard
rejects these directories. An installed observer must still independently
pin the helper process and executable, authenticate the journal and
maintain the installer lock. Two reads cannot exclude changes between
samples. The frozen task inventory, drain, helper health check and
installed interruption drill remain mandatory. Stages 5 and 10 stay
blocked for apply.

### Recovery outcomes required of S08

| Last trustworthy evidence | Permitted outcome |
|---|---|
| No intent or pending state | Revalidate without writes. An unused, unexpired authorization can be checked again against the same source. |
| Intent through node stop | Consume the authorization permanently. Reconcile staging and service state under lock. Keep the staged release. Never start a second apply. |
| Node stopped, helper still running | Repeat the drain and frozen task inventory and recheck freshness and generation against this exact intent. A refusal leaves the helper unchanged. Restore only the proven original node service once when safe. |
| Helper stop through stage 10 | Prove absence of concurrent owners and verify every file against the two recorded forms. Recover the old release only with intact backups, a rollback-safe helper and no reopening evidence. Verify both services, then record `rolled_back`. A failed rollback stops at `rollback_failed`. |
| Reopen intent or pending marker in any form, even empty or torn | Assume admission may have reopened. No automatic rollback or further start. Verify and retain for operator review. Failed stage 2 yields `node_unverified`. A downgrade requires a new plan and authorization after reconciliation. |
| Verified completed chain | Verify the receipt and health without reapplying. Report completion, including any CP voiding. Qualification and Ready remain distinct. |
| Ambiguous ownership, missing proof, unknown bytes or unsafe helper writes | Stop, retain evidence and require explicit recovery. Never uninstall, prune, adopt, resume a checkpoint or infer fencing from a CP row. |

The [fixture tests](../../internal/serviceinstall/upgrade_plan_authority_test.go)
exercise authority, host, floor and replay refusals using disposable keys.
They simulate previously verified release outputs and journal observations.
Final sign-off, the production issuer and journal verifier, crash injection at
every durable boundary, and installed rehearsals remain outstanding.

### Control-plane evidence for U2

The [PostgreSQL tests](../reports/upgrade-storage-2026-12-13.md#results)
cover migrations 0099 and 0100, two concurrent requests with one audit
event, signed history and replay after archive loss. Exiting full cordon,
a placement or a changed or omitted generation invalidates affected open
grants in the triggering transaction. The expiry worker records up to 64
overdue grants per pass. The [measured partial index](../reports/upgrade-expiry-plan-2026-12-13.md)
reduced candidate scan buffer hits from 2,762 to two in a sparse fixture.
Voiding and expiry cannot recall an envelope already delivered.

The [locked maintenance test](../../internal/machines/upgrade_maintenance_integration_test.go)
compares three cordoned nodes in separate PostgreSQL fixtures. One stopped
machine contributes one retained disk to the acknowledgement count and
passes the maintenance prerequisite. Adding a suspended RAM checkpoint
blocks that prerequisite even with compute released. It still blocks after
a heartbeat reports a different generation and the checkpoint becomes
stranded. Both refusals preserve the disk and checkpoint reservations.
The test supplies the current generation in each request and checks the
heartbeat and certificate separately. It signs no upgrade grant.

The [offline initial installation check](../../internal/serviceinstall/upgrade_genesis.go)
requires independent node, receipt, execution key and initial head pins,
an explicit empty issuer history and a locked empty journal scan verified
against both witnesses. Its result cannot register an installation or
authorize an upgrade. No live witness or administrator endpoint is enabled.

### Offline issuer and replay checks for S08

The [issuer fixture](../../internal/serviceinstall/upgrade_plan_issuer_test.go)
uses a disposable execution key and synthetic maintenance, policy and release
evidence for one administrator. It models loss of a response after commit.
The same request key and inputs return the original bytes even after expiry.
The node still rejects expired bytes. Changed inputs or lost administrator
access refuse the retry. Tests distinguish the artifact policy digest from
the release manifest digest and exercise both signature domains with the
same key. The in-memory request table is specific to this fixture.
The [typed signer](../../internal/executiongrant/upgrade.go) and durable
issuer above use the same authorization format.

For a new class (ii) attempt, the [replay check](../../internal/serviceinstall/upgrade_plan_replay.go)
derives `upgradePlanEvidence.Consumed` from independently verified records.
Supply the fresh installation receipt digest, an exhaustive ordered scan
and the expected current head verified separately from that scan. An empty
scan is valid only when explicitly established and the installation receipt
is still the head. Every attempt must link to the previous receipt.
The reviewed plan, intent and receipt must agree on the parent, plan and
authorization digests. The directory must name that plan. Both completion
and verified rollback advance the receipt chain and consume the authorization.
The scanner checks the unique ID from each verified CP payload as well as
the envelope digest. Reissuing an ID with a different signature or changed
timestamp cannot create a second valid historical attempt. The returned
map binds each envelope digest to its verified ID. The next plan check
rejects either form of reuse before intent and requires recovery for
malformed entries or duplicate IDs. The [issuer history](upgrade-issuer.md) separately
checks committed grants, including grants absent from the node journal.
A failed check returns `ErrRecoveryRequired` and no partial set.

The [replay tests](../../internal/serviceinstall/upgrade_plan_replay_test.go)
truncate synthetic evidence at every stage from intent through completion.
Only a verified rollback through stage 10 with proven absence of reopen
evidence, or a full completed sequence, can close an attempt. An unresolved
pending marker blocks another attempt regardless of the recorded outcome.

### Linux journal scan for offline fixtures

The [read-only Linux reader](../../internal/serviceinstall/upgrade_plan_journal_linux.go)
requires a caller-pinned DATA descriptor under the installer lock. Supply
independently verified SHA-256 digests of the fresh intent, fresh completion
and current installation head. A required verifier receives the exact bytes
of each attempt and must authenticate the records and return their ordered
projection. The verifier must derive the reviewed plan digest using the plan
format's canonical encoding. The reader compares that digest with the
directory suffix and hashes the exact receipt bytes. The [tests](../../internal/serviceinstall/upgrade_plan_journal_linux_test.go)
include a table of exact fixture bytes to isolate filesystem checks. The
private verifier below exercises the same reader with canonical records.

The fixture layout uses §3.4 directory names, `plan.json`, one
`<stage>.json` per recorded stage and `receipt.json`. This layout and the
limits of 1,024 attempts and 16 MiB per scan apply only to these fixtures.
The reader opens entries relative to their parent descriptors with
`openat2`, refusing symlinks and mount crossings. It checks ownership,
modes, file types and single links for records. It derives sequence, plan
directory digest, receipt hash and reopen marker presence from disk.
Any pending entry in `service-agent` at the §3.7 name requires recovery.
Missing or extra stages, interrupted verification and changes in the
second scan of bytes and file identities yield no consumed set.
The scans cannot exclude concurrent writers, detect all transient changes
or establish that DATA still names the installed directory.

### Authenticated offline records and independent head

The [offline verifier](../../internal/serviceinstall/upgrade_plan_records.go)
takes a signed installation snapshot supplied separately from DATA. The
caller pins the enrolled node and an independent Ed25519 witness public
key. The current source check below authenticates the SHA-256 of the
**latest complete signed envelope** from trusted inventory. A signature alone would permit replay of an old head together
with a truncated directory. Version 1 signs the node ID, fresh intent and
completion hashes and current receipt hash in the snapshot, prefixed with
`linux_node_service_upgrade_snapshot/v1` and one NUL. Signatures use
unpadded base64url. Key custody, durable inventory and publication of
fresh pins remain outside this fixture.

Each private record must match compact Go JSON in declared field order
byte for byte, with no trailing newline and a 16 KiB limit. The v1 plan
contains the class (ii) binding and CP authorization. The directory pins
the hash of the whole plan. The intent hashes the plan and each subsequent
stage hashes the previous stage. Each repeats the parent receipt, plan
and authorization hashes. The receipt repeats that binding and records
the ordered stage names, final stage hash and outcome. The next plan
links to the exact receipt bytes. Authentication requires checking the
entire chain through the independently signed head, including the case
where fresh installation is still current.

For each parent receipt, supply separate historical evidence and intent
time to recheck authorization, release compatibility and generation at
that attempt. The [record tests](../../internal/serviceinstall/upgrade_plan_records_test.go)
use disposable keys and synthetic observations. Linux tests interrupt
the journal after each stage, check both settled outcomes and remove a
completed tail. Older records omit the optional `completion` member and retain their
original digest. They remain valid for replay and exact retries of stored
outcomes. A first settlement requires the
[extended receipt](upgrade-report.md#completion-receipt-checks).
Stage names and hashes cannot establish that a service stopped or a file
was installed.

### Challenged current inventory for offline verification

The [current source](../../internal/serviceinstall/upgrade_plan_source.go)
asks the pinned witness for the enrolled node's current installation
snapshot and ordered proof records. The request supplies only the node ID
and a fresh 32-byte random challenge. The witness chooses the contents
independently of DATA. The private v2 proof represents consumed grants as
a digest-to-ID map. Earlier digest-only replies cannot establish the IDs.
This revision leaves the CP authorization and installation snapshot
formats unchanged. The witness signs the following bytes with Ed25519.

1. The ASCII domain `linux_node_service_upgrade_current/v2` and one NUL.
2. The raw challenge.
3. The lowercase hex SHA-256 of the concatenated lowercase hex SHA-256
   digests of the exact signed snapshot envelope followed by each proof
   in attempt order.

The source requires an explicit list, including for a fresh installation.
Offline bounds are 1,024 proofs, 128 KiB per proof and 16 MiB total for
proofs. Each proof is a compact canonical JSON `upgradeHistoricalProof`.
The reader retains its own copy of the proof list, checks the snapshot
signature and node, matches each parent receipt, rechecks authority at
the witnessed intent time and compares the witnessed consumed set with
all preceding verified attempts. A host observation must fall between the
installation plan creation and the intent under review. After a completed
or rolled-back attempt, the next observation must also be at least as
recent as the prior intent. The same lower bound applies to the next
proposal, with the final local clock reading as its upper bound. Equal
timestamps are permitted. These ordering checks cannot establish the
actual time of settlement or replace a fresh locked host inspection.

The portable verifier hashes each verified
receipt and checks the final digest against the signed head independently
of the directory scanner. With no attempts the head must equal the original
installation receipt digest. A second independent challenge after
the scan must return the same digest. Failed fetch, changed inventory,
missing or surplus evidence and invalid signatures return
`ErrRecoveryRequired` without a partial result.

[Portable tests](../../internal/serviceinstall/upgrade_plan_source_test.go)
use a disposable witness and synthetic history. They exercise cached replies,
buffer reuse, source loss, changed head, reordered proofs and both settled
outcomes. The Linux reader uses this same check around its two scans.
The challenges establish that the witness answered twice. They cannot
detect a witness serving stale storage, transient changes between reads
or a change after the last answer. A durable, rollback-resistant inventory,
an authenticated source of historical host observations, independent
release key custody, witness key custody and coordination with the installation lock remain
open. There is no production witness transport or signing service.

### Independent historical release verification

For each historical attempt the caller supplies an archive catalog outside
DATA and the witness response. Index it by SHA-256 of the canonical target
manifest, including its final newline. Each entry supplies the manifest,
detached signature and compressed archive paths plus the independently
pinned Ed25519 publisher key for that release. The reader copies the catalog
and keys before its first challenge.

After checking the control-plane authorization and its manifest digest, the
[reader](../../internal/serviceinstall/upgrade_plan_source.go) runs
`release.VerifyWithCompat` against those files for Linux amd64 and the
witnessed security floor. Both the verified manifest and compatibility
record must match the historical proof exactly, including on rollback.
Missing archives, a different signed release at the same version, corrupt
bytes, wrong keys and cancellation yield `ErrRecoveryRequired` and no
consumed set. An empty upgrade history needs no target archive.

The [fixture](../../internal/serviceinstall/upgrade_plan_archive_test.go)
builds a format-4 release with a disposable publisher key, synthetic agent
bytes and an SPDX document. Verification neither extracts nor runs the
payload. The caller still owns archive retention and publisher trust,
including historical key rotation.

The original runtime trust document identifies the active and retired
control-plane keys. The reader rejects any of those public keys as the
inventory witness. It also rejects any witness or control-plane key as the
publisher of the initial archive or a historical target, including a target
that rolled back. A publisher can sign multiple releases. The [signing role
tests](../../internal/serviceinstall/upgrade_plan_archive_test.go) use valid
signatures for each overlap. Distinct public keys cannot establish separate
custody or reveal retired keys omitted from the original trust document.

### Initial installation provenance

Even with zero upgrade attempts, the [offline reader](../../internal/serviceinstall/upgrade_plan_install.go)
requires independent copies of the original service plan, completion receipt,
node configuration, helper preflight configuration, runtime trust document,
release version and exact manifest digest. Retain
these outside DATA and the witness response. The release catalog must also
contain the initial signed archive and its independently pinned publisher key.

Before scanning, the reader validates the original `WritePlan` encoding,
derives the exact install intent and checks its digest and the completion
digest against the signed snapshot. It validates the canonical completion
against the plan, including the agent, generated files, smoke profile,
runtime trust and retirement policy. The trust document must match the node.
The reader compares the source node ID, CA paths, managed publication
settings and automatic qualification reserve with the installation.
Preview requires both lifecycle and runtime reconciliation. The original
installer checks the smoke profile contents. Offline verification checks
the recorded profile digest. It verifies both source pins and reproduces
the installer rewrites of `node.json` and `preflight.json` before accepting
the recorded file hashes. It does not open the historical paths or read
ticket bytes.
Each installed file and the state and mount directories must have a distinct
nonzero device and inode pair. Filesystem stamps must be complete when present.
Directory records cannot carry content hashes. The Linux scanner separately
matches both journal records to the snapshot.

The signed Linux amd64 release must match the installer observation
by agent hash and size. Every target requires a compatibility record with
preflight digest version 2. A present source record must also declare v2.
The first historical proof must name that plan, release, agent and runtime
trust. Its data and security floors must be at least the signed rollback
floor and security epoch.

Only the independently pinned initial Shapebox format 4 archive may
omit the record. In that case the reader uses the installed version as
a conservative data floor and the [specified epoch](release-anti-rollback.md)
of zero. Higher witnessed floors still apply. The
[source policy check](../../internal/serviceinstall/upgrade_plan_source.go)
reconstructs the expected v2 digest from the receipt-verified installed
preflight and the host evidence. It projects the verified source agent
onto its installed self path for that comparison only. The authorized
generation must carry the resulting digest. The same check applies after
rollback until a completed upgrade installs a target with its own record.
Archive omission says nothing about the startup acknowledgement protocol.

Replay carries the highest applicable
floors across rollback. Once `swapped` is recorded, the target helper may
have run before `helper_started` could be recorded, so its data floor applies
even if startup failed.

Each later proof must match the expected full installation plan. Rollback
preserves the plan. On completion the reader advances the release, replaces
the agent hash and size from the signed archive, regenerates derived units
and actions, and validates the resulting plan. It also retains the first
proof’s preflight policy digest and runtime artifact hashes, updating only
the helper hash on completion. This binary-only projection keeps source
paths and configuration fixed. Changes such as rewriting a retirement
policy bound to the old agent require separate support.

The [tests](../../internal/serviceinstall/upgrade_plan_install_test.go)
use disposable keys, synthetic receipts and separately signed initial and
target releases. They reject inconsistent inputs even with a freshly signed
snapshot and internally valid upgrade authorization. Independent retention
and authentication of the original review remain caller obligations. These
checks cannot establish actual installation, validate past host observations
or verify formats 1–3 with the current release reader.

### Offline review before intent

The [private catalog](../../internal/serviceinstall/upgrade_release_catalog.go)
requires a separately pinned SHA-256 digest of the canonical index and
protected roots for publisher keys and archives. It authenticates every
entry before returning a source. The [constructor](../../internal/serviceinstall/upgrade_plan_projection.go)
checks the independently selected release, signed grant, observed installation
and explicit stop and downgrade acknowledgements. It produces the original
private journal bytes and a separate canonical §3.3 document (maximum 128 KiB).
The latter includes the complete target plan, both verified release metadata
digests, compatibility, the authorization summary and per-path changes.
The release has an empty source hash because its destination must be absent.
The changed units include the forwarding unit when configured. The original
network configuration remains bound to the initial installation (§3.8).

For a new class (ii) review of a release that declares
`helper_start_writes_state: true`, the operator must separately acknowledge
`no_automatic_rollback`. The constructor checks the declaration against the
signed archive. It binds the acknowledgement to the private journal as
`AcknowledgeNoAutomaticRollback` and includes it in the outer review digest.
A non-writing release rejects this acknowledgement. Omitting the field on
older journals preserves their exact bytes and permits historical diagnosis.

The [locked review tests](../../internal/serviceinstall/upgrade_catalog_review_linux_test.go)
check both independently retained digests. Removing the operator document
cannot convert a state writer into a journal-only review. The issuer and
journal readers check the pinned node, trust, canonical records, grant,
reported consumption and release declaration before contacting witnesses.
The signed history and final time checks must still pass. Historical
diagnosis uses the recorded intent time (§3.6). The installed
release must still meet the current data floor and the candidate's rollback
floor. The target must still meet the data and security floors. This review
does not authorize an installed launch, a rollback, or a retry. The
[launch check](../../internal/serviceinstall/upgrade_launch_scope_linux.go)
continues to reject state writers.

The [source history](../../internal/serviceinstall/upgrade_plan_source.go)
retains the signed helper startup declaration from the initial release.
Only a verified completion replaces it. A rollback or a rejected transition
preserves the prior declaration. Missing compatibility metadata cannot
establish that a helper starts without writing state.

A separate [intent-only comparison](../../internal/serviceinstall/upgrade_writer_intent_approval_linux.go)
checks two declared state writers and a drained class (ii) upgrade. The
owner must identify the exact source, target, sealed document, signed
manifest, journal, live observation, trust, prior and current issuer heads
and deadline. The comparison rebuilds the sealed document and checks the
grant against both the review time and the protected comparison time.
It requires an owner lifetime through cleanup. A matching sample grants
no service control and cannot publish an intent, add a rollback source
or substitute for an independent owner. The [fixture](../../internal/serviceinstall/upgrade_writer_intent_approval_linux_test.go)
uses signed archives and modeled custody.

The private [owner witness](../../internal/serviceinstall/upgrade_writer_intent_witness_linux.go)
checks a separately provisioned approval before and after a read-only
inspection. The first challenge uses a fresh nonce. The closing response
binds that nonce and a second fresh one in order. The owner chooses its
retained commitment independently. Neither request supplies a digest
for the owner to sign. Both answers must cover the exact approved
commitment under a key distinct from the inventory, issuer, publisher
and current or retired execution keys.

The owner lifetime must cover the forward deadline and cleanup grace.
Inspection has a separate limit of 30 seconds or the earlier caller or
forward deadline. Loss of ownership cancels the inspection. A failed
closing response invalidates any intermediate match. The caller must
still recheck local files and custody after the last callback.
[Tests](../../internal/serviceinstall/upgrade_writer_intent_witness_linux_test.go)
use in-memory responders. There is no provisioned owner service or
production launch path for this comparison.


The [locked comparison](../../internal/serviceinstall/upgrade_writer_intent_review_linux.go)
takes the provisioned owner lock before DATA and requires the original
empty attempt file throughout. It rechecks owner custody and observer
trust on both sides of the challenges and of the running-service probe.
Under both locks it authenticates the issuer head, inventory, signed
source and target, and reconstructs the journal and sealed operator
document. After the closing response it checks the exact approval and
compares the release files, installed executable, absent target, complete
journal and directory identities again.

This path only reports whether that comparison succeeded. Its
[tests](../../internal/serviceinstall/upgrade_writer_intent_review_linux_test.go)
cover lock contention, changed public pins, different owner and issuer
answers, and replacement of files during the final response. The
comparison cannot reserve an attempt, obtain a write continuation, stage
the target or make a state-writing release eligible for automatic rollback.

A separate [reservation](../../internal/serviceinstall/upgrade_writer_intent_permit_linux.go)
also requires an explicit signature from the provisioned owner. It binds
the approved commitment, maximum stage `intent` and the identities of
the original directory, lock and empty attempt slot. Neither challenge
response is a valid reservation signature. The reviewer takes the owner
lease and DATA in that order. Both live challenges, the signed history,
the running-service check and all local comparisons must succeed before
the supervisor writes the slot and syncs it and its parent. The reviewer
checks the installation again while still holding DATA.

The admission digest for this scope uses a distinct domain. Existing
launch tickets are unchanged. The reservation cannot enter the normal
child exchange or accept a terminal receipt. Its only persistent change
is the occupied attempt file. Releasing the lock leaves the file occupied,
including after a lost reply. The
[reservation tests](../../internal/serviceinstall/upgrade_writer_intent_permit_linux_test.go)
use real locks, signed test releases and modeled services. The private
reservation has no public caller. Writing the journal, staging a release,
changing services and clearing the slot each require further controls.

A [reserved process check](../../internal/serviceinstall/upgrade_writer_intent_transport_linux.go)
can compare the two independently supplied observations once. The parent
must still hold the original lease. Both endpoints check the owner's
signature, release pins, installed state and the observed source. The
reply binds the probe to this admission and child. The parent checks
again after reaping the child. Even a failed comparison spends the
attempt. There is no stage channel or permission to write an intent.

A [separate Linux test](../../internal/serviceinstall/upgrade_writer_journal_peer_fixture_linux_test.go)
models a second owner decision for the initial plan, backups and one
intent. It binds the occupied slot, distinct custody directory and
the client and server pins for separate publication and recovery
channels. It cannot authorize staging or a second write.
The [occupied owner reader](../../internal/serviceinstall/upgrade_owner_readback_linux.go)
limits a writer reservation to the first intent with an absent target.
A later record, a present target, rollback or completion requires another
authority. See the [isolated journal rehearsal](upgrade-interruption-review.md#writing-one-intent-in-an-isolated-fixture).

Only the installed preflight's agent self pin changes. Replay starts from the
original completion's installed preflight digest and verifies the exact old
bytes on every attempt. Completion advances that digest and rollback preserves
it. The input file stays pinned to its original bytes. Witnessed replay and
proposal review reject destinations retained from the initial installation
or any recorded staging, including a rolled-back attempt (§3.6), even for an
acknowledged downgrade.

The [Linux destination check](../../internal/serviceinstall/upgrade_destination_linux.go)
also covers a crash before the staging record became durable. The caller
independently pins and protects the installation’s `/opt` directory. Under
the DATA lock, the proposal reviewer opens both root-owned release parents
without crossing mounts or following links. It requires the target agent
digest entry to be absent before and after the callbacks and compares parent
identities and metadata. Even an empty directory or dangling symlink requires
recovery. The same walk requires the installed rollback agent under its
own digest directory. Before the first challenge and after the callbacks,
the reviewer hashes the root-owned, single-link, mode 0555 executable and
compares its size with the installed plan. It reopens the path after each
hash and compares directory and file identities and metadata. Replacing
the executable with identical bytes still requires recovery. Other
retained versions may coexist. This read-only check reserves no path.
Live staging still needs exclusive creation under lock.

The [combined verifier](../../internal/serviceinstall/upgrade_projected_review.go)
requires independent approval of both the private journal SHA-256 and the
outer `plan_sha256`. Compute the outer digest with only its own field empty.
The verifier regenerates the sealed document at its recorded creation time
and compares every byte, then requires a fresh clock and witnessed review.
Journal-only callers reject an attached operator document. Constructing a
projection provides no approval.

The [proposal verifier](../../internal/serviceinstall/upgrade_issuer_witness.go)
requires a separate SHA-256 pin for the canonical plan. It challenges the
issuer before and after the journal review. The verified chain must include
both every consumed grant and the unused proposal's exact authorization
digest and ID. Later unused issuances are allowed. A mismatch, a repeated
ID, a wall-clock rollback or a missed deadline yields no checkpoint.
The [review clock](../../internal/serviceinstall/upgrade_review_clock.go)
retains elapsed time across samples, including time spent waiting for
the clock itself. A clock that stalls after a forward jump cannot extend
a grant. At completion the grant must still be valid and the certificate
must have at least 30 minutes remaining. Host observations use the
original supplied timestamps. [Interrupted reviews](upgrade-interruption-review.md)
evaluate the recorded intent time and cannot return a current checkpoint.
The issuer chain records issuance only. It cannot establish delivery or
rule out a subsequent invalidation.

The [journal proposal check](../../internal/serviceinstall/upgrade_plan_journal_linux.go)
copies the witness and release keys before sampling the clock. It
rechecks the DATA lock before contacting the witness. Elapsed time
includes both replies, the final clock sample and the closing journal
scan, even when the supplied wall clock stalls.

The [locked responder fixture](../../internal/serviceinstall/upgrade_current_responder_linux_test.go)
uses two distinct challenges during one journal read. Each response
requires a stable replay on both sides of signing. The caller also
compares file identities across the entire read. Replacing the completion
file with identical bytes between challenges must fail even if each
response is valid in isolation. The test uses local witness keys and
disposable journals. It cannot establish independent witness custody.

The [Linux rehearsal](../../internal/serviceinstall/upgrade_issuer_next_linux.go)
locks a separately selected DATA directory and matches its identity to
the supplied observation. It compares all journal bytes and file stamps
across the callbacks, refuses every pending marker and counts elapsed
time through the last scan against grant and certificate validity. The
lock is released on return. No grant is consumed and no intent is written.
A separate probe must observe the host and running helper under lock
between both challenge pairs. The [integration test](../../internal/serviceinstall/upgrade_catalog_review_linux_test.go)
compares synthetic observations after a rollback and rejects changed
archives, approval, issuance or journal evidence. It does not implement a
production probe or inspect every installed file.

At `ca254b73f19a10c2a12bd60c6f37fa4962a3d094`, nine focused tests passed
without skips in an isolated Linux ARM64 container with disposable storage.
The selection covered locked catalog and issuer review, historical transitions,
the class (ii) diff, preflight projection and receipt continuity, proposal
construction and separate review, and the fleet preflight profile. Both
`internal/release` and `internal/serviceinstall` passed native race tests
and vet on macOS ARM64. These tests use synthetic keys and observations.

The [interruption classifier](upgrade-interruption-review.md) identifies
which evidence to inspect for an exact unfinished prefix. It grants no
permission to resume or roll back.

S08 still needs authenticated access to the internal issuer, independent
witness retention and completion reporting tied to the installed node.
The production path must verify the full records and actual installed
files under lock and reconcile pending state. The projections cannot
prove scan completeness, recovery safety or exclusive runtime ownership.
Drain, compatibility, rollback and installed interruption evidence remain
prerequisites for execution. No upgrade command or live recovery path is enabled.

### Stopped and running checks on 26 December

For installations with a resource envelope, Stage 1 must verify the
stopped-node stack separately. Compare the helper observation with the
authorized stack projected without the live envelope. Bracket the probe
and journal write with resource continuity checks on the same helper
invocation and delegated cgroup. Never publish this projection as a
generation or use it for admission. Hold the running node until the full
generation, including the live envelope, matches the expected release.
Require this on both forward and restored starts. Keep installations
without the required hold and observation support ineligible.

The [operator coordinator](upgrade-report.md#operator-coordination-on-26-december)
obtains independent heartbeat proof. A successful stack probe alone
cannot authorize release or recovery.
