# Teardown of a node that ran workloads: the workspace inventory request (design)

Status: **Decided 2026-12-11: option C**, accepted by the coordinator; D stays the planned end
state as slice T5, and A is not pursued. Option C is implemented in the same PR
([#1044](https://github.com/Shapehost/shapebox/pull/1044)), register
[CKP-120](../security/findings-register.md#ckp-120). It adds no migration, wire format or
authority.

Base: `codex/network-retention-integration` at `b861c7654`. §1–§4 describe the code before the
change; their planner citations are permalinks to that commit. The other citations are against
the change.

Finding: product finding [P4](../reports/r8-fresh-install-drill-2026-12-11.md#p4-an-enrolled-node-that-ever-ran-a-machine-cannot-be-torn-down-or-reinstalled) of the second R8 fresh-install drill
(#1043). Also read
[failed-installation-teardown.md](failed-installation-teardown.md) (CKP-02, the T1–T8 slices),
[node teardown plan](../operator/node-teardown-plan.md),
[the reboot inventory diagnostic](../reboot-inventory-diagnostic.md) and
[CKP-119](../security/findings-register.md#ckp-119) (#1037, the never-enrolled lane).

## 1. Problem

On an enrolled node that ran a machine, `shapebox node teardown-plan` answers
`planned_not_applicable`. The object it cannot attribute is the runtime workspace
`/var/lib/shapebox/workspace`, with reason `inventory_request_required`. The drill node had
created, stopped and deleted one machine with the typed commands. Its workspace held
`fleet/<owner>/persistent-deletions` and an accepted qualification lane. `teardown-apply --check`
then refuses `plan_not_applicable`. A fresh `service-plan` + `service-apply` on the same host is
refused with `split service installation requires explicit recovery`.

So the product cannot tear down or reinstall a real node: a node that qualified, or one that
ever ran a machine. The operator is left with two choices: clean by hand, which the docs forbid,
or rebuild the host.

## 2. What the code does today

### 2.1 Workspace attribution (CKP-02 T2)

`classifyWorkspace` ([`workspace_linux.go:28` at `b861c7654`](https://github.com/Shapehost/shapebox/blob/b861c7654edc7ee9510a7c7b9276f255ca0486a9/internal/nodeteardown/workspace_linux.go#L28)) runs in this order:

1. It reads the pinned smoke profile and refuses a workspace that overlaps an installation root.
2. It runs the installer's drain verifier (`Environment.Drain`). That is the same
   `drainedWorkspace` walk `service-apply` runs before it installs over a workspace
   (`internal/serviceinstall/apply.go:197`). A runtime, route, checkpoint, network claim or
   restart that is not proven terminal refuses with `runtime_not_drained`,
   `checkpoint_dependency` or `drain_unverified`.
3. `workspaceFamilies` walks the tree read-only. It refuses every name that the reboot inventory
   reader's name table does not accept (`RecoveryInventoryPathVerdict`), and every symlink,
   special file and mount. It returns the owner directories under `fleet/`.
4. **No owners:** the root children may only be `runtime-base-profile.json`, `fleet` and
   `persistent-network`. A `qualification` lane is also accepted, but only for `never_enrolled`
   and only in its empty first-start shape (#1037). Any other child is
   `inventory_request_required` ([`workspace_linux.go:103` at `b861c7654`](https://github.com/Shapehost/shapebox/blob/b861c7654edc7ee9510a7c7b9276f255ca0486a9/internal/nodeteardown/workspace_linux.go#L103)).
   **This branch never reads `--inventory-request`.** So an enrolled node that qualified but
   never ran a machine (a `qualification` or `qualification-provenance` child, no owner) stays
   unapplicable even when the operator supplies a request. The reason name promises a fix that
   does not exist, and the comment on `initialQualificationLane`
   ([`workspace_linux.go:173` at `b861c7654`](https://github.com/Shapehost/shapebox/blob/b861c7654edc7ee9510a7c7b9276f255ca0486a9/internal/nodeteardown/workspace_linux.go#L173): "its lane still needs an inventory
   request") does not match the code.
5. **Owners:** the planner needs an operator-supplied `--inventory-request` and its SHA-256. It
   runs the full reader (`InspectRecoveryInventory`) on that request. Without one it refuses the
   whole workspace ([`workspace_linux.go:110` at `b861c7654`](https://github.com/Shapehost/shapebox/blob/b861c7654edc7ee9510a7c7b9276f255ca0486a9/internal/nodeteardown/workspace_linux.go#L110)). That is the drill's result.

So P4 has two branches. **P4a** (no owners, enrolled, qualified): nothing makes the plan
applicable, not even a request. **P4b** (owners): only a hand-built request does. No product
command builds a `RecoveryInventoryRequest`: only `cmd/shapebox/teardown.go` and
`cmd/reboot-inventory-inspect` read one.
6. In every accepted case the disposition is **`retain`**
   ([`workspace_linux.go:144` at `b861c7654`](https://github.com/Shapehost/shapebox/blob/b861c7654edc7ee9510a7c7b9276f255ca0486a9/internal/nodeteardown/workspace_linux.go#L144)). Teardown never moves, archives or deletes
   any byte in the workspace. Apply archives only the install objects: units, binaries,
   configuration, `service-install`, `service-agent`.

### 2.2 What the inventory request is, who vouches for it, and why it is operator-supplied

`RecoveryInventoryRequest` (`internal/hostruntime/reboot_inventory.go:254`) has two halves.

- **Node-observed:** `Root`, a no-follow descriptor chain from an allowed parent down to the
  workspace, and `FleetProfile` and `FleetLimits`, the pinned helper profile and capacity. The
  node can produce these itself.
- **Control-plane claims:** `NodeID`, `Owners` (one `{owner_operation_id, project_id,
  machine_id}` per machine), and `OldGeneration`, the `host_generation` of the exact accepted
  qualification receipt. Version 2 adds `GenerationWorkspaceRole: "qualification_lane"`.
  Version 3 adds `OldGenerations` and `UndeliveredTransitions`.

Nobody signs it. The only binding is the operator's digest pin: the file is root-owned `0600`,
the planner reads it strictly, and its SHA-256 is bound into the plan. It was made
operator-supplied because the reader was built for a different job. It is the read-only
diagnostic of a **retained root after a reboot** (`reboot-inventory-inspect`). There, a
controller builds the request by hand from read-only CP queries and from evidence it pinned
separately ([diagnostic](../reboot-inventory-diagnostic.md), "Trusted input extraction"). The
page warns that a successful graph "is not proof that the request inputs were authenticated".
It also says no unsigned input "should ever be reused as a retirement grant". T2 reused the
reader as the typed accounting of every workspace file. No product command builds the request,
and the R8 runbook forbids writing one by hand.

### 2.3 A request builder would not fix P4

Even a correct request built by the product would be refused on most real nodes:

- **One generation only.** The reader binds owner records to one `OldGeneration`. For example,
  a prepared runtime's `BootID` must equal `q.OldGeneration.BootID`
  (`internal/hostruntime/reboot_inventory_linux.go:597`). A node that ran machines in one boot
  and renewed its qualification in another needs a multi-generation (version 3) request. Every
  entry point refuses version 3 with `reboot_registration_v3_unsupported`
  (`internal/hostruntime/reboot_v3.go:30`), and the teardown planner keeps that refusal
  (`TestPlanRefusesVersion3InventoryRequestTyped`). Lifting it waits on the reboot contract's
  human security review (decisions brief top 8; CKP-10 Q6, "no old-boot recovery until the
  reboot contract review"). The drill node ran its machine before the step 8 reboot and was
  planned after it.
- **Owner classes.** Families the reader still refuses stay refused, for example cold recovery
  history and deleted owners beside checkpoint history (`deletedOwnerFamilies`,
  `internal/hostruntime/reboot_inventory_deletions_linux.go:47`). Each is a refusal, never an
  attribution.
- **The reader proves less than it seems here.** A request accepted for teardown authorizes
  nothing. Its only effect is to label a workspace `retain` that teardown leaves in place
  anyway.

### 2.4 What already protects tenant data and the CP

- **Drain verifier, local.** No running runtime or VMM state is left. No unresolved or
  suspended checkpoint is left: every checkpoint history must be verified collected or cleaned.
  Every `persistent-disks/<op>` has a `stopped` record with `CleanupVerified`
  (`internal/serviceinstall/forwarding_runtime_linux.go:471`). Every network claim is released,
  and `qualification/runs` and `persistent-restarts` are empty.
- **Interlock, CP side.** The node is cordoned. The reviewed decision record attests
  `typed_teardown_completed` or `loss_accepted`. It is accepted only with `use: lab_drill`
  until the production slice (`internal/nodeteardown/decision.go:75`, Q4/U3). T5's signed
  readiness statement will replace it later.
- **No CP authority from a receipt.** CKP-104 option B (decided 2026-12-05): the CP releases no
  hold on the strength of a node-root claim. A teardown receipt is reported, never trusted.
- **Retention.** Q1/U3: data is kept, and purge (T6) comes only under a retention period.

One gap is relevant. The drain verifier accepts a **stopped, not deleted** persistent machine:
its disk is retained with a cleanup-verified `stopped` record. The CP still lists that machine
on this node. Today only the decision record's attestation covers it, and the reader route does
not cover it either, because a CP owner claim for a live stopped machine passes the reader.

## 3. Options

### A. A product request builder (CP export plus node capture)

`shapebox user node-inventory-claims --node ID` would run the diagnostic's read-only queries as
an administrator: machines, incarnations, accepted qualifications, checkpoints. It would print
`NodeID`, `Owners`, `OldGeneration` and the role. `shapebox node teardown-inventory-request
--claims FILE --output NEWFILE` would add `Root`, `FleetProfile` and `FleetLimits` on the node,
write the request `0600` and print its SHA-256. The plan pins that digest, as today.

- Trust: unchanged. The request is unsigned and operator-pinned. The CP export is a read of data
  an administrator can already see.
- Does not fix P4 for multi-boot nodes (§2.3) until the version 3 gate is lifted. That is an
  owner and security-review decision.
- Cost: a new CP admin route with its authorization matrix, two commands, and a node-side
  descriptor capture. Every reader refusal stays.

### B. The planner fetches the claims over the node's enrolled CP connection

As in A, but the planner calls the CP with the node's mTLS identity.

- Adds a **new node-identity read endpoint** (a new authority surface). It needs the node agent's
  key while the agent is stopped. A compromised node is root on itself anyway, so this gains no
  integrity over A. It has the same multi-boot limit as A.
- Rejected.

### C. Drain-verified, retained-in-place attribution (recommended)

When the drain verifier passes and every name is in the reader's table, the planner attributes
the workspace without a request on **both** branches: P4a (no owners, an enrolled node's
`qualification` and `qualification-provenance` children) and P4b (owners under `fleet/`). It
then also checks the decision record's attestation locally:

1. Steps 1–3 of §2.1 run unchanged: drain verifier, name table walk, no symlink, special file or
   mount.
2. With `workload_teardown: typed_teardown_completed`, every owner under `fleet/` must be a
   **completed delete**. That is the reader's deleted-owner closure: one byte-equal
   `persistent-deletions` intent and receipt, no `persistent-disks` entry, and only
   `deletedOwnerFamilies` beside it. An owner that is only stopped (§2.4 gap) refuses with a
   new reason, `owner_not_deleted`. With `loss_accepted`, any drain-verified owner is accepted
   and the plan lists it as retained with that reason.
3. The lane `qualification/` of an enrolled node is accepted when the drain verifier passed
   (its `runs/` is empty) and it holds only `operations/` and `runs/` (the reader's lane rule).
   Its identity is bound into the plan, as for the never-enrolled lane. A root
   `qualification-provenance/`, which a renewing node writes, is accepted on the same terms,
   because its name is in the reader's table and it is retained.
4. The workspace object's evidence says
   `drain_verified_retained: owners N (deleted N, loss_accepted M), lane present`. The receipt
   carries the same text. **T6 rule, stated now:** a purge must never delete a workspace byte
   on this attribution. Deletion needs a reader graph or a CP statement (T5) for exactly those
   owners.
5. `--inventory-request` keeps working unchanged on P4b, as the stronger form. On P4a there are
   no owners to claim, so the request was never meaningful there. The no-owner branch keeps its
   other refusals, but a child outside the reader's table is renamed from
   `inventory_request_required` to the reader's own reason. The reason then no longer points at
   an input that cannot help. The `initialQualificationLane` comment is corrected to match.

Security properties:

| Threat | A (request) | C (drain-verified, retained) |
|---|---|---|
| Compromised node lies about its workspace | No protection: node root shapes the disk and runs the reader | Same. Harmless, because no CP authority comes from the receipt (CKP-104 B) |
| Stale CP view (a machine still placed) | The claims mirror the stale view; a live stopped machine passes | Cordon plus decision record, as today; rule 2 adds a local check that each owner was deleted |
| Tenant data lost | Nothing in the workspace is moved or deleted | Same. Nothing is moved or deleted; purge is T6 under Q1 |
| Torn-down node keeps serving | Units stopped; apply re-derives the plan | Same |
| Wrongly attributed workspace reused by a reinstall | Installer drain check | Same |

C adds no authority, no signed format and no CP input. It changes no disposition: the
workspace was `retain` before and stays `retain`. It **does** change two reviewed rules: T2's
"owners need the reader" (design §3.2 row R) and CKP-119's "an enrolled lane still needs an
inventory request". That is why it is a decision (§7).

Options A and D alone leave **P4a** open. A has no owners to put in a request, and the no-owner
branch would also have to start reading it. D would need the same lane rule as C. So any option
must change the no-owner branch. C is the smallest change that does.

### D. T5 first: a CP-signed decommission statement

Build T5 (`node-decommission-status`, design §3.6 b). It is a signed, short-lived statement
that the node is cordoned and has no non-terminal machine, checkpoint, snapshot or publication,
and no unreleased hold. It would also list the node's deleted machine owners, and the planner
would require `fleet/` to match that list.

- The strongest form, and the planned end state. It also removes the `lab_drill`-only limit
  for production.
- Cost: a new signed statement kind under an existing CP key, a new API, and its authorization
  matrix. Part e (the report table) needs a new migration. It is the T5 slice, and C's local
  rules carry over unchanged.

## 4. Reinstall: the "explicit recovery" refusal

`service-apply` refuses because `DATA/service-install` already exists (`Apply` enters `replay`,
`internal/serviceinstall/apply.go:151`). Its intent records another plan's digest, so `replay`
returns `ErrRecoveryRequired` (`internal/serviceinstall/replay.go:86`,
`internal/serviceinstall/plan.go:32`). Nothing new is needed. The product's recovery is the
teardown: apply archives `service-install`, `service-agent` and every install path. A fresh
`service-plan` + `service-apply` then passes `existingInstallationPaths`, and its
`upgradePreflight` re-runs the drain verifier on the retained workspace. The new install
enrolls with a new ticket and a new node identity. The retained `fleet/` history of deleted
owners stays inert. **Exercised for completed deletes only:** the
[P4 confirmation run](../reports/r8-p4-confirmation-2026-12-11.md) (runbook step 10) tore
down a real node with one completed-delete owner. It then reinstalled the node over the
retained workspace with a new ticket, and the new node qualified to `Ready`. A reinstall over a
`loss_accepted` workspace, whose stopped owner keeps its route, stop record and disks, is
**not covered**: the drain verifier accepts the cleanup-verified stopped owner, but how the new
node, its helper and the control plane treat that retained machine is untested. Until a drill
row covers it, decommission such a node instead of reinstalling it in place.

## 5. Recommendation

Take **C now** and **D later as T5**. C makes the drill's case (cordon, delete machines, stop
units, plan, apply, verify, reinstall) reachable with the decision record. It also checks the
record's `typed_teardown_completed` claim on disk for every owner, which no request does today.
D later replaces the operator's attestation with a CP observation, without changing C's local
rules. Do not build A: it adds two commands and a CP route and still refuses every multi-boot
node until the version 3 gate is lifted.

## 6. Runbook step 10 under C

1. Delete the machines (step 7), cordon the node, then stop `shapebox-node` and
   `shapebox-helper`. All as today.
2. Run `teardown-plan` without a decision (`plan-0`). Write the decision record
   (`use: lab_drill`, `workload_teardown: typed_teardown_completed`). Plan again with
   `--decision`.
3. Expected: `planned`, `applicable: true`, `unattributed: 0`. The workspace is `R` with
   evidence `drain_verified_retained: owners 1 (deleted 1, loss_accepted 0), lane present`,
   and `retained` lists it under Q1. A node with a stopped machine refuses `owner_not_deleted`
   on that owner's path.
4. Run `teardown-apply --check`, then `teardown-apply --plan … --plan-sha256 … --confirm
   HOSTNAME`, then `teardown-verify`. The receipt says `cp_unverified`. The workspace is
   unchanged, and its listing matches the one before the plan.
5. New row: run `service-plan` + `service-apply` with a new ticket. Expect the install to
   succeed over the retained workspace, the helper to start, and a qualification to be
   accepted.

Tests for C (labci, root where marked): a planner matrix with an owner that is deleted, stopped
or unfinished, crossed with `typed_teardown_completed` and `loss_accepted`; an enrolled lane
that is accepted, has non-empty `runs`, holds an unknown child, or is a symlink; a lane changed
between plan and apply (`plan_changed`, root); apply over an owner workspace whose tree is
byte-identical after apply (root); an enrolled, qualified node with no owner (P4a) reaching
`planned`; and the request path still preferred when supplied. Named
mutants: skip rule 2; accept a stopped owner under `typed_teardown_completed`; drop the lane
identity binding.

## 7. Decision (2026-12-11)

The coordinator accepted C for both branches (P4a and P4b), with these requirements, all
implemented: attribute without a request only when the drain verifier passes and every name
is in the reader's table, failing closed on any other name, symlink, special file, foreign
owner or mode, or unreadable entry; under `typed_teardown_completed` every owner must be a
completed delete (`owner_not_deleted` otherwise), with the local evidence stated
(`completedDelete`) and a stale or forged record only able to cause retention; the T6 rule
in code (`PurgeMayRemove`, `Plan.checkRetention`); the no-owner branch fixed so an enrolled
node's lane and provenance use the same rule; the request path kept. The reviewed rules
changed: [T2 rule R](failed-installation-teardown.md) and
[CKP-119](../security/findings-register.md#ckp-119)'s "an enrolled lane needs a request".

The options as they were put:

| Option | What it changes | Recommendation |
|---|---|---|
| **C** drain-verified retained attribution, with the deleted-owner check, on both branches (P4a, P4b) | T2 rule R and CKP-119's enrolled-lane rule; no deletion, no authority, no migration | **Yes, now** |
| **D** T5 CP-signed decommission statement first | New signed statement and API; migration for the report table | Later, as T5 |
| **A** product request builder | New CP admin route and two commands; trust unchanged | No: still refuses multi-boot nodes |

As built, one detail differs from §3 C rule 3: the request is read whenever the workspace has
owners or a root child only the reader's content checks attribute (for example
`snapshot-exports/`), so `inventory_request_required` is now only ever reported where a request
would be read. The tree digest (§3 C rule 4) covers every entry's path, type, mode, owner, size,
inode and change times.
