# Historical-to-current checkpoint execution integration

> **Status (updated 2026-11-20): the slice statement below is historical.** The
> source now registers the transition admission route
> (`POST /v1/projects/{project}/machines/{machine}/checkpoint-transition-resume`,
> `internal/httpapi/checkpoint_transition_recovery_request.go`), the node-side
> `/v1/nodes/checkpoints/transition-*` authorization routes
> (`internal/httpapi/checkpoints.go`) and the explicit
> `node-agent checkpoint-transition-resume` launch command, plus the recovery,
> disposal, cleanup and cancellation routes. Read
> [checkpoint-transition-launch.md](checkpoint-transition-launch.md) as the
> current description. None of this is installed transition evidence; that is
> M5 execution-order step 5
> ([runbook](runbooks/m5-lab02-installed-transition.md)).

This is an in-progress source integration. No transition admission API, helper
launch endpoint, or node dispatch is enabled by this branch. The isolated retained
legacy checkpoint is not qualified by these source tests.

## Implemented source contracts and consumers

- Distinct transition resume command and machine command v7 preserve the original
  manifest and complete v2 retired-attempt history, the exact target assignment,
  approved policy interval, and full source/current environment evidence.
- Migration 0051 preserves migration 0050's checksum. Admission uses the existing
  immutable resume-attempt allocation for a full additional target copy, with
  separate transition metadata and terminal history. The private transaction
  checks accepted preparation, fresh policy and artifact authorization, current
  qualification, runtime profile, capacity, quota, and complete prior retirement.
- Concurrent identical admission replays produce one operation and allocation.
  Conflicting or stale requests cannot create an operation or release old debt.
- Host projections retain typed transition commands, results, owners, stops, and
  exits. Successor suspension binds the actual target-generation runtime and
  records its exit through the v3 store; no historical generation is rewritten.
- Terminal, disposal, and successor collection commands have distinct typed
  proofs. Warm file-session cleanup v2 includes exact transition ownership for
  the changed-generation hop; ordinary v1 serialization remains unchanged.

## Remaining gates before execution can be enabled

1. Genuine root-owned qualification provenance captured during observation,
   binding full root and lane generations to the exact accepted qualification
   receipt. A JSON document synthesized later is not historical observation.
2. Protected artifact and provenance resolution during bounded helper preparation,
   retained descriptor identities and lifecycle locks, followed by a fresh
   action-specific control-plane grant and immediate prelaunch revalidation.
3. Complete host never-launched retirement, dead-process terminal recovery,
   disposal, successor collection, and final deletion/session cleanup, including
   interrupted-write replay and positive Linux resource verification.
4. Control-plane terminal receipts, exact immutable execution authorization,
   resource accounting and release, typed node delivery, and helper scope checks.
5. Composed focused tests and disposable Linux acceptance for all lifecycle paths.
   Only then can a freshly qualified same-RAM transition receive runtime credit.

A missing historical resource envelope or root-generation preimage is a refusal.
Neither current observation nor administrator approval may fill the historical
fields. The original retained artifact remains intact and charged until an
independently authorized, fully verified terminal cleanup.

## Evidence recorded during implementation

- Native command/terminal interval validation: focused tests passed (0.394s).
- Actual isolated PostgreSQL admission tests: concurrent replay, exact allocation,
  unaccepted preparation, revoked policy, maintenance, stale capability, quota,
  changed request and immutable history passed (4.777s).
- Successor target binding and existing manager admission refusals passed (0.374s).
- The real sparse-payload disk fixture is root-only and **skipped on native macOS**.
  It is not a Linux launch, provenance observation, or terminal execution proof.

## Private control-plane terminal accounting (2026-11-16)

The implementation now includes private, distinct terminal, ambiguous recovery,
copy-disposal, and ambiguous-copy-disposal transactions. These methods are not
exposed through node dispatch or privileged helper routes yet. Requests require
administrator and project authority, the project's current pool, the current
node generation and machine assignment, and the immutable transition attempt.
Recovery does not depend on an old transition policy remaining active: revocation
blocks new execution, while already issued physical receipts remain reportable.

Terminal preparation and execution use separate action scopes. A live launch
grant blocks terminal admission. An authentic late running receipt can still be
accepted before terminal completion; it invalidates the stale claimed-owner
terminal command. If the process was launched but its running receipt was lost,
a distinct unacknowledged identity binds the actual runtime and prepared/launched
journal hashes, with an expired recorded launch grant. No running state is
invented to make this recovery fit the ordinary branch.

Ambiguous recovery consumes the exact signed historical launch authorization and
matches its execution, issuance and expiry against the immutable database ledger.
It retains all compute and disk allocations. Only a separately issued disposal
receipt with exact copy budget and physical removal proof releases that attempted
copy and compute. Ambiguous disposal additionally requires the exact resource
drain receipt. Historical source disks and checkpoint reservations remain held.
Changed receipts cannot overwrite immutable completion or release records.

Focused actual PostgreSQL evidence uses an isolated local test database:

- `go test -tags integration ./internal/machines -run '^TestTransition(Terminal|Disposal)' -count=1`
  passed in 3.995s (terminal, live-grant refusal, late running receipt, and exact
  physical copy disposal). The disposal path also rejects unissued completion,
  absent removal, wrong budget, and changed quarantine before releasing anything.
- `TestTransitionTerminalBindsUnacknowledgedActualLaunch` passed in 1.162s,
  including exact replay and changed journal hash refusal;
  `TestTransitionTerminalRefusesUnissuedActualLaunchIdentity` passed in 0.964s.
- `TestTransitionAmbiguousExactExpiredAuthorityRetainsHolds` passed in 2.666s,
  covering live/forged launch-authority refusal, exact terminal receipt replay,
  retained allocations, missing resource-drain refusal, and separate physical
  disposal with exactly one copy release and retained historical source disk.
- Execution-grant unit tests and migration checks passed. No remote host,
  microVM, filesystem removal, or real process observation is exercised by these
  database tests. Host evidence remains separately described in
  `checkpoint-transition-host-terminal.md`.

Collection/final cleanup accounting, helper/node transport, complete host launch
integration, preclaim crash repair, and composed Linux acceptance remain open.
The private transactions do not grant transition readiness or same-RAM runtime
credit.

A review identified a concurrent replay race in lifecycle lookup: two callers
could read an empty result before waiting for the checkpoint lock. All four
terminal/disposal lookup helpers now read the lifecycle again after acquiring
serialization locks. The actual PostgreSQL disposal test holds the quota lock,
waits for all six completion callers to block after their initial read, then
releases them. All six succeed, exactly one writes, and five return immutable
replay; the single copy release and retained source disk checks pass (2.843s).

Fresh execution authorization is also checked after preparation: actual PostgreSQL
cases for revoked administrator status, removed project membership, changed pool,
and changed reported target generation passed (each under one second). A machine
generation change likewise refused without persisting a grant (1.073s focused run).
An initial test attempt to assign an invented assignment ID was rejected by the
database foreign key before reaching authorization; it was replaced with the
valid generation-change mutation, without weakening schema constraints.

### Target policy and successor collection source validation

The admitted transition now explicitly names the approved target artifact policy,
while the original template and source manifest remain immutable. Runtime consumers
follow exact accepted command lineage; ordinary successor resumes clear the
transition payload and retain the approved target policy. Admission also records
the actual target node generation on the current machine row.

Private collection transactions bind the accepted transition runtime, its exact
successor suspend receipt and all predecessor disposal references. Fresh delivery
grants retain immutable intervals. Completion requires physical artifact and backing
removal receipts, releases only the old capture/copy allocation, and preserves the
current successor and original disk allocations. Exact completion replay is accepted.

Actual isolated PostgreSQL validation passed (12.694s):
`go test -tags integration ./internal/machines -run '^Test(TransitionCollectionPreserves|TransitionAdmission|ExecAdmissionRequiresCurrentRunningProof|ExecGrantRechecksRequesterAndRuntime|CheckpointCollectAuthorityLineageAndAccounting)' -count=1`.
This includes suspended and ordinarily resumed successors, target-policy revocation
and substitution refusals, missing physical-removal refusal, and unchanged original
template policy. Host successor/target-policy/collection checks passed (0.602s).
These are source and database proofs, not a launched transitioned guest. Graceful
terminal ownership observation, final cleanup accounting and complete helper/node
transport remain open; dispatch remains disabled.

### Read-only terminal ownership acceptance

A fresh administrator/project-authorized challenge now binds the exact accepted
transition runtime. The private acceptance transaction authenticates the node,
locks current assignment and generation, verifies the original signed launch grant
against its immutable issued ledger, and accepts only the exact protected terminal
owner/exit observation. Challenges and accepted results are immutable; conflicting
observations refuse. Observation changes neither desired state nor any allocation.
Physical cleanup remains a separate authorized operation.

Actual isolated PostgreSQL tests passed (1.320s):
`go test -tags integration ./internal/machines -run '^TestTransitionOwnershipObservation' -count=1`.
Cases cover current generation and administrator revocation, substituted historical
ownership, a validly signed but unrecorded launch interval, exact replay, conflicting
receipt refusal, immutable challenge history and retained compute/copy/source disk.
`go test ./internal/executiongrant ./migrations -count=1` passed (0.272s/0.230s).
The database fixture supplies receipt contents; it is not proof of actual host
observation, process exit or physical removal. The separate host observer and final
cleanup/transport composition remain required before exposure.

### Final typed cleanup accounting

Private final cleanup now binds every capture pin and exact accepted typed edge:
real dead exit, protected graceful/service exit observation, never-launched
retirement plus disposal, or ambiguous retirement plus resource-drain disposal.
Previously collected transitions and ordinary successors retain their own history.
Admission fences the machine to desired-deleted and signs a distinct bounded
cleanup delivery. The transition-cleaning marker is outside the single-active-
checkpoint index so an older transitioned capture can be cleaned together with
its suspended successor; machine serialization and desired-deleted fence remain.

Only the exact physically complete deletion receipt releases remaining copy,
capture, source-disk and compute allocations. Original released receipts remain
unchanged; exact completion replay is accepted. Grants recheck current administrator,
project, node generation, assignment and pool. No missing removal receipt releases
anything.

Actual isolated PostgreSQL composed tests passed (18.765s):
`go test -tags integration ./internal/machines -run '^TestTransition(OwnershipObservation|DisposalReleases|AmbiguousExact|CollectionPreserves)' -count=1`.
Paths include protected-exit observation to cleanup, never-launched disposal to
cleanup, ambiguous disposal to cleanup, and transition running to successor suspend,
ordinary resume, old capture collection, ordinary stop and final cleanup. A suspended
successor also cleans up. Revoked cleanup issuer and incomplete physical removal
refuse; all successful final receipts release all remaining holds and replay exactly.
Migration checks passed (0.176s). These database tests supply physical receipts;
host filesystem evidence is separate. Helper/node/API composition and live guarded
transition acceptance remain open, so dispatch stays disabled.


## Issued but never delivered launch cancellation

An issued launch may be retained by the node before reaching the helper. Recovery
uses an explicit `no_delivery:true` terminal command with the exact signed expired
issuance. The CP request checks its immutable issuance ledger and refuses any
outstanding launch grant; the flag participates in command hashing and request
idempotency. No ordinary launch retry is authorized.

Before its terminal fence exists, the host requires the issuance journal, target
route, backing/quarantine, claimed owner and all prepared/launched/runtime evidence
to be absent, with the exact prior source history and resources fenced. A matching
authorization appearing after preparation causes execution to refuse without
writing the terminal fence. If an authorization already exists, this mode requires
an exact preexisting no-delivery terminal fence for interrupted-operation replay;
otherwise the existing delivered-authority repair path is required.

Execution durably writes the terminal intent first, then records the exact expired
CP issuance, and only then publishes a terminal-only route/claim/intent. The narrow
projection state between fence and issuance allows replay but cannot credit a
claimed owner or terminal result. The existing never-launched retirement protocol
preserves ownership and held allocations; it produces no runtime or ExitProof.
Fresh helper terminal authority remains mandatory; no new transport is enabled.

Validation: actual isolated PostgreSQL tests for existing repair and no-delivery
ledger/expiry/idempotency/held-allocation rules passed (2.492s). A Linux ARM64
root container, without network/KVM/privileged mode, ran actual child death at
nine durability boundaries including fence-before-issuance, issuance-before-route,
claim, plan, receipt and ownership commit (22.28s), plus the existing repair death
suite (21.79s), four repair interruptions (8.79s), preexisting-authority refusal,
and authority appearing after preparation refusal (0.57s). Snapshot payloads and
journal/rename/claim operations are real temporary filesystem operations; helper
provenance, cgroup and runtime observations remain injected fixtures. No installed
runtime or full transition readiness is claimed. The container used a private
0700 `/run` tmpfs as TMPDIR, a read-only test binary, and only CHOWN/DAC_OVERRIDE/
FOWNER capabilities for owned filesystem fixtures. Earlier setup attempts using
the image entrypoint/default user, no CHOWN, and world-writable `/tmp` refused or
skipped and are not credited as passed runtime tests.

## Cancelling an admission that was never launched

Gap G18 ([M5 runbook](runbooks/m5-lab02-installed-transition.md#gap-list-prerequisite-prs-in-order)).
An admitted transition whose launch never obtained a grant cannot use the
terminal protocol: the CP would accept `never_launched`, but the helper cannot
complete it for a resume it never saw (no fleet entry, no
`transition-resume-intent` record), and repair or no-delivery need an issued,
expired grant. Such an admission is closed by the control plane alone:

`shapebox user checkpoint-transition-cancel --project P --machine M --request NAME
--input-file PATH`, with the input
`{"checkpoint_id": "...", "command_sha256": "...", "acknowledge_closed_unrun": true}`
(HTTP `POST /v1/projects/{project}/machines/{machine}/checkpoint-transition-cancel`,
body `{key, checkpoint_id, command_sha256, acknowledge_closed_unrun}`). It needs a
platform administrator with project write authority. The acknowledgement is
required: closing an admitted transition unrun is an explicit, typed decision
(multi-generation design Q11 (b)). The command hash names exactly the admitted
command being closed.

**Proof.** `cancelCheckpointTransition`
(`internal/machines/checkpoint_transition_cancel.go`) takes the node row first
(`nodes … FOR UPDATE`, the lock every grant path takes through `checkpointNode`
before it signs; design §4.5 step 1), then the machine, checkpoint and attempt
rows. Each check is its own statement after that lock: zero
`checkpoint_transition_execution_grants` rows of the attempt or of any of its
lifecycle operations (an expired grant also refuses: delivery is then
uncertain, and the no-delivery path applies), zero `machine_command_receipts`,
no lifecycle or owner-observation row, no result. A launch preparation request
may exist; it confers no durable host state. The admission must be exactly what
admission wrote (machine `running`/`resuming` on the attempt, reservation held,
operation `pending`). Because every grant is signed only with its row in the
same transaction, zero rows after the node lock means no execution authority was
ever handed out, and the helper writes nothing durable before it holds one.

**Effect.** Admission now records the exact machine, reservation and checkpoint
values it replaces (`checkpoint_transition_attempts.admitted_from`, immutable).
The cancellation restores them byte for byte (revision counters advance), so the
checkpoint is `resume_retryable` with its previous resume history; releases the
attempt's target-copy debt with a `checkpoint_resume_copy_releases` row; marks
the attempt's incarnation `transition_canceled_at` (kept as history; it no
longer holds its generation, which the checkpoint's ownership assigns to the
next transition); closes the attempt's operation `canceled` and the cancel
operation `succeeded` with the record as observed state and outbox events; and
inserts the immutable `checkpoint_transition_cancellations` row. Replays return
the stored record; a changed body under the same key conflicts.

**Database.** Migration 0068 re-proves the absence of authority in an insert
trigger on the cancellation (attempt row locked, each check a fresh statement),
and refuses, for a canceled attempt, every later grant row, command receipt,
lifecycle or observation row, launch preparation request and result. The new
table has its own reboot fence trigger.

**Refusals** are typed (`reason` in the 4xx body): `transition_launch_authorized`,
`transition_command_received`, `transition_lifecycle_started`,
`transition_not_admitted`, `transition_selection_changed`,
`transition_admission_changed`, `transition_admission_unrecorded` (admitted
before 0068), `transition_reboot_fenced`, and
`transition_cancel_acknowledgement_required` (400).

**Node.** The launch endpoints (`transition-resume-select`, `-prepare-authorize`,
`-authorization-lookup`, `-authorize`) answer the canceled command with
`409 {"error":"conflict","reason":"transition_canceled"}`. The node CLI then
fails with `ErrTransitionCanceled` and discards its own delivery record for that
command only if it holds no authority, intent or result. A helper launch
preparation session, if one was prepared, expires on its own (at most 9 minutes)
and can never be executed. The discard is scoped to that exact checkpoint
and command; every other record is kept. A node record left for the canceled
command (an I.5 that reached the node CLI but never obtained a grant) also
blocks delivery of any later admission of the same checkpoint (`transition
selection changed`) until one node CLI delivery of the canceled checkpoint and
command hash has received `transition_canceled` and discarded it.

**Unchanged.** Reboot retirement still refuses the machine: the canceled
incarnation keeps the target generation in its history. A delivered or
uncertain launch is still settled only by the terminal, repair and no-delivery
protocols above.

## Explicit transition recovery transport

The recovery transport now composes the existing control-plane ledger, installed
node identity, and root-helper protocol for four phases:

| Phase | Recovery operation |
| --- | --- |
| `transition-terminal` | Exact terminal retirement, repair, or no-delivery cancellation |
| `transition-disposal` | Physically dispose an accepted never-launched transition copy |
| `transition-ambiguous-disposal` | Drain and dispose an accepted ambiguous transition copy |
| `transition-predecessor-disposal` | Physically dispose the original generation's retired copy |

An administrator admits one operation with `POST
/v1/projects/{project}/machines/{machine}/checkpoint-transition-terminal`,
`checkpoint-transition-repair`, `checkpoint-transition-no-delivery`, or the
corresponding `checkpoint-transition-*-disposal` endpoint. Standard terminal
admission requires `key`, `kind`, and `expected_ownership`, with the optional
`unacknowledged` actual launch identity. Repair and no-delivery require `key`,
`expected_ownership`, and the exact original `authority`. Disposal requires
`key` and `terminal_operation_id`. All existing project, administrator, pool,
assignment, issuance-expiry, exact ledger, and accounting predicates remain in
the Store transaction. A request body is never execution authority.

The response contains `checkpoint.command.operation_id` and the full immutable
command. Use the command's typed `SHA256()` value to select delivery explicitly:

```sh
node-agent checkpoint-transition-deliver \
  --config /path/to/protected/original-node.json \
  --phase transition-terminal \
  --operation <exact-admitted-operation-id> \
  --command-sha256 <exact-typed-command-hash>
```

This command opens the existing installed node identity and helper socket in
recovery mode. It neither enrolls nor heartbeats, launches normal workers, nor
reconciles another operation. It fetches only the selected operation through
mTLS and rejects a different operation, command, node, or target generation.
The node writes the command and preparation request before contacting the
helper, execution intent before mutation, and the returned receipt before
control-plane acknowledgement. A lost helper reply is recovered through the
exact protected receipt lookup; a lost acknowledgement replays the saved
receipt. Expired preparations require a new bounded session without clearing
uncertain prior intent. Journals for unrelated work are preserved.

Helper preparation, execution, and lookup use typed
`/v1/linux-runtime/checkpoint/transition-<phase>` routes with `-prepare` and
`-lookup` suffixes. Fresh signatures bind the configured issuer, node, target
generation, operation, scope, and exact DTO hash. Preparation extends the
response deadline only to its signed expiry; execution is bounded by both the
execution grant and retained preparation. Historical lookup checks the exact
command/node/generation and returns only a validated protected receipt. Helper
wire envelopes are bounded at 128 KiB; node journals retain the existing 512 KiB
bound. No source manifest or historical generation is rewritten.

Validation on 2026-11-17:

- Full native `internal/nodeclient`, `internal/httpapi`, and `cmd/node-agent`
  package tests pass. Full `internal/localhelper` tests pass with a short
  protected `TMPDIR`; the first macOS run exceeded the Unix socket path limit
  in the existing readiness-notification test.
- All four families exercise wrong preparation/execution scopes, wrong
  hashes/nodes/generations, expired authority, invalid receipts, fresh delivery,
  expired sessions, lost helper replies, and lost completion acknowledgements.
- Actual local PostgreSQL `TestTransitionRecoveryHTTPAuthorityAndReplay`
  passes: administrator admission, mTLS refusal, immutable grant replay, exact
  completion replay, substituted-receipt refusal, and retained physical debt.
- Linux ARM64 root tests pass all four `TestTransition*UnixTransport` cases
  through actual Unix sockets and configured issuer signatures in a bounded
  read-only, network-disabled container. Runtime operations use injected
  managers; this does not claim an installed transition or a real KVM launch.

That slice kept resume and remaining lifecycle transport closed. The next
section records the follow-on recovery composition. Installed acceptance remains
a separate gate.

## Remaining recovery lifecycle transport

The next recovery slice adds four more explicit delivery phases to
`node-agent checkpoint-transition-deliver`:

| Phase | Admission | Exact delivery selection |
| --- | --- | --- |
| `transition-ambiguous` | Machine `checkpoint-transition-ambiguous`, with `key`, `expected_ownership`, exact expired `authority`, and protected `prepared` identity | Operation ID and typed command hash |
| `transition-observation` | `POST /v1/projects/{project}/checkpoints/{checkpoint}/transition-ownership-observation`, empty JSON body | Challenge ID and typed request hash |
| `transition-collect` | `POST /v1/projects/{project}/checkpoints/{checkpoint}/transition-collect`, with `key` | Operation ID and typed command hash |
| `transition-cleanup` | Machine `checkpoint-transition-cleanup`, with `key` | Operation ID and typed command hash |

Machine admission paths use the same
`/v1/projects/{project}/machines/{machine}/` prefix as terminal recovery. The
observation challenge is a read-only authorization with its original short
expiry. Node delivery revalidates the current administrator, project, pool,
assignment and node authority and signs the exact original interval; it cannot
refresh the challenge lifetime. Once any observation for that resumed runtime
is accepted, other pending challenges cannot be delivered. Completion retains
the configured issuer's exact historical launch signature and issuance-ledger
checks. A lost acknowledgement retries the saved observation, rather than
creating a different observation timestamp.

Ambiguous retirement now has a protected receipt lookup. It returns completion
only when the exact result is referenced by committed transition ownership. A
receipt published before the ownership commit remains pending; fresh authorized
preparation repairs that boundary. The lookup neither invents exit proof nor
releases quarantine debt.

Collection and cleanup deliver the control plane's bounded execution DTO, not
just its command. The helper verifies its signature, scope, node, generation,
operation, delivery interval and exact hash before invoking the existing
physical executor. The node persists mutation intent before delivery, performs
protected receipt lookup first on retry, and saves the receipt before
acknowledgement. Historical receipts recovered by lookup use the original
command and control-plane issuance ledger; they are not relabeled as a fresh
execution.

Full cleanup supports the existing 256 KiB lineage bound. Helper envelopes and
responses allow 512 KiB, and its completion endpoint uses the bounded transition
JSON decoder. The node stores either the command or the receipt containing that
command, never both; the existing 512 KiB journal limit is unchanged. Cleanup
acknowledgement returns `operation_id`, `command_sha256`, the exact `result`, and
`replayed`, avoiding a second copy of the command. Tests exercise a 1,024-pin
cleanup exceeding the older 64 KiB response/body limits.

Validation on 2026-11-17:

- Full native helper, nodeclient, httpapi and node-agent package tests pass with
  a short protected temporary directory.
- Actual PostgreSQL observation delivery checks preserve the original signature
  and expiry, reject substituted/revoked/completed/superseded challenges, retain
  allocations during observation, and finish the existing composed physical
  cleanup accounting test. The synthetic cleanup receipt timestamp is clamped
  to the signed interval's lower bound to avoid assuming identical database and
  test-process clock resolution.
- Actual PostgreSQL HTTP tests pass for all newly registered mTLS routes and
  the existing terminal admission/issuance/completion replay.
- Four new Linux ARM64 root Unix-socket cases pass for ambiguous retirement,
  observation, collection, and 1,024-pin cleanup, with injected runtime managers.
- A separate Linux protected-filesystem test interrupts ambiguous retirement
  after receipt publication, refuses completion lookup before ownership commit,
  repairs the exact operation, accepts its committed receipt, and rejects a
  different operation identity. Process/cgroup observations remain injected.

Resume admission/launch delivery, integration into ordinary runtime observation
and successor suspension, and real installed KVM transition acceptance remain
open. None of these recovery endpoints grants launch authority.

### Collection full-receipt bound correction (PR #277 review)

A valid 12-retirement collection lineage produces a 49,147-byte command and a
66,961-byte receipt. The original 64 KiB result hash helper and completion JSON
decoder disagreed with the result validator, which could strand a successfully
collected workload. Collection commands still have their original 64 KiB bound;
full results now explicitly use the existing 256 KiB cleanup envelope for both
validation and hashing, with the existing hash domain unchanged. Completion uses
the bounded transition decoder. Existing helper/host metadata and node journal
limits remain 512 KiB; command-or-result journal storage and the full completion
acknowledgement fit those limits.

The large fixture passes all six node delivery cases, including journal reopen
following lost helper and completion replies (1.732s), and actual Linux Unix
execution plus lookup (0.36s). An authenticated HTTP regression sends the large
receipt through the real handler into PostgreSQL operation lookup (2.843s); its
operation is deliberately absent, so this proves decoding and authority lookup,
not successful collection. Separately, existing actual PostgreSQL collection
issuance/completion/replay and successor allocation tests pass (6.438s). Small and
large receipt hashes match the unchanged domain calculation; mutated ownership
is rejected. These checks do not claim installed KVM acceptance.

### Explicit launch and ordinary lifecycle composition

The next source increment adds typed admission and installed launch delivery,
helper-owned policy/resource context, exact committed launch lookup, and a durable
v7 ordinary command inbox. It keeps generic start closed. Execution issuance is
preceded by an immutable node journal; exact historical grant lookup preserves
its original interval after a lost reply. Helper intent retries use receipt lookup
only and cannot spawn again. Fresh helper inspection supplies ordinary runtime
observations; a successor capture continues through ordinary resume and stop.

The [launch protocol and installed prerequisites](checkpoint-transition-launch.md)
describe the command, crash boundaries and remaining real KVM proof. Native node
crash tests cover lost authorization, expired authority, lost inbox acknowledgement,
lost helper reply, missing helper receipt, lost completion, wrong scope and wrong
selection. Actual PostgreSQL HTTP tests cover launch admission and completion
replay, exact issuance retrieval after policy revocation, generic-start denial,
ordinary observation, successor suspension/resume and stop. A test fixture's
original 3 GiB disk envelope correctly refused the successor reservation; the
full-lifecycle fixture declares an 8 GiB disk envelope from its initial provenance
and qualification, without bypassing the admission check.
