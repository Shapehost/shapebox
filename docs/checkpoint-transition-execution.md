# Historical-to-current checkpoint execution integration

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
