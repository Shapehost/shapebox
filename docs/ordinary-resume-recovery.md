# Ordinary launched resume recovery

This contract covers an ordinary V1 resume with protected prepared/launched
records, `resume_claimed` ownership and no accepted resume result. It is distinct
from never-launched retirement and from explicit checkpoint transitions. The
[d03d failure](reports/network-hundred-cycle-d03d-failure-2026-11-17.md) needs this
path; the peer's existing normal stopped receipt needs ordinary stop replay.

## Admission and fencing

The private control-plane admission requires current platform-administrator and
project-write authority. Its request identifies the exact resume operation and
machine-command hash, expected claimed ownership, prepared/launched comparisons,
historical helper/capture digests and a separately selected recovery-helper
digest. The command's resume is loaded from the authoritative immutable attempt
and current checkpoint rows; no caller-supplied resume replaces stored history.
The historical helper digest must equal the stored artifact policy's helper.

These comparisons are not host evidence. The helper must independently validate
the protected original records, exact original signed qualification capture and
current process/resource observations. A recovery process may execute the same
binary as the historical process, but its identity and authority remain distinct.
The contract binds retained disk sizes to the original manifest.

Migration 52 adds immutable recovery commands and the `resume_recovering` state.
Admission serializes with original completion on the same quota/node/machine/
checkpoint locks. Existing ordinary delivery, signing, completion, refusal,
never-launched retirement and checkpoint-delete gates refuse that state.
Fresh ordinary runtime observations also check the durable recovery fence under
the machine lock: even a report that cannot update machine state must not advance
the original operation or release compute. Previously accepted exact observation
replay remains read-only.

Original resume commands, source/ownership history, machine state and all
reservations remain unchanged. Idempotent admission returns the same immutable
command; a changed comparison or competing request is refused. Completion that
wins the lock race first prevents recovery admission, while an admitted fence
prevents late completion. No exit, successful resume or cleanup receipt is
manufactured, and no compute, copy, checkpoint, disk or logical hold is released.

The issuer fixes `NotBefore` to admission time plus 35 seconds, covering the actual
ordinary resume issuer's 30-second grant lifetime and 5 seconds of skew allowance.
This blocks preparation/execution while pre-fence grants could still be valid;
it does not prove a previously started executor ended. Exclusive lifecycle locks,
current absence/resource checks and a durable local fence are still mandatory.

## Validation

Actual PostgreSQL tests at `199545d8` passed eight top-level tests without skips
(machines 4.826s, migrations 1.906s). They exercise administrator/project denials,
changed identity/history, exact replay, retained previous/current checkpoint
holds, admission-first and deterministic completion-first outcomes, concurrent
completion/admission, late grant/completion/runtime-report refusal, unchanged
reservations, immutable authority, existing retirement/observation behavior and
51-to-52 schema preservation/concurrent application.

The added late-runtime-observation regression first reproduced an accepted report
crossing the new fence before the observation guard was implemented. That failed
run remains in `ordinary-resume-recovery-cp/observation-fence-before.log`; the
corrected PostgreSQL run is `postgres-final.log` in the same private tools folder.
Native scoped contract and execution-grant tests also passed; native machines/
migrations invocations compiled but selected no tests and receive no database
credit. The subsequent exact disk-size contract refinement is composed at
`f1d54f940267606455a71e0714af7f3d8c28c27d`. Its affected rerun passed five
top-level tests without skips: actual PostgreSQL machines 2.594s, host contracts
0.258s and grant scopes 0.229s. `git diff --check` passed.

Commands used:

```sh
go test -tags integration ./internal/machines ./migrations -run 'TestOrdinaryResumeRecovery|TestRuntimeObservations|TestObservationOutbox|TestClaimedResumeRetirementRetryAccounting|TestTransitionLaunch|TestConcurrentApplyAndReplay' -count=1 -v
go test -tags integration ./internal/machines ./internal/hostruntime ./internal/executiongrant -run '^TestOrdinaryResumeRecovery|^TestCheckpointGrantsFenceOperationScopeIdentityAndExpiry' -count=1 -v
```

Private log SHA-256 values:

- `postgres-final.log`: `cae59eacfb65ac8cd191ab29d157780a67790b5fca786f8c7084e2d6ef13e0c1`
- `final-size-bound.log`: `8a817922103d35118d26df75e1eb293750f87c4c7d18fe2ef02d16069c1ab6c5`
- `observation-fence-before.log`: `523bc71e37145e928563019dc19ba22251f0b5e7caed0a3d226eabc069a2ba1d`

## Remaining full lifecycle

CP preparation/authorization/terminal completion and authenticated operator admission
are now implemented in the delivery source increment below. Protected helper
execution is implemented in the terminal helper increment below; durable node
delivery and explicit interrupted-execution repair must still be composed and reviewed before
any installed recovery attempt. Terminal proof must preserve original claimed history
and use a distinct recovery receipt. Any compute release must follow accepted
exact terminal/drain evidence. Failed-copy disposal and complete source/checkpoint
cleanup require their own receipts; the earlier held checkpoint and peer holds
cannot be released from the current failure receipt alone.

No runtime installation, CP operation, resource mutation, typed recovery or live
acceptance occurred for this source increment. Fixed service paths remain held
until full reviewed recovery and independent cleanup, before persistent M3/M1.
The fresh 100-cycle gate and all original M0–M7 requirements remain open as recorded
in the [current execution index](runbooks/milestone-execution-order.md).


## CP delivery source increment

Migration 53 retains bounded immutable signed execution grants and a write-once
terminal result. Preparation is withheld until the original fixed 35-second
fence interval has elapsed. Administrator/project authorization is checked again
for each fresh preparation and execution grant. Node authentication and exact
current attempt/assignment/hold checks remain required throughout delivery.

Terminal completion verifies the original request, execution and signed grant
scope, node, generation, operation and hash, including completion inside its
actual 30-second mutation interval. It uses the configured signer and fails
closed if the original signer is unavailable after key replacement; key rotation
is not proven. Reporting an already executed result and exact acknowledgment
replay remain possible after issuer revocation, while new grants are denied.
Only the distinct recovery operation succeeds. The original resume, checkpoint
state fence, machine assignment and every reservation remain unchanged.

`shapebox user checkpoint-ordinary-resume-recover` accepts the same authenticated
profile options as other operator commands and requires `--request`, `--project`,
`--machine`, and an absolute protected `--input-file`. The input contains
`OrdinaryResumeRecoveryAdmission` comparison fields; it is not protected exit
proof. The request key survives a lost reply and changed inputs cannot reuse it.
The node API selects only an exact recovery operation/hash, with separate prepare,
authorize and complete routes. Node executable delivery is a separately composed
source dependency, not runtime acceptance.

At source `8c747743`, actual PostgreSQL tests passed for admission races, the real
35-second drain, unissued/out-of-window results, corrupt signed grant/request
bindings, issuer revocation, lost acknowledgments, immutable delivery history,
unchanged original holds, schema upgrade and HTTP authentication/CSRF boundaries.
The six top-level tests had no skips: machines 39.116s, migrations 1.972s, HTTP
1.441s. Private log: `ordinary-resume-recovery-cp/transport-pg.log`.
Native userclient durable-key/lost-response/revocation checks passed in 0.249s;
existing protected shapebox input checks passed in 0.247s. Commands:

```sh
go test -tags=integration ./internal/machines ./migrations ./internal/httpapi -run 'TestOrdinaryResumeRecovery|TestMigration' -count=1 -v
go test ./internal/userclient ./cmd/shapebox -run 'OrdinaryRecovery|RetirementInput' -count=1
```

No lab operation, helper installation, physical recovery or reservation release
is credited. Receipt-backed failed-copy disposal, preceding checkpoint cleanup,
peer normal-stop replay and final service/account removal remain explicit work.

The final request-binding refinement additionally rejects a substituted stored
preparation command before issuing either grant. Its focused actual PostgreSQL
rerun passed in 36.585s, including the real drain interval and substituted-row
regression (`ordinary-resume-recovery-cp/transport-binding-final.log`).

The separately developed node delivery interface, pending composition and review,
is:

```sh
node-agent ordinary-resume-recovery-deliver --config <original-protected-node-config> --operation <admitted-operation-id> --command-sha256 <admitted-command-sha256>
```

Its intended success output identifies phase `ordinary-resume-recovery` and
`delivery_completed: true`; this means terminal recovery acknowledgment only,
not disposal or accounting. It preserves original resume journals, looks up the
helper's durable receipt first, and refuses uncertain reexecution when a retained
execution intent has no matching receipt. Even a CP-known result must match the
protected helper receipt. This command is not credited as installed or executed.

Explicit interruption repair remains a required product gate. Automatic delivery
continues to refuse a retained execution intent without a terminal receipt, but
that refusal is not the final recovery workflow. A separate selected-command
repair path must obtain fresh bounded preparation/execution authority for the
same immutable recovery command and fence, while the helper holds exclusive
lifecycle locks and establishes fresh exact executor absence and resource proof.
It must never issue original resume authority. Compose and test interruption
repair end to end after the core helper/node delivery; do not substitute an
unbounded manual-cleanup instruction or drop this gate before disposal.

## Protected terminal helper

The helper now exposes distinct signed preparation and execution routes plus a
read-only committed-result lookup. Preparation holds the fleet lifecycle gate,
manager/workspace lock, network-pool lock and exact backing descriptors until its
bounded session expires or executes. Its protected policy pins the historical
artifact path/hash, original signed capture digest, and measured recovery binary.
The historical writer is either the explicitly audited e6 helper artifact or this
implementation's measured executable for later same-revision recovery. An
arbitrary historical binary is not adopted. The original signed capture and local
qualification journal must already exist; no acceptance is backfilled.

The recovery process is independently observed through `/proc/self/exe`, current
PID/start ticks and same-boot identity. Historical source root/lane workspace
objects and full original generation remain bound to the capture and original
resume; missing old cgroups are not recreated. The recovery process does not
pretend to be that historical generation. Both original PIDs must be absent: a
reused PID is a refusal, even when its start ticks differ. Runtime UID task scans,
namespace references, cgroup identity and owned network resources are checked
under the retained locks. Recovery never sends signals or adopts a process.

An exact local terminal intent fences old resume replay before resource drain.
An immutable payload inventory follows before draining only owned namespace,
cgroup and network resources. Root/data backing, memory/state copies, checkpoint
payloads and original ownership remain retained. A separate terminal receipt
binds the preparation and execution; it never calls `MarkResumeRunning`, produces
an ordinary successful resume, or releases accounting. Projection preserves all
holds even after this terminal receipt.

An interrupted execution now requires the explicit repair generation described
below. The fresh signed wrapper preserves the same immutable base command and
compares the exact retained intent/inventory. A committed result instead uses lookup and returns the original
execution receipt, including its original preparation. Lookup rechecks exact
metadata, inventory, payload objects and current absence; an intent alone is not
completion. Mutation context is bounded by both signed grant and preparation
expiry, and receipt time must fall inside the actually issued mutation grant.

The recovery service must preserve the original explicit helper service group.
The observed lab memory/state files are root-owned, GID61002, mode0444. A recovery
helper running as UID0:GID61002 accepts that shape; UID0:GID0 refuses it. No path
changes ownership to make a retained file fit. Runtime root/data retain their
original runtime UID/GID and0600 mode. Service installation and handoff remain
separate reviewed operations.

Local validation uses synthetic signed historical records with real protected
filesystem objects, the running executable, `/proc` process/namespace scans and
actual Unix socket transport. Linux tests cover terminal drain and exact lookup,
returned-error interruptions after fence/inventory/drain/receipt publication,
replacement backing refusal, live/reused PID refusal, foreign signature authority,
retained accounting and both service-group cases. These are not real KVM,
systemd-crash or installed helper acceptance. The fixture initially exposed a
regular-file revalidation error and retirement-specific staging-directory reuse;
both were corrected before the passing run. Failed fixture runs are not credited.

Failed-copy disposal, predecessor/source cleanup, explicit node interrupted-intent
repair, final composed delivery and installed recovery remain separate gates.

## Selected node delivery implementation

The node client now persists the exact command, preparation, execution intent and
terminal receipt in its protected checkpoint inbox. It looks up a helper receipt
before seeking new authority and writes that receipt before acknowledging the
control plane. A lost acknowledgment replays the saved result without another
helper call or grant. A retained execution intent with no matching helper receipt
refuses another execution; a receipt for a different preparation is also refused.
A CP-known terminal result is retained as an exact comparison input, never as
permission to obtain a new mutation grant. Original resume and unrelated journals
remain present; no disk hold or accounting is released by this delivery.

An unexecuted preparation may be renewed: the control plane can return the same
unexpired request with a later signed grant. The node validates that request at
the grant's issuance time, its exact hash/bindings and expiry, rather than requiring
the original request to have been issued during the refreshed grant interval.

`ordinary-resume-recovery-deliver` opens only the existing installed node identity
and installs only the three recovery callbacks. It does not run enrollment,
heartbeat, normal reconciliation or launch callbacks. The existing same-unit lab
delivery wrapper accepts this command with exactly `operation` and
`command_sha256`; no phase, repair or additional action flag is allowed. Credential
bindings, unit identity and wrapper locking remain the existing contract.

Local validation of the composed CP/helper/node source: focused native CLI,
nodeclient and localhelper tests passed (0.308s, 1.575s and 0.352s). Node tests use
real mTLS HTTP transport and deterministic helper callbacks to cover eleven
response-loss, authority, receipt-binding and replay modes, plus invalid journal
states. These tests complement, rather than replace, the helper's protected Linux
and Unix-socket tests above. Thirteen wrapper tests passed with a fake systemd
adapter; no new installed or actual systemd delivery is credited. Independent
review of the node core at `d8f7668fa5aad87c79a900924f839c735593349c` found no blocker
and separately reran the focused node tests. Composed revision review remains
required before merge. Explicit repair and final cleanup/accounting remain open.


## Explicit interrupted-execution repair

Migration 55 adds immutable administrator/project-authorized repair generations
and issued execution grants. `shapebox user checkpoint-ordinary-resume-recovery-repair`
uses the existing authenticated profile and requires `--request`, `--project`,
`--machine` and a protected `--input-file` containing:

```json
{
  "recovery_operation_id": "<actual base recovery operation ID>",
  "recovery_command_sha256": "<actual immutable recovery command hash>",
  "prior_execution_sha256": "<actual CP-issued execution hash>",
  "prior_repair_id": "<actual previous repair ID; omit for first repair>"
}
```

Identifiers and hashes come from retained typed commands/preparations and the
control-plane issued-authority ledger. The request never manufactures evidence
of execution. Each signed repair binds a separate generated ID and monotonic
sequence, exact base command, previous issued execution reference and a fresh
35-second drain. Only the latest generation can obtain fresh authority. A
currently authorized operator can take over after an earlier issuer is revoked;
revocation still prevents new grants for that issuer. Historical receipts remain
reportable. This path retains the existing fixed signing-key requirement.

The explicit node command is:

```sh
node-agent ordinary-resume-recovery-repair-deliver \
  --config /absolute/protected/original-node.json \
  --repair ACTUAL_REPAIR_ID --command-sha256 ACTUAL_REPAIR_COMMAND_SHA256
```

It uses only the installed identity and repair callbacks, appending a separate
journal generation. Normal delivery and a repeated uncertain repair both refuse
automatic execution. Every delivery looks up the protected terminal receipt
first, persists it before acknowledgment, and replays lost acknowledgments
without fresh authority. For the failed lab's stopped node, use the separately
reviewed stopped-node recovery service wrapper; the active-daemon transition
wrapper is not that deployment procedure.

The helper holds existing exclusive lifecycle locks throughout fresh source,
process and resource proof. It durably records the exact original or repair
execution before the terminal fence and resource mutation. All original records,
payloads, checkpoint claims and accounting holds remain retained. Protected
execution records also fence the original resume during the record-before-fence
window. A missing previous delivery record is not backfilled: CP may have issued
an execution that never reached the helper. Present records must match, and any
protected newer/equal repair sequence refuses an older mutation. Thus protected
generation 1, authorized-but-undelivered generation 2 and selected generation 3
are recoverable without pretending generation 2 ran.

An accepted earlier terminal receipt wins over later repair intent. Its exact
executed generation succeeds; other pending generations become `canceled` with
`superseded_by_terminal` and the terminal digest, retaining NULL execution results
and immutable grants. This is disposition of unused authority, not a fabricated
execution receipt or release of resources. Completion through the ordinary
terminal route performs the same settlement. Bounds remain 16 CP repair
generations/16 grants per generation and the existing protected journal limits;
exhaustion fails closed.

Focused validation passed locally:

- Actual PostgreSQL multi-generation/revocation/terminal-precedence test: 106.28s,
  including three real 35-second drains, immutable grant refusals, superseded
  NULL-result assertions and unchanged original reservation/history snapshot.
- Actual HTTP origin/cookie/CSRF authority tests: 0.95s. Native node mTLS transport
  tests cover result/ack loss, uncertain refusal, explicit next-generation append,
  untouched prior journals, prior-terminal precedence and bad authority.
- Protected Linux tests use real filesystem/process observations with synthetic
  signed source records: ordinary drain, five returned-error interruption points
  (execution record, fence, inventory, drain, receipt), an undelivered middle
  generation, late-generation refusal and original intent-before-send. Final
  crash matrix 2.68s, multi-generation 1.48s, undelivered original 0.85s.
- Actual Linux Unix-socket repair adapters passed; native helper tests cover the
  signed scopes, receipt binding, generation and expiry checks. These are not
  actual KVM execution, process-kill crash tests or installed acceptance.

Commands used (with cached Go and CGO disabled):

```sh
go test -tags=integration ./internal/machines ./internal/httpapi -run '^TestOrdinary(RepairExplicitAuthorityAndTerminalReplay|ResumeRecoveryRepairHTTPAuthority)$' -count=1 -v
go test ./internal/executiongrant ./internal/nodeclient ./internal/localhelper ./cmd/node-agent ./cmd/shapebox ./internal/httpapi ./internal/userclient -run 'Test(Ordinary|CheckpointGrant)' -count=1
go test -c ./internal/hostruntime -o repair-hostruntime.test
# Linux protected runner, no network, root filesystem read-only, /run private:
# -test.run 'TestOrdinary(Repair|RecoveryProtectedDrain|RecoveryCrashRepairAndReplay)' -test.v
```

The shapebox package invocation compiled but selected no tests; durable operator
request behavior is tested in userclient and existing protected-input handling
remains shared. One PostgreSQL fixture attempt failed because Mac time preceded
the database-issued request and produced an invalid synthetic preparation; the
fixture now uses at least that issued timestamp without weakening runtime checks.
No lab services, recovery operations, remote resources or accounting were changed.
Disposal, complete source cleanup and installed composed recovery remain gates.

Final composition at `48533b1a` preserves both disposal and repair projection
fields, routes and scope registries. The actual PostgreSQL case passed again in
106.67s; HTTP authority passed in 1.45s. Native composed node/helper checks and
protected Linux recovery/repair checks passed. Two disposal projection regressions
passed after adding the fixture-required MKNOD capability inside the isolated
nodev tmpfs container; their first run failed only at inert device creation.
No product device gate was weakened. Raw logs retained privately under
`ordinary-recovery-delivery-tests-20261117`:

- `repair-composed-postgres.log`: `e5e1ac20b5f047b6307c28264d8e1da76032a114d213925aa5f5241fa5815363`
- `repair-composed-node-helper.log`: `826de939d1d0f89a0710f203ab0482562320abd5a02cebad2ef064840eca612b`
- `repair-composed-linux.log`: `d06345ab01c6384530d83cd259adc64040b8a69f830cbe5ed0aafd6380fc57c6`
- `repair-composed-disposal.log`: `1e401b0541888ac519e1d949de60edc1d375a62600693bd3108441fe5d8c7313`

The combined Linux log includes those two initial fixture failures;
`repair-composed-disposal.log` records their focused successful rerun.

The final additive composition includes reviewed disposal delivery at `6556db3a`.
Both node phase records, CLI/API dispatches and migration 56 are preserved.
Focused native node/helper/HTTP/userclient/CLI/grant checks passed; shapebox compiled
with no tests selected. Raw `repair-final-seams.log` SHA-256: `e55ddeca59b8a6037ded48c9d5be80f4daf1394fd94229b88664160fbc82bffb`.
No functional recovery logic changed, so the three-drain PostgreSQL test was not
repeated for these additive registrations.
