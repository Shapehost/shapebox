# Ordinary failed-copy disposal

This source increment adds a distinct disposal operation after accepted ordinary
launched-resume terminal recovery. It never manufactures a never-launched
retirement, normal resume receipt, or source-exit event.

## Authority and accounting boundary

The immutable disposal command embeds the exact accepted terminal recovery
result and separately pins the selected disposal helper binary. The current
executor may use the same binary as terminal recovery or a separately selected
revision; its process, executable object, boot and digest are independently
checked. Preparation binds the failed-copy inventory, quarantine plan, root/data
byte extents and request. The result must prove those objects removed while
preserving source and checkpoint payloads.

Migration 54 retains disposal identity, bounded immutable signed execution grants
and a write-once result. Current administrator/project authority is required for
admission and new grants. Historical terminal reporting remains allowed after
issuer revocation. Completion verifies the exact request/execution and signature
inside the actual issued mutation interval, using the configured signer; signer
replacement fails closed and does not establish key-rotation acceptance.

Only the failed initial V1 resume copy is eligible. Its immutable attempt has no
accepted resume receipt or additional retry allocation. Before disposal its
checkpoint reservation must equal three copies of `memory_mib + disk_mib + 64`.
Accepted disposal atomically records its exact receipt in
`checkpoint_resume_copy_releases` and reduces that reservation from three copies
to two. Exact replay does not release again. The machine's compute/disk hold,
predecessor checkpoint holds, original operation, assignment, claimed ownership
and `resume_recovering` fence remain unchanged.

The read-only cleanup graph separately traverses authenticated predecessor
receipts. Every predecessor's accepted physical runtime must equal the next
suspend's source-exit runtime, including PID, start ticks, cgroup, boot,
operation and command hash. It verifies immutable attempt receipts and collected
checkpoint evidence, and refuses unrelated or unsupported histories. This graph
is a prerequisite for later source cleanup, not cleanup authorization or a
reservation release in this increment.

## Operator and node interfaces

`shapebox user checkpoint-ordinary-resume-dispose` uses an authenticated operator
profile and requires `--request`, `--project`, `--machine`, and a protected
absolute `--input-file`. Its JSON contains `recovery_operation_id` and
`helper_sha256`. The request key survives lost responses; changed inputs cannot
reuse it, and revoked access cannot be bypassed by a cached reply.

Selected node routes under `/v1/nodes/checkpoints/ordinary-resume-disposal-`
provide `next`, `prepare-authorize`, `authorize` and `complete`. Selection binds
an exact disposal operation and command hash. They remain inside the existing
POST/JSON/no-browser-credentials/mTLS boundary. Normal worker reconciliation
must not implicitly execute this recovery operation.

## Explicit interrupted repair

The pure contract reserves a signed repair value containing a bounded generation,
repair operation ID and prior issued execution SHA. Both preparation request and
preparation contain it, so mutation grants bind it through the execution hash.
The initial CP route rejects nonzero repair values. Dedicated repair admission,
ledger and node delivery remain required composition work.

Protected disposal progress reports only the latest durable execution hash and
repair generation. Absence is not process-death, cleanup or readiness evidence.
Repair may reference any actually issued exact-command execution; skipped
undelivered generations must not force a fabricated helper history. If a local
execution exists, its immutable identity/plan must match. If none exists,
authorized-but-undelivered repair requires fresh exclusive proof of the full
original copy and no orphan plan/quarantine. Every execution intent remains in
append-only node/helper history, with original terminal receipt precedence.

## Validation and remaining gates

The actual PostgreSQL suite passed four top-level tests without skips: machines
38.398s, migrations 2.529s, HTTP 1.889s. It covers terminal proof prerequisites,
exactly-once failed-copy accounting, unchanged independent holds/history,
issuer revocation, lost acknowledgment, issued grant intervals, predecessor
physical identity substitution, schema preservation and HTTP auth/CSRF boundaries.
The first admission run caught an incorrect requested-event revision; the fixed
run passed and both logs remain retained as `disposal-pg.log` and
`disposal-pg-fixed.log` under the private ordinary-resume-recovery tools directory.

Pure disposal contracts and scope matrix passed (0.576s/0.229s); additive repair
and progress contracts passed in 0.841s. Native userclient replay/revocation checks
passed in 0.645s; protected shapebox input checks passed in 0.639s. Native HTTP
compiled but selected no tests; only its actual PostgreSQL run receives HTTP
integration credit.

```sh
go test -tags=integration ./internal/machines ./migrations ./internal/httpapi -run 'TestOrdinaryResumeDisposal|TestOrdinaryRecoveryAccounting|TestOrdinaryResumeRecoveryUpgrade' -count=1 -v
go test ./internal/hostruntime ./internal/executiongrant -run 'TestOrdinaryResumeDisposal|TestCheckpointGrantsFence' -count=1
go test ./internal/userclient ./cmd/shapebox -run 'OrdinaryDisposal|RetirementInput' -count=1
```

No helper deployment, lab disposal or live accounting release is credited.
Protected helper/node composition, explicit interrupted repair, then independent
source/predecessor cleanup and final service/account removal remain required.
The peer's existing normal stopped receipt follows its own stop/delete path.
M3/persistent M1, fresh 100-cycle acceptance, installed M5 and the full M0–M7
scope remain open in the [execution index](runbooks/milestone-execution-order.md).

The final initial-route repair fence also passed actual PostgreSQL in 36.918s:
a substituted stored nonzero repair generation cannot obtain an ordinary grant.
The same test rechecked the full terminal-to-disposal accounting flow and retained
its log as `disposal-repair-fence-final.log`.

## Protected helper disposal and repair

The helper now prepares, executes, looks up and inspects progress for this distinct
disposal command. It independently pins the selected running executable and boot,
validates the exact protected terminal receipt/fence/inventory and unchanged
claimed owner, and retains exclusive lifecycle/workspace locks. A bounded full
failed-copy inventory must match all six backing objects from terminal recovery.
Original owner and immediate predecessor root/data objects, plus current
checkpoint payloads, are pinned separately and checked again before completion.

The launched jail includes sockets and character nodes. Its dedicated walker
accepts only the known jailed-runtime names plus checkpoint memory/state files.
It pins special nodes with `O_PATH`, including their device numbers, without
opening a device or socket endpoint. Regular files are opened through their
already pinned descriptor; traversal refuses symlinks, mount crossings, hard
links, unknown entries and foreign runtime IDs. The older never-launched walker
keeps its original regular-file/directory restriction. The optional device-number
field is absent from regular-file inventories, preserving their previous hashes.

Execution publishes an exact execution intent, then an immutable original plan,
then atomically renames only the failed copy into its own quarantine. Unlinking
uses retained directory descriptors with fresh inode/type/ownership checks and
fsync boundaries. Source/checkpoint objects remain retained. A committed disposal
receipt releases only this copy's local disk accounting; compute and all other
holds remain conservative. Every durable envelope is size-checked during
preparation, before publishing execution intent or removing objects.

An interrupted intent requires explicit signed repair. Initial requests cannot
silently reprepare an existing execution. Each repair request and preparation
binds generation, distinct repair operation and prior issued execution hash;
repair grants bind the repair operation, while initial grants bind the original
disposal operation. The helper keeps append-only execution records. Read-only
progress reports their latest durable hash/generation, not death or readiness.
A newer execution must match the preparation's observed prior progress under the
same exclusive locks before it can mutate.

Repair can skip an undelivered generation while referencing the last durable
helper execution. For example, durable generation1, issued-but-undelivered
generation2, then explicit generation3 anchored to generation1 succeeds; late
generation2 cannot replace generation3 progress or completion. When no execution
record exists, repair requires the full original copy, exact terminal proof and
no plan or quarantined copy. The new record explicitly notes prior execution
absence; it never backfills delivery. After partial unlink, repair accepts only
the exact remaining subset of the original plan. A committed receipt takes
precedence and is returned unchanged by lookup.

Linux tests use synthetic protected history and actual filesystem/process checks.
The launched-shape fixture includes inert sockets and `nodev` character nodes,
including the observed userfaultfd device-number shape. Tests cover seven
returned-error boundaries, four actual subprocess exits, explicit repair after
partial unlink, no-delivery repair, the skipped-generation scenario, substituted
device/source objects, symlinks and foreign entries. A separate UID0:GID61002
container exercises the retained helper service-group shape. Actual Unix socket
transport verifies preparation/execution/lookup/progress and grant scope/repair
operation binding. These tests do not claim real KVM or installed disposal.

The first fixture run encountered an already-present source tree and was corrected
to preserve that existing source fixture. No failed run is credited as acceptance.
The selected node/CP repair composition is described below. Installed delivery,
independent predecessor/source cleanup and final accounting/service teardown
remain separate gates.

## Selected node delivery and explicit repair

The node exposes three bounded commands using the original protected node
configuration and an exact admitted disposal operation/hash:

- `node-agent ordinary-resume-disposal-deliver --config <path> --operation <id> --command-sha256 <sha256>`
- `node-agent ordinary-resume-disposal-progress --config <path> --operation <id> --command-sha256 <sha256>`
- `node-agent ordinary-resume-disposal-repair-deliver --config <path> --operation <id> --command-sha256 <sha256> --repair-operation <repair-id>`

These commands open the historical node identity without enrollment, heartbeat or
ordinary worker reconciliation. Delivery looks up protected completion first,
records execution intent before sending it, and persists the exact receipt before
control-plane acknowledgment. Uncertain ordinary delivery refuses new mutation.
The original resume and recovery journals remain retained.

An operator explicitly admits repair through
`shapebox user checkpoint-ordinary-resume-disposal-repair`, with the disposal operation
and an actually issued prior execution hash in its protected input. The progress
command suggests the latest protected helper execution when present; otherwise it
reports the latest issued execution as a possible admission anchor. Issuance is
not evidence that the helper received or executed it. Each repair is a distinct
administrative operation whose generation and prior hash enter the signed request
and execution preimage. New authorization requires current administrative and
project authority. A later generation fences fresh grants for earlier generations.

The node appends previous execution intents rather than erasing them. The helper
independently verifies the latest durable anchor under exclusive locks. An issued
but undelivered generation can therefore be skipped without inventing delivery.
A valid earlier terminal receipt wins over pending repairs: the control plane
accepts its original signed interval, cancels superseded repair operations, and
releases the one failed-copy budget exactly once. Historical receipt acceptance
survives issuer revocation; fresh authorization does not.

Validation includes actual PostgreSQL admission, immutable repair generations,
skipped generation 2, rejection of late generation-2 grants, earlier terminal
precedence, revocation and one-copy accounting. Node tests exercise partial and
undelivered attempts, lost replies, exact helper receipt lookup, preserved intent
history, progress selection and refusal of stale repair selection. These are
source and local fixture results. Installed lab delivery, complete predecessor and
original-source cleanup, final machine accounting and service teardown remain open.

Final affected PostgreSQL repair tests passed: skipped-generation and earlier
terminal precedence (74.373 seconds together). The broader run also passed
one-copy accounting, migration upgrade and HTTP authorization. An earlier run
failed before disposal while constructing a synthetic recovery preparation; the
fixture now derives observation times from the database-issued interval instead
of assuming the Mac and database clocks agree below a millisecond. The isolated
earlier-terminal case also passed before that fixture correction. Node repair
and helper transport subsets passed in the composed tree (7.029 and 0.840
seconds); selected node-agent/vmctl CLI checks passed (0.269 and 0.179 seconds).

### Overlapping issued authority

Disposal repair has no control-plane grant-drain delay. The 35-second delay in
ordinary recovery applies to the original resume authority, not to disposal
repairs. Repair admission prevents fresh authorization of older generations; it
does not revoke a previously signed preparation or execution grant.

The protected helper serializes all disposal generations for the original owner.
A retained preparation holds exclusive lifecycle/workspace locks, so a newer
repair preparation is busy until that session completes, closes or expires.
Execution requires its exact still-live session and unchanged protected prior
progress before it publishes a new execution intent. A closed session or newer
durable generation cannot be replaced by a late older execution. If an earlier
authorized execution completes first, its exact receipt takes precedence. This
is the intended overlap contract, not an assumption that every older grant has
expired. The PostgreSQL repair regression explicitly checks that the initial
disposal grant and preparation are still valid when a later repair is authorized.

Focused overlap evidence: actual PostgreSQL earlier-terminal precedence passed
in 37.703 seconds while asserting the initial disposal grant and preparation
were still valid. An isolated Linux filesystem/process test passed in 1.03
seconds: a newer preparation is busy while the old session lives; after a durable
old-intent interruption, explicit repair succeeds; the old execution refuses both
before and after repair completion. Fixture setup required inert-device creation
and an executable on the same tmpfs as its hard-linked source fixture. Earlier
container setup failures are retained as setup failures, not product acceptance.
