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

`vmctl user checkpoint-ordinary-resume-dispose` uses an authenticated operator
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
passed in 0.645s; protected vmctl input checks passed in 0.639s. Native HTTP
compiled but selected no tests; only its actual PostgreSQL run receives HTTP
integration credit.

```sh
go test -tags=integration ./internal/machines ./migrations ./internal/httpapi -run 'TestOrdinaryResumeDisposal|TestOrdinaryRecoveryAccounting|TestOrdinaryResumeRecoveryUpgrade' -count=1 -v
go test ./internal/hostruntime ./internal/executiongrant -run 'TestOrdinaryResumeDisposal|TestCheckpointGrantsFence' -count=1
go test ./internal/userclient ./cmd/vmctl -run 'OrdinaryDisposal|RetirementInput' -count=1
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
