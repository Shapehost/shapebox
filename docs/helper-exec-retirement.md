# Helper exec retirement

The helper protocol retires original completed v2 exec results in batches of at
most 64. It keeps the existing limit of 1,024 live identities per stable fleet
owner. Warm restore and generation changes do not create a new owner budget.
Legacy journals, unknown outcomes and results produced before this protocol
remain retained. This is bounded reclamation, not unlimited admission throughput:
unresolved or still-replayable work can still fill the existing budget.

`guestexec.Result.retirement_version: 1` is emitted only for a completed v2
execution. Before returning that result, the helper durably saves its original
result digest and command/window binding in a compact terminal sidecar. Private
stdout/stderr expiration retains that digest; an expiry tombstone cannot establish
retirement eligibility. A crash after result persistence but before sidecar
persistence permits reconstruction from the original protected result. Legacy
result bytes and hashes omit the new field.

The immutable retirement command binds the stable owner, node generation, serial
sequence, monotonic rejection floor, and sorted exact execution/result entries.
A distinct signed `linux_guest_exec_retirement` grant authorizes this command.
An exec grant cannot retire records; a retirement grant cannot execute commands.
Renewal signs the same command identity, including after response loss.

A new batch requires every entry's replay window and private retention to have
expired. The floor cannot exceed the helper's current time minus 30 minutes.
Under its lifecycle mutex and owner lock, the helper validates the complete batch
and persists its pending command and rejection floor before unlinking anything.
Exact pending replay can finish partial removal. Foreign commands and altered
remaining files fail closed. Completion persists a receipt only after journal
directory fsync. Metadata consists of one state file and one fixed atomic-write
pending file; an invalid partial pending write requires explicit recovery.
Completed exact replay returns the same receipt without new execution or removal.
The next serial batch may retain the same floor to collect more than 64 results
from a single timestamp. Floors never decrease, including after clock rollback.

New execution refuses an unfinished retirement and rejects collected windows.
Lifecycle cleanup refuses unfinished retirement. Forwarding drain verifies only a
completed owner-bound retirement with all its named files absent, and validates
terminal sidecars against retained intent/result or exact expiry evidence.

Integration must preserve this ordering:

1. Control plane accepts the original marked helper result.
2. Control plane persists one immutable batch for that owner and issues its grant.
3. Helper returns the durable retirement receipt.
4. Control plane accepts that exact receipt before collecting its execution rows.
5. Node persists accepted retirement evidence before collecting its inbox entries.
6. Node acknowledges its durable collection before the next owner batch replaces
   the prior command and receipt.

The helper implementation alone does not establish the control-plane/node steps.
Those require their matching integration and migration. Existing disk qualification
bundles with permanent-journal accounting remain separate. A sustained network
harness must count cumulative per-owner requests and exact retirement receipts;
its previous invariant of exactly one net new intent per request is incompatible
with concurrent retirement. Do not disable retirement or remove network probes to
claim the sustained gate passed.

Local validation covers the portable contract and grant scope separation. Linux
root tests use a fake VM backend and protected files under `/run`; they cover
partial removal/replay, temporal refusal, legacy/unknown retention and 17 batches
of 64 executions under one owner. Cross-compilation is not execution evidence,
and these tests do not establish real microVM or sustained network acceptance.

## Recorded Linux contract execution

On 2026-11-15, root executed the static Linux ARM64 hostruntime test binary built
from `98bc16fcbf71a4f49c22275e7a8a72a41a2e2261` in an isolated root test container.
All five selected tests passed: partial-removal replay, legacy/unknown retention,
17 bounded batches totaling 1,088 executions, premature-floor rejection, and
monotonic transitions. The repeated-batch test took 0.16 seconds. Existing
containers were preserved and the owned test container was removed.

Binary SHA-256:
`092aa6d917f330c3d99c57e5fddd809a191b1b601ab0733797aaca6554568320`.
Local evidence is under
`~/.local/share/agents-cloud-helper-retirement-98bc16f-ydflosxm/`:
`result.json` records the source, binary digest, zero exit status and container
cleanup; `linux-root.log` records the five passing tests. This proves the isolated
Linux filesystem contract only, not live helper rollout, CP/node integration or
microVM/network acceptance.

Independent review of the foundation identified two durability defects: replay
could acknowledge a renamed state without retrying a failed directory fsync, and
an existing empty state directory could be interpreted as a fresh floor. Both
were fixed and independently reviewed at
`33509cc3b4f75665a0c067c5386bbdc97749cf59`, with no remaining blocking findings.
Retirement directory inventory is also bounded.

Root then executed all seven selected Linux ARM64 tests at that revision,
including injected post-rename fsync failure/replay and missing-state refusal.
All passed; the 1,088-execution test again took 0.16 seconds. Binary SHA-256 was
`63566918982326ad44b1691388bda8a5e282ca74420911be5dada760877eb01e`.
Final evidence is in
`~/.local/share/agents-cloud-helper-retirement-33509cc-40lzmloy/result.json` and
`linux-root.log`. Existing containers were preserved and the owned test removed.
The earlier evidence remains retained; neither run constitutes live integration
acceptance.

## Cumulative owner frontier

The follow-up command binds `retired_before`, and its receipt binds
`retired_count = retired_before + len(entries)`. The first batch starts at zero;
every later batch must start at the previous receipt's exact count. Counts are
bounded by 2^53, checked before addition. These are cumulative executions removed,
not generation counters or a replacement for the unchanged live-identity cap.
The new command hash includes the frontier even at zero; deploy the matching
CP/node/helper contract together, with no migration claim for older in-flight
retirement commands.

Root executed the seven Linux ARM64 tests at
`80e7b1f07f0d580cba59c0baed91fad47c65d859`; all passed, including exact cumulative
counts through 1,088 executions. Binary SHA-256:
`4357c52bec6e4b3ec566a3ff745db84d56d7cc1feae3874e1d664588b182defd`.
Evidence is under
`~/.local/share/agents-cloud-helper-cumulative-80e7b1f-3ur9kfnu/` in `result.json`
and `linux-root.log`. Existing containers were preserved and the owned test
removed. The concurrent frozen disk qualification run contains none of this
retirement implementation and retains independent evidence.

The receipt-aware harness module samples helper state before and after counting
live intents, retrying boundedly while retirement changes that state. Each
successful exec must add exactly one to `live_intents + retired_count`, even if
several batches completed between observations. It refuses owner changes,
unproven deletion, unexpected growth, missing/foreign receipts and counter
regression. At the live cap it waits within the existing run deadline for typed
retirement to free capacity. Callers must allocate their v2 request identity only
AFTER this capacity wait so the five-minute admission window does not expire.
The module does not remove probes or automatically retry an uncertain execution.

The combined network fixture selects receipt-aware accounting automatically when
`checkpoint_network_config` is supplied. The disk-only fixture keeps its existing
per-owner reservation contract. Network mode also observes actual CP project/node
exec counts, the UID-protected node inbox and the CLI's retained request count
under its existing compaction rules. Initial foreign execution history is refused.
The observer does not delete files or advance floors. It leaves 32 CLI request
slots for lifecycle operations and waits for the actual CP/node limits to permit
another execution; helper reclamation alone is not treated as CP/node collection.
Capacity counts are included with the helper budget progress evidence. Waiting is
bounded by the original run deadline with the CLI's125-second allowance reserved.
Exhaustion retains the run's failure evidence; no execution is restarted.

Lifecycle admission can race background retirement after a capacity observation.
The network harness therefore retries only the explicit product response
`exec_retirement_pending` with `admission_status: not_admitted` and
`retryable: true`. HTTP requires status409; CLI requires exit75, empty stdout and
one exact JSON stderr envelope. It preserves the same request name/body and the
original deadline. Generic conflicts, transport failures, partial output and all
guest exec failures remain failures, with no automatic execution retry. The
matching product diagnostic must establish transaction rollback before emitting
this envelope. This is admission coordination, not replaying an uncertain guest
command.
