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
