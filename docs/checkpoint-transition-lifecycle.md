# Typed version-3 checkpoint terminal lifecycle

This store layer makes a transition claim capable of reaching a terminal,
collectible state without rewriting it as a legacy owner. It remains disconnected
from live helper execution, CP admission/signing and node dispatch. Those layers
must verify the full privileged receipts and support the typed history before
launching a version-3 attempt.

## Immutable identity and terminal paths

`TransitionOwnership` retains its original manifest hash, full prior version-2
owner, transition proof and resume identity. Optional lifecycle fields are omitted
from a fresh claim, preserving its existing canonical bytes and hash. `ClaimSHA256`
reconstructs that initial version-3 claim identity; it never substitutes a source
or target generation into legacy validators.

- `RecordTransitionRunning` records the exact PID/start/boot/cgroup identity for
  the claimed command. A matching delayed report cannot regress a recorded exit.
- `RecordTransitionExit` requires the real exact exit proof, whether Running was
  acknowledged or the process exited before that acknowledgement. A different
  process or changed receipt conflicts. Exit time cannot predate the source exit
  or the latest predecessor retirement.
- `RecordTransitionUnlaunchedRetirement` accepts only a still-claimed attempt with
  no runtime or exit. `TransitionResumeRetirement` binds the initial claim hash,
  privileged receipt hash, quarantine hash, retained copy budget and retirement
  time. It cannot reclassify a running or exited attempt as never launched.
- `RetireTransition` requires every prior retired-copy disposal reference. A
  real-exit attempt needs no fabricated failed-copy disposal; a never-launched
  attempt additionally requires the exact current retirement disposal reference.
  The complete reference set is persisted in the terminal owner and immutable on
  replay. No exit is invented for a never-launched attempt.

Each update uses the existing cross-process store lock and atomic file/parent
sync sequence. Replays sync the parent directory before acknowledging a prior
ambiguous write. The store validates identity, integrity and ordering; the
privileged caller must verify liveness, actual fencing, signatures and physical
quarantine disposal. Hash-shaped references alone do not establish those facts.

## Collection and metadata

`CollectTransition` takes the exact terminal owner hash. It verifies the original
checkpoint bytes before creating a durable version-3 collection intent, pins the
checkpoint directory and all five file identities, and prevalidates every
surviving entry before unlinking. It removes only those entries, syncs after each
unlink and directory removal, then writes an immutable
`TransitionCollectionReceipt`. Partial absence is accepted only with the same
validated durable intent. Replaced files/directories, unknown entries, changed
owner proof and cancellation fail closed. Exact receipt replay never creates a
new collection timestamp.

The collection intent and receipt use the established metadata filenames with
a distinct version-3 schema. Legacy readers reject them. The permanent ownership
file and original transition history survive payload collection and prevent
republishing the same checkpoint ID.

`ReadTransitionOwnershipMetadata` preserves conservative accounting/fence
discovery during partial collection or payload damage. It does not hash or prove
payload availability. `ReadTransitionCollectionMetadata` requires the exact
terminal owner and absent payload directory. Neither method authorizes restore
or independently releases control-plane reservations.

## Remaining integration gates

This slice does not implement a second transition after a version-3
never-launched attempt, successor suspension, cross-checkpoint lineage, warm
session/file cleanup, host quarantine disposal or CP receipt/accounting delivery.
Those consumers must explicitly support these proofs or continue rejecting them.
Do not enable live dispatch based on this store slice alone. Native Linux fault
validation, complete typed helper/CP integration and installed same-RAM acceptance
remain separate requirements.

## Tests

The focused suite covers all three terminal forms (Running then exit, real exit
before Running acknowledgement, never launched), exact replay, unchanged claim
identity, complete disposal requirements, substituted process/receipt/claim
identities, predecessor time ordering, canceled updates and damaged-payload
metadata without restore readiness. Collection tests terminate actual subprocesses
at intent persistence, partial unlink, pre-directory removal and directory
absence, then reopen and complete the same intent. Further cases reject file and
directory inode substitution, unknown entries and cancellation.

These local process tests do not simulate power loss. Installed Linux and
end-to-end lifecycle acceptance are not claimed by this document.

Native macOS validation on the final implementation:

- `go test -race ./internal/checkpoint -run '^TestTransition' -count=1` passed in 24.267 seconds, including existing claim process-crash tests and the new lifecycle/collection cases.
- `go test ./internal/checkpoint -run '^Test(Ownership|ResumeDisposal|Collection)' -count=1` passed in 9.037 seconds.
- The initial lifecycle run rejected a test disposal ID that reused the source suspend ID. The fixture was corrected to use a fresh ID; the production identity refusal remains unchanged.
