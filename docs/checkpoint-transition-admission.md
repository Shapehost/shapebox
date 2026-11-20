# Checkpoint transition authority and admission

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

Current slice: migration 0050 and store methods record policy approval, protected
evidence approval and node acknowledgement. There are no HTTP routes, node queue,
execution grants, new assignments, machine-state changes or resource releases.
The version-3 store claim remains disconnected from live execution.

## Policy and preparation implemented here

`ApproveCheckpointTransitionPolicy` requires a platform administrator, an exact
pool and a complete `CheckpointTransitionPolicy`. It persists the immutable
helper-pair policy and audit reference under an exact idempotency key. Revocation
is a separate immutable row and cannot reactivate or rewrite the historical
approval. Both policy and preparation issuers must remain enabled platform
administrators for a new preparation or acknowledgement.

`PrepareCheckpointTransition` requires an administrator who also has project
write access. The administrator approves the complete historical/current
evidence, including provenance and root-to-qualification-lane references, only
after resolving them against protected records. This is an explicit attestation;
a syntactically valid digest is not proof of its provenance. The CP additionally
checks the pure exact-diff contract, source manifest and complete retry ownership,
the terminal never-launched retirement, unchanged current failed attempt,
historical accepted qualification preimage, freshly Ready target qualification,
pool, capacity maintenance status and target artifact policy. Pending collection
or quarantine disposal prevents preparation. The stored preparation expires in
nine minutes, below the ten-minute database ceiling.

`AcceptCheckpointTransitionPreparation` authenticates the existing node
certificate, binds its node ID and exact evidence hash, and rechecks the original
issuers, policy revocation/expiry, current generation, qualification, artifact
approval and checkpoint state before recording an immutable acceptance. Exact
acknowledgement replay also requires current authority. Replaying the admin
preparation creation returns its historical row, including expired/revoked rows;
that read does not restore execution eligibility.

Node acknowledgement alone does not establish that the privileged helper has
performed expensive pinned-artifact verification. The future prepared helper
session must independently verify the same evidence, inode bindings, old-runtime
fences and current delegated resources. Admission and execution must use that
fresh session rather than treating this database acknowledgement as a launch
permission.

Policy, revocation, preparation and acceptance rows cannot be updated or deleted.
Migration 0049 and its checksum are preserved. The new schema does not reinterpret
any historical checkpoint, disposal or allocation row.

## Next admission transaction, not enabled yet

The next command must be a distinct transition-resume action/type. Do not copy a
historical command and replace its generation before calling legacy validators.
A project writer supplies existing preparation/policy identities; the CP loads
all authoritative records and repeats the checks above. Under the established
idle/idempotency, project quota, node, capacity, machine and checkpoint lock order,
it allocates one operation/assignment and contiguous generation, records the
immutable source-to-target proof and command, and reserves CPU/RAM plus one full
additional copy budget. All retained checkpoints and undisposed copies remain
charged. Same-key replay returns the same immutable attempt. Policy revocation,
current certificate/qualification changes, lost membership or competing claims
prevent new authority.

No launch route may be registered until version-3 runtime, exit, retirement,
disposal, successor checkpoint, warm session/file cleanup and final collection
readers have explicit support and fault tests. Future execution grants use a
separate scope and bind current target generation, exact attempt/transition and
fresh prepared session. Every new signing call rechecks the current authority;
receipts remain historical facts after expiry. Full cleanup requires typed
terminal proof before accounting release.

## Validation boundary

Integration tests exercise full source/target generation fixtures, ordinary
suspend/resume plus typed never-launched retirement, policy/preparation replay,
changed-key refusal, mTLS acknowledgement, issuer demotion/disablement, node or
qualification drift, artifact revocation, maintenance and immutable history.
They compare machines, machine holds, attempt history, operation count and outbox
before/after to reject accidental admission. A separate 49-to-50 migration test
preserves historical resume/retirement/disposal rows and all old checksums.

Compilation and migration unit tests pass locally. Actual isolated PostgreSQL
execution passed both preparation tests and seven authority subcases: 0.72 seconds
for authority/replay/no-admission, 4.25 seconds for freshness/refusal cases, package
5.142 seconds. The 49-to-50 preservation test passed in the coordinator's earlier
run in 1.20 seconds (migration package 1.444 seconds); its source was unchanged.

Initial fixture runs failed before transition preparation: requested capacity
exceeded the declared resource envelope, then an explicit template lacked its
profile hash. The corrected fixture uses matching capacity, explicit template
and capability pins, and a profile-bound runtime observation. Production checks
were not relaxed. Original failure logs remain preserved alongside the corrected
run (`checkpoint-transition-corrected-fixture-pg.log` in protected local tools).

Installed helper verification, admission, runtime transition and same-RAM
acceptance remain open.
