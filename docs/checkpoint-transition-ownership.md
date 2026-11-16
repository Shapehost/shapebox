# Durable ownership fence for an execution-environment transition

This is a store-only implementation slice. The follow-on [typed lifecycle](checkpoint-transition-lifecycle.md) adds terminal and collection methods. Neither enables a control-plane,
helper or node resume path. The [transition policy contract](checkpoint-transition-contract.md)
and [upgrade design](checkpoint-helper-upgrade-compatibility-design.md) define the
separate authority and compatibility gates.

`ResumeTransitionProof` binds the checkpoint manifest, canonical prior ownership
hash and revision, historical and target node generations, policy/evidence
references, immutable transition ID, and the next operation, assignment, epoch
and machine generation. It intentionally omits the command hash to avoid a
command/proof hash cycle. The accompanying `ResumeIdentity` binds the actual
command hash. Policy and evidence hashes are integrity references; callers must
resolve authenticated records, check current qualification and revocation,
verify exact permitted environment differences, fence old runtimes and obtain
fresh execution authority. This store API does not grant those permissions.

`ClaimTransitionResume` accepts only a valid version-2 `resume_retryable` owner
with the complete bounded never-launched retirement chain. It checks exact RAM
compatibility and the next contiguous attempt identity, then replaces the
ownership file atomically under the existing cross-process store lock. Version-3
`TransitionOwnership` embeds the unchanged prior record, immutable transition
proof and actual resume identity in phase `transition_claimed`. The file and
parent directory are synced before a fresh success is returned.

The claim itself is the permanent attempt fence. After an ambiguous error or
process crash, the same proof and identity replay as `fresh=false` if the rename
occurred, with a directory sync before acknowledgement. A competing command,
operation or proof conflicts. A pre-rename crash leaves the prior owner intact
and the exact retry may make a fresh claim. Temporary files left by a terminated
process are not treated as authority or removed by this slice.

The version-3 reader requires canonical JSON and rejects unknown fields. Existing
version-1/version-2 serializers and validators remain unchanged. Ordinary
ownership, projection, claim, retirement and collection readers reject version 3;
they do not reinterpret it or delete its memory payload. Typed store running/exit, never-launched retirement and final collection are
implemented in the follow-on lifecycle layer. Host receipt verification, successor
checkpoint and guest/file cleanup integration still must be implemented and
tested before wiring this claim into a live executor.

## Validation

Focused tests cover exact replay and retained historical bytes, changed
manifest/prior revision/prior hash and attempt bindings, unknown version-3 fields,
legacy-consumer refusal, canceled or incompatible claims, injected persistence
errors, independent-store competing claims, and actual subprocess termination
before rename, after rename and after directory sync followed by store reopen.
These local process tests are not power-loss or installed Linux acceptance.

Local validation on the completed slice:

- `go test ./internal/checkpoint -run '^TestTransitionClaim' -count=1`: passed in 8.584 seconds.
- `go test -race ./internal/checkpoint -run '^TestTransitionClaim' -count=1`: passed in 11.943 seconds.
- `go test ./internal/checkpoint -run '^Test(Ownership|ResumeDisposal)' -count=1`: passed in 3.318 seconds.

These are native macOS tests. They include actual process termination, but do not
establish native Linux filesystem crash behavior, power-loss persistence, or
installed-runtime acceptance. No migration, control-plane admission or runtime
execution path changed.
