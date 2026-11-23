# Same-host checkpoint retry after a helper upgrade

Status: proposed protocol; no compatibility override, implementation, installed
acceptance, or permission to resume an existing retained checkpoint is supplied
by this document. Source reviewed: `804738d` on
`codex/network-retention-integration` (PR213 composition). The recovery-only
retirement/disposal delivery being developed separately does not grant resume
capability. This proposal is a bounded addition to M5-02/03, not M5-06 cross-host
recovery or closure of the M5 reliability gate.

## Decision

Introduce an explicit, immutable **checkpoint execution-environment transition**
for a single checkpoint and a single newly allocated resume attempt. Its source
is the original recorded node generation; its destination is an honestly
observed, freshly qualified current generation. The first supported change set
is a reviewed helper executable upgrade and/or recreation of the helper's
otherwise equivalent delegated cgroup on the same host and boot. Keep the full
RAM/device compatibility record exactly equal. Do not rewrite a manifest,
historical command, accepted qualification, fleet identity, or generation hash.

This is necessary because execution-environment identity and RAM compatibility
answer different questions. A new helper or cgroup inode changes the former;
that change alone does not establish either compatibility or incompatibility
of the RAM image. An administrator-approved helper protocol policy, independently
verified current resources, fresh qualification, complete ownership history and
fresh per-attempt authorization are all required to bridge the identities.

The initial path is restricted to `resume_retryable` after a typed
never-launched retirement, with a complete bounded attempt chain and no current
runtime. It does not replay a checkpoint whose guest has already continued.
Extending it to an ordinary never-attempted suspended checkpoint is a separate
reviewable admission change. An ambiguous launched attempt must first take its
own existing typed containment/retirement path; this transition cannot assert
that a VMM never ran.

## Current source boundaries

- The implementation plan's “Restore transaction” and “Compatibility and
  rollback policy” require exclusive execution, authenticated artifacts, exact
  tested stack compatibility, immutable memory lifetime and no silent cold-boot
  fallback. A checkpoint that has continued is not a routine retry source.
- `internal/hostruntime/generation.go` binds the helper executable, resource
  envelope, delegated cgroup device/inode, runtime artifacts, preflight policy,
  profile and workspace identity into `HostGeneration`. It explicitly says that
  generation is not a migration-compatibility guarantee.
- `internal/hostruntime/checkpoint_backend_linux.go` freshly observes
  architecture, host/boot, kernel, CPU/microcode, Firecracker/jailer versions and
  device layout. The backend requires exact equality with the manifest's
  `Compatibility`. Artifact binary hashes are separately bound by source/profile.
- `internal/localhelper/runtime_checkpoint.go:checkpointAuthority` currently
  requires the observed generation to equal `Manifest.Source` generation, then
  checks exact runtime shape and all source artifact hashes. This prevents an
  upgraded helper from silently executing historical authority.
- `internal/machines/checkpoint_resume.go:checkpointResumeEligible` requires
  current Ready qualification, current artifact policy and exact command/node
  generation. Resume copies historical command fields, so requalification alone
  is insufficient to authorize a retained source under a new generation.
- `internal/hostruntime/persistent_checkpoint.go` and
  `internal/checkpoint/ownership.go` require a new resume identity's node
  generation to equal the original source. Version-2 retry preserves that rule;
  its explicit history only permits the next bounded machine generation.
- `docs/architecture/active-fleet-qualification.md` and
  `internal/hostruntime/qualification_lane.md` require honest derived lane
  profile/workspace identities and a full new qualification. A qualification
  lane and a tenant fleet root are not interchangeable objects. This proposal
  must retain their existing distinct profile/root bindings.

Changing only the helper handler would leave CP, command validation, ownership,
projection and subsequent lifecycle contradictory. Removing the generation
comparison, restoring a stale generation into heartbeat, or replacing source
fields with current values is not an implementation of this protocol.

## Required evidence and permitted differences

The [retained13345 audit](reports/retained-13345-transition-gate-2026-11-16.md)
found an actual accepted legacy qualification without the required resource
envelope. That checkpoint must fail this contract; successful retirement does
not make its historical evidence complete. Fresh supported acceptance must capture
the full original observations before execution, not reconstruct them afterward.

Capture both full generation preimages and their existing hashes; a pair of
opaque hashes cannot establish an allowed difference. Historical input must be
root-protected accepted CP/helper evidence, not a user-supplied reconstruction.
If the historical preimage or its provenance is unavailable, refuse this path.
The exact current generation and effective generation schema must also be
supported; unknown fields or future versions fail closed.

| Field group | First transition policy |
| --- | --- |
| Node identity, machine identity, checkpoint ID, manifest hash | Identical historical identity; current mTLS for the same node |
| Host machine identity, boot ID, architecture, kernel | Exactly unchanged; no reboot or cross-host exception |
| CPU/features/microcode; Firecracker/jailer version and binary digest | Exactly unchanged |
| Guest kernel, initrd, root/base data image hashes; device/network layout; vCPU/RAM/disk shape | Exactly unchanged, independently rehashed/observed; no resize |
| Original checkpoint root/data/memory/state | Original manifest hashes and lengths, immutable verified payloads; no recapture or conversion |
| Fleet root, owner workspace, storage filesystem/device/inode, child profile | Original protected ownership bindings preserved; no move/adoption based on filename |
| Qualification lane | Explicitly mapped to the same protected fleet owner; fresh actual lane qualification, never substituted for the root identity |
| Helper executable and helper-dependent artifact/envelope executable fields | Only exact old/new digests covered by a reviewed administrator policy; no arbitrary wildcard/version-range approval |
| Delegated helper cgroup device/inode | May change only with exact recorded old identity, verified old-runtime fencing and actual new delegated hierarchy/controller/limit/ownership validation |
| Preflight policy, envelope limits, isolation policy, network mode | Unchanged in this first policy; helper-dependent digest subfields may change only where explicitly enumerated and all other fields remain equal. The one enumerated subfield is the preflight node-agent pin: the version 2 preflight digest hashes a pin that is exactly the running helper's own release as a fixed `self` marker, so a self re-pin A→B keeps the digest while `HelperSHA256` A→B stays gated by the exact policy pair ([preflight digest](m5-transition-preflight-digest.md#6-the-implemented-contract-b)) |

A helper upgrade policy identifies the old/new binary digests, audited snapshot
load, journal interpretation, prepare-before-start, fencing and readiness
contracts, supported schemas, and the evidence used to approve that exact pair.
It is root/admin controlled and revocable. A project writer cannot choose an
arbitrary hash and thereby certify compatibility. Hashes prove byte identity;
they do not retrospectively prove which inode was executed. Any historical
execution attestation states its evidence basis explicitly.

Cgroup recreation requires more than absence of the parent pathname. Under
exclusive fleet activity and workspace locks, reconcile every affected source,
retired attempt and any other retained owner beneath the old delegated root.
Use protected exact PID/start/boot/cgroup identities and typed terminal receipts;
unknown live leaves, absent required attestation, unrelated live tenants or
incomplete fences reject the transition. Retain historical cgroup identities in
all old proofs. Verify actual new delegation, controllers, limits and service
identity; record the new root's device/inode. No PID adoption or blanket kill,
account removal, firewall flush, cgroup deletion or old-registry replacement is
part of transition approval.

## Proposed typed protocol

Names and wire versions below are design placeholders to freeze before coding.
Use separate types rather than making legacy `Valid` comparisons optional.

1. **Inspect and prepare.** A current authenticated node requests an explicit
   read-only compatibility preparation for one checkpoint, expected ownership
   revision/hash, complete retirement history and an exact admin policy. The
   helper locks the retained owner/fleet, validates source exit and every attempt
   fence, verifies immutable artifacts, observes current compatibility and full
   generation, and verifies the exact old/new policy difference. Preparation is
   bounded and cancellation-aware; it creates no launch, consumes no checkpoint
   claim, and marks neither Ready nor Running. Expensive multi-GiB verification
   uses a bounded prepared session with pinned descriptors; it must not be forced
   into a 30-second mutation grant.
2. **Accept transition and admit attempt.** The CP validates current certificate,
   project writer plus platform-admin policy approval, original immutable
   checkpoint/ownership/receipts, current qualification and artifact policy,
   node/pool eligibility and capacity. Under node/machine/checkpoint locks it
   records an immutable transition row and allocates one new operation,
   assignment and machine generation. The row binds source and target
   generations, old/new full-evidence hashes, policy/revision, checkpoint/manifest,
   expected ownership revision/hash, complete predecessor chain and preparation
   digest. Reserve CPU/RAM and one full new-copy budget before execution; retained
   checkpoints and partial copies remain charged by existing rules.
3. **Authorize the exact attempt.** Use a distinct transition-resume grant scope
   with at most the existing 30-second mutation lifetime, bound to the full new
   command hash, current destination generation, node, operation, transition hash
   and prepared-session observation. Preparation permission is not mutation
   permission. The CP rechecks actor membership, policy revocation, qualification,
   current generation and current assignment before signing. Old ordinary resume
   grants continue to fail under the upgraded helper.
4. **Claim and launch.** The helper independently verifies current generation and
   exact approved diff again; FD/name/metadata revalidation must detect changes
   since expensive preparation. It validates CP authority before and after slow
   work. Persist a permanent local transition/attempt fence and typed ownership
   claim atomically under the existing store/fleet locks before cloning or
   starting the VMM. Use a durable ordered transaction with exact repair for a
   crash between records, never a rollback to a claimable old revision. Resume
   still uses original memory/state, exact same CPU/kernel/Firecracker/device
   compatibility, fresh writable disk clones and the current actual cgroup.
5. **Complete or reconcile.** Store new runtime proof with actual current
   generation/cgroup, preserving original source/manifest and transition history.
   Completion must match the admitted operation and authorized transition; mark
   Running only after the ordinary guest recovery/readiness checks. Lost ACK or
   helper/node restart queries the exact durable result first. A published result
   is immutable even after grant expiry; retrieval creates no launch authority.
   An incomplete transaction repairs only the same operation under newly issued
   current authority and fresh preparation. It cannot allocate another attempt
   until typed never-launched retirement or an appropriate actual runtime exit
   proves the old attempt's terminal state.

Preparation sessions must outlive a successful HTTP response, expire promptly,
and release all locks/descriptors on cancellation, abandonment, helper shutdown
or one-use consumption. A helper restart loses the in-memory session and requires
fresh preparation; immutable intent/receipt records remain authoritative.
Policy or generation changes invalidate unused execution authority. A completed
transition/receipt remains historical evidence when its policy later expires;
expiry never reclassifies a running guest as absent or releases its holds.

## Ownership and lifecycle schema

Keep all existing version-1 and version-2 canonical bytes and validators intact.
Add an explicit versioned ownership/attempt form for the new transition path,
with a per-attempt transition reference in addition to the existing predecessor
retirement reference. Bind target `ResumeIdentity.NodeGenerationSHA256` to the
new destination; original `Manifest.Source.NodeGenerationSHA256` remains old.
Validate the complete contiguous history, uniqueness, operation/assignment
binding, existing maximum 16 retired attempts and maximum generation 1024.
Neither source+N arithmetic alone nor a shared NodeID authorizes a transition.

A pure validator must distinguish historical source identity, the current
attempt's execution identity and transition proof. Do not temporarily overwrite
node-generation fields and pass the object through legacy validation. Store
claims must compare the exact local ownership revision/hash and immutable
transition reference; reject competing claims and stale operation replay before
any allocation. Later retry after another never-launched failure carries the
existing chain and requires fresh destination approval for its new operation.

Every reader of ownership must explicitly understand or reject this new version:
projection, admission/replay, stop/exit recovery, suspend/discovery, guest session
and file warm-cleanup lineage, prelaunch retirement, quarantine disposal,
collection/integrity checks, local import/export and reboot-retirement inventory.
An upgraded attempt's next checkpoint records its actual new source generation
and runtime, with a typed causal link to the original checkpoint transition.
Full cleanup must release only the proven terminal attempt/copy budgets and
retain original journals, source proofs and permanent fences. A new generation
must not bypass old retained-root reboot fences. Unsupported paths return an
explicit recovery-required error rather than coercing the state into v1.

Do not broaden ordinary starts or requalify the node through recovery-only
retirement/disposal delivery. Fresh qualification for this path is an explicit
separate step with its existing capacity reservation and cleanup gates. If
retained state prevents honest qualification, the resume path remains blocked;
this proposal supplies no qualification exemption.

## Implementation slices and tests

1. Freeze DTOs, canonical hashes, allowed-diff validator and admin policy format.
   Unit tests vary each prohibited field independently, reject unknown versions,
   missing historical preimages, false lane/root mappings, unsupported helper
   pairs, policy revocation and forged current observations. Unchanged legacy
   cases retain byte-for-byte hashes and behavior.
2. Add CP transition/attempt persistence and strict admission/signing. Choose the
   next migration only after coordination with the owning schema branch; no
   migration ID is reserved by this document. Actual PostgreSQL tests cover
   concurrent admission, same-key replay, expired/revoked/demoted authority,
   wrong node/manifest/history, capacity and all-copy accounting, complete
   receipt replay, and failed-attempt retirement before another admission.
3. Add explicit store version, local transaction/fence and prepared helper
   executor plus scoped API/node/CLI plumbing. Native Linux fault tests terminate
   the process at every durable fence/claim/clone/prepare/start/receipt boundary.
   Exercise lost replies, fresh-session exact repair, changed file/inode/cgroup,
   cancellation, deadline, resource contention and actual two-owner isolation.
   Prove an old valid signed grant never launches after transition.
4. Extend every listed lifecycle reader before claiming an end-to-end path.
   Test real successor suspension, generation-bound guest/session renewal,
   warm-file cleanup, failed-retry retirement/disposal, historical collection and
   final cleanup with exact reservation deltas. No skipped unsupported cleanup
   can be reported as completion.
5. Installed bounded acceptance: preserve a known in-memory process marker and
   disk/checkpoint hashes, record the historical helper/generation, stop only
   proved owned services, install the exact reviewed helper, recreate/verify its
   delegated cgroup if necessary, perform fresh qualification and explicit
   transition, then resume the same RAM. Verify original process/guest identity,
   disk state, new runtime/cgroup identity, network recovery, stale-grant denial,
   exact single ownership, complete cleanup and independent parent/peer
   preservation. Capture negative tests for changed kernel/CPU/Firecracker,
   reboot, resize, wrong workspace, unknown prior runtime and changed checkpoint.

Each slice needs final-source review and proportional local/native/PG checks.
Source merge, tested protocol and installed same-RAM acceptance are separate
facts. The current retained run remains held until these conditions are met;
no source-only design assertion proves its current compatibility or authorizes
its execution. Explicit cold recovery remains a separate user-visible action
that acknowledges process loss, not an automatic fallback.
