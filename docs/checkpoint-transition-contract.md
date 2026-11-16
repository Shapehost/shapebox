# Checkpoint transition contract: pure validation slice

This implements only the DTO and allowed-difference boundary of the
[helper upgrade design](checkpoint-helper-upgrade-compatibility-design.md).
It adds no API, signer, ownership format, migration, policy loader, preparation
session, runtime override or resume path. Existing HostGeneration hashes,
legacy command validation and ordinary checkpoint authority remain unchanged.

Public names in `internal/hostruntime/checkpoint_transition.go`:

- `CheckpointTransitionPolicy`: version 1, exact source/target helper digests,
  policy ID, audited contract and evidence digest, optional delegated-cgroup
  recreation, and an explicit validity interval. `ValidAt` is separate from
  historical shape validation. Revocation and administrator approval require
  the future protected policy source.
- `CheckpointTransitionEnvironment`: full fleet-root and qualification-lane
  generation preimages, root-to-lane binding evidence digest, provenance digest,
  and full observed checkpoint RAM compatibility.
- `CheckpointTransitionEvidence`: node/checkpoint/manifest and expected ownership
  bindings, original and target qualification-generation hashes, policy digest,
  and both complete environments. `SHA256` commits to the complete DTO.
- `ValidateCheckpointTransitionDiff`: pure shape/difference validation. Success
  establishes only that the supplied preimages differ within the exact policy.

Both generations must contain complete resource envelope, artifact, runtime
shape, preflight-policy and nonzero cgroup/workspace identity fields. Root and
lane have distinct profiles/inodes on the same filesystem; their host, helper,
cgroup, policy, artifact and envelope observations must agree. Their shape and
profile remain distinct and are compared against their own historical role.
The source/target qualification hashes must equal their supplied preimages and
must differ. Missing historical data is rejected, never synthesized from the
current generation.

Only helper digest, `Artifacts.Helper`, `ResourceEnvelope.NodeExecutableSHA256`
and, with explicit permission, delegated-cgroup device/inode may change. The
validator compares copies with those enumerated fields excluded; it never edits
input, rewrites historical identity, feeds a normalized identity through a
legacy validator, or generates execution authority. Every other generation
field and every RAM compatibility field must remain equal. Helper-pair policy
also permits an explicit same-helper/cgroup-only change, but an identical source
and destination generation is not a transition.

The caller must separately resolve both provenance hashes and both root-to-lane
binding references to protected authenticated evidence. Matching hash syntax,
host fields, filesystem numbers or profile names do not prove an authentic
relationship. The validator cannot prove current artifact contents, original
execution provenance, old-runtime absence, current cgroup delegation, fresh
qualification, current membership, policy approval/revocation, ownership closure
or available capacity. It must never be used as a replacement for those gates.
Policy time must be checked with `ValidAt` at admission and signing; historical
receipt decoding must not reinterpret expiration as absence of a runtime.

The next integration slice must bind these DTOs to the exact original manifest,
CP history, current full qualification and immutable one-attempt transition.
Only then can a distinct short-lived execution grant and explicit new ownership
format be implemented. Recovery-only retirement/disposal delivery remains
independent and cannot call this validator to enable ordinary execution.

Validation covers exact helper pair, cgroup-only/helper-only transitions, input
immutability, each prohibited top-level generation field, every non-helper
artifact field, resource-envelope categories, every RAM compatibility field,
missing provenance/binding/preimages, foreign policy/generation pins, lane alias,
unknown schema/contract, no-op transition and policy validity boundaries.
Legacy generation-change and checkpoint-generation refusal tests are run with
these tests. No runtime compatibility or installed acceptance is claimed.
