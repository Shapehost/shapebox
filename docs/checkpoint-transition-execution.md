# Historical-to-current checkpoint execution integration

This is an in-progress source integration. No transition admission API, helper
launch endpoint, or node dispatch is enabled by this branch. The isolated retained
legacy checkpoint is not qualified by these source tests.

## Implemented source contracts and consumers

- Distinct transition resume command and machine command v7 preserve the original
  manifest and complete v2 retired-attempt history, the exact target assignment,
  approved policy interval, and full source/current environment evidence.
- Migration 0051 preserves migration 0050's checksum. Admission uses the existing
  immutable resume-attempt allocation for a full additional target copy, with
  separate transition metadata and terminal history. The private transaction
  checks accepted preparation, fresh policy and artifact authorization, current
  qualification, runtime profile, capacity, quota, and complete prior retirement.
- Concurrent identical admission replays produce one operation and allocation.
  Conflicting or stale requests cannot create an operation or release old debt.
- Host projections retain typed transition commands, results, owners, stops, and
  exits. Successor suspension binds the actual target-generation runtime and
  records its exit through the v3 store; no historical generation is rewritten.
- Terminal, disposal, and successor collection commands have distinct typed
  proofs. Warm file-session cleanup v2 includes exact transition ownership for
  the changed-generation hop; ordinary v1 serialization remains unchanged.

## Remaining gates before execution can be enabled

1. Genuine root-owned qualification provenance captured during observation,
   binding full root and lane generations to the exact accepted qualification
   receipt. A JSON document synthesized later is not historical observation.
2. Protected artifact and provenance resolution during bounded helper preparation,
   retained descriptor identities and lifecycle locks, followed by a fresh
   action-specific control-plane grant and immediate prelaunch revalidation.
3. Complete host never-launched retirement, dead-process terminal recovery,
   disposal, successor collection, and final deletion/session cleanup, including
   interrupted-write replay and positive Linux resource verification.
4. Control-plane terminal receipts, exact immutable execution authorization,
   resource accounting and release, typed node delivery, and helper scope checks.
5. Composed focused tests and disposable Linux acceptance for all lifecycle paths.
   Only then can a freshly qualified same-RAM transition receive runtime credit.

A missing historical resource envelope or root-generation preimage is a refusal.
Neither current observation nor administrator approval may fill the historical
fields. The original retained artifact remains intact and charged until an
independently authorized, fully verified terminal cleanup.

## Evidence recorded during implementation

- Native command/terminal interval validation: focused tests passed (0.394s).
- Actual isolated PostgreSQL admission tests: concurrent replay, exact allocation,
  unaccepted preparation, revoked policy, maintenance, stale capability, quota,
  changed request and immutable history passed (4.777s).
- Successor target binding and existing manager admission refusals passed (0.374s).
- The real sparse-payload disk fixture is root-only and **skipped on native macOS**.
  It is not a Linux launch, provenance observation, or terminal execution proof.
