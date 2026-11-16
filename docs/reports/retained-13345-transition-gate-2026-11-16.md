# Retained13345: historical evidence is insufficient for upgrade transition

A read-only inspection of the original retained database confirms accepted
qualification `33121febace5114dba09f86a5b4848e5`, receipt SHA256
`1a4c488c9610df3d0f708f16ae28727388d6139f4a4f53af90a4afaa90696275`, binds generation
`35dd3742e7826ad9ce1d349b3d87a4ec569a104686565121fbbaccd010c69c1b` without a
`resource_envelope`. The original helper configuration also has no resource policy.
Its SHA256 remains `6f1b9fe7001320168f3ccd3d2c58830b5c4b2ae2198f742259b33cea29f29199`.

The [original-record audit](evidence/retained-13345-transition-gate/original-record-audit.txt)
was made through strict SSH and the verified lab VM UUID, using a read-only
database connection to `node_smoke_642d7318df07`. The host boot remains
`b0a6125a-cb90-4700-a5a9-fcc03f5e1243`; ordinary node/helper services are inactive
with PID0. No service, checkpoint, ownership, qualification or reservation was
modified. The accepted receipt has no root-generation field, and the bounded
runtime-root inspection found only the existing base-profile version/hash record.
This is not an exhaustive search of every historical file; the confirmed missing
accepted envelope alone is sufficient to reject the current transition contract.

The [helper-upgrade contract](../checkpoint-helper-upgrade-compatibility-design.md)
requires complete historical and current root/qualification preimages, including
resource envelopes and authenticated provenance. Adding today's policy/envelope
to yesterday's receipt would change historical identity and invent evidence.
Administrator approval, matching hashes, an unchanged boot, successful retirement
and a new qualification cannot fill that gap.

`TestCheckpointTransitionRetainedLegacyEvidenceFailsClosed` decodes the actual
non-secret historical generation fixture, verifies its original hash and legacy
validity, and requires transition completeness to reject it. Separate cases
remove the source root or qualification envelope from an otherwise supported
synthetic pair and verify refusal without input mutation. The focused
`go test ./internal/hostruntime -run '^TestCheckpointTransition' -count=1`
selection passed in0.366s. These are contract tests, not restored guest execution.
The [index](evidence/retained-13345-transition-gate/index.json) binds the audit and
fixture bytes. No production predicate was relaxed or changed.

## Effect on the next acceptance run

Original `service-split-13345ca8d8d1` remains a retained failed run with a retryable
checkpoint after its separately proven retirement/disposal. It is **not** an
eligible helper-upgrade transition candidate under this contract. Do not rewrite
its accepted generation, inject a missing envelope, or replay the consumed resume.
This observation does not grant source collection or release its remaining holds.

The implementation continues toward the full transition lifecycle. Its supported
installed test must start with a fresh qualification that captures actual complete
root/lane observations, their protected binding and provenance before checkpoint
execution. It must then prove the allowed upgrade, same-RAM/process continuity,
terminal cleanup and accounting. Success of that fresh fixture would not restore
the old13345 checkpoint or erase its failure. No M0–M7 exit gate is closed here;
the old run remains preserved, while implementation and independent acceptance
work can continue without weakening the evidence requirements.
