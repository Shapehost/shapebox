# Privileged transition recovery observation

The distinct `ProbeCheckpointTransitionRecovery` fleet method inspects an
already-recorded version-3 running transition. It binds the complete original
manifest and v2/v3 ownership, exact current fleet route, command, protected
prepared/launched journals, PID/start ticks, boot and cgroup identity. The request
expires within thirty seconds. Protected owner and journal identities are checked
again after slow inspection. No legacy resume command or generation is rewritten.

The Linux verifier holds the recorded cgroup descriptor and refuses an absent
cgroup. Both recorded helper and runtime numeric PIDs must be absent, so a reused
PID is conservatively refused as well as a live original process. Existing
read-only recovery checks verify the current boot, pinned checkpoint memory and
writable disks, cgroup, namespace and network ownership. PID absence and the named
cgroup identity are checked again before returning. Unsupported platforms refuse.
The existing ordinary recovery verifier's semantics remain unchanged.

The method uses the fleet's observation activity gate and a borrowed workspace
lock. It creates no manager, sweeper, journal, terminal receipt or helper endpoint.
The result classification is `dead_transition_requires_terminal_authority`.
It cannot be supplied to the store as an exit proof, and no consumer releases
compute or disk reservations based on this observation. Existing v3 accounting
and legacy mutation refusal remain unchanged. Claimed/never-launched attempts,
ambiguous process identity, shutdown/cleanup already in progress and malformed
history require their own reconciliation protocols.

## Next signed terminal step

A separate transition terminal command must bind the exact expected v3 ownership,
manifest, transition/operation, target generation, this fresh observation, current
certificate/qualification and a bounded privileged preparation session. CP must
check current project authority and policy at signing. The helper must repeat
fencing under the execution lock before publishing an immutable typed terminal
receipt and applying the corresponding store lifecycle update. Receipt replay,
publication-before-store crashes and stale authority need explicit tests. New
quarantine disposal similarly needs its own typed result and physical removal
proof. Observation alone is never permission to kill, adopt, retire, dispose or
collect anything. No endpoint should expose this method without a dedicated
observation scope and authenticated transport.

## Validation boundaries

Root-only tests use injected resource inspectors to exercise journal/owner binding,
exact read-only output, unchanged accounting, expiry, cancellation, malformed
proofs, changed ownership during slow inspection, missing-resource errors and
legacy execution refusal. The injected success is not actual Linux death proof.
A Linux-only unit test checks rejection of the test process PID with both matching
and mismatched start ticks. Linux test compilation does not establish execution.
Installed same-RAM transition and signed terminal/disposal acceptance remain open.

Final local validation: affected native macOS race tests passed in 5.960 seconds;
Linux amd64 hostruntime test compilation passed; `git diff --check` passed.
The Linux-only PID regression has been compiled but not executed in this slice.

Review caught a bounded-duration gap: expiry was checked before/after inspection
but the caller could supply an unbounded context. Both fleet and manager entries
now derive an internal deadline from the request expiry. A blocking-inspector
regression verifies the deadline and cancellation. Affected native race tests
passed in 4.685 seconds after the manager correction; the final fleet deadline
addition also passed Linux amd64 test compilation and the focused expiry test.


Validation correction after Linux review: native macOS package success above
included skips of the root-only ownership/probe fixtures. It proves the selected
non-root projection tests and compilation, not probe execution or the expiry
regression. Actual Linux root review at `7b83d5a` initially failed before probe
execution because the fixture set runtime UID/GID to zero. The fixture now binds
nonzero service identities before deriving profile, suspend and manifest hashes;
production validation is unchanged. The original failure log is retained under
`tools/review-pr233-7b83d5a/linux-probe.txt` in protected local tooling. Linux
positive/deadline execution must pass on the corrected revision before merge.


Subsequent corrected Linux review at `f4b32bb7f85c1f9c8ee801445a6afb0c988ae655`
passed all eleven selected top-level tests without skips, including positive
manager observation and deadline cancellation. The test container used UID 0,
`--init`, and private `HOME`/`TMPDIR=/run`; no network and a readonly root. Positive
manager cases inject the resource verifier; only the live/reused-PID refusal uses
actual process observation. This is not an installed positive cgroup/backing-file
death proof. Initial zero-UID, PID1 and public-temp fixture failures were preserved.
[Passed and failed Linux logs](reports/current-compose-0b36d2a-2026-11-16.md#separate-probe-test-evidence)
supersede the pending-before-merge observation above.
