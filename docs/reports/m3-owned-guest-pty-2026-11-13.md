# Owned guest PTY transport — 13 November 2026

The process-level foundation is merged in PR #53 (`d21f3a8`). This increment adds typed guest transport, authorized discovery and owned-runtime helper access. It does not expose a public terminal API or browser UI. Actual jailed-guest acceptance is pending while the current agent image is rebuilt.

## Source boundary

One manager belongs to each guest server lifetime. Connection loss does not own the shell lifetime. Ready exposes a fresh agent epoch; a separately signed discovery request binds the full runtime tuple without requiring an already-known epoch. Session requests and discovery use non-interchangeable grant scopes. Historical signed payload encoding remains unchanged when the optional session field is absent.

The helper checks strict JSON/body limits, dedicated authority and current helper generation before the executor. The owned runtime independently binds start operation/hash, verifies the current guest capability/epoch and serializes each bounded exchange against file/exec and teardown. Other runtime identity fields remain trusted-issuer attestations at this helper boundary. Exchanges have a five-second runtime deadline, further shortened by caller or grant expiry. The shell does not hold that lifecycle fence between requests.

Terminal bytes and writer leases are not written to host operation journals or generic events. Ambiguous input is not automatically resent. A same-sequence exact retry can retrieve the guest manager's latest result during the same epoch; this is not durable recovery across restart. Process-group escape and in-kernel cancellation limitations from the [foundation](../bounded-guest-pty-plan.md) remain.

## Validation so far

Focused Linux race suites passed with Go 1.27.3: execution grants 1.064 seconds, shared PTY 1.015 seconds, guest protocol 7.243 seconds, host runtime 5.566 seconds and helper 6.453 seconds. Command: `go test -p 1 -race -count=1 -timeout=5m ./internal/executiongrant ./internal/guestpty ./internal/guestprotocol ./internal/hostruntime ./internal/localhelper`. Focused vet and four static Linux builds passed. The final merged source was rebuilt after incorporating PRs #52/#53; the tested changed Go files are unchanged. See [test log](evidence/m3-owned-guest-pty/initial-race-vet-build.log) and [changed source hashes](evidence/m3-owned-guest-pty/tested-changed-source-sha256.json).

Source review found no blocking issue in authority, bounded transport, lifecycle cleanup or result privacy. Live fixture results, artifact hashes and source manifests will be added only after observation. No guest-agent restart/crash injection, public authorization, browser streaming or full M3/M0–M7 closure is claimed.

The opt-in fixture and its guarded candidate-mode plumbing compile; help and invalid/mutually exclusive mode checks pass. A 47-request mock flow passed, including the cold-incarnation callback. This is simulation only. The first PTY-agent Ubuntu build, `candidate-HyMlpykt`, completed successfully; a second build is in progress for the scoped reproducibility comparison. Neither image has yet been qualified for this slice.
