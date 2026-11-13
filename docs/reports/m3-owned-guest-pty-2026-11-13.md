# Owned guest PTY transport — 13 November 2026

The process-level foundation is merged in PR #53 (`d21f3a8`). This increment adds typed guest transport, authorized discovery and owned-runtime helper access. It does not expose a public terminal API or browser UI. Actual jailed-guest run `service-split-939e8ab6f236` passed in 435.470892 seconds with verified cleanup and 394 matching source hashes at `e8ac250686cc12e8b0d7a8a92ea0438e72aa3c49`.

## Source boundary

One manager belongs to each guest server lifetime. Connection loss does not own the shell lifetime. Ready exposes a fresh agent epoch; a separately signed discovery request binds the full runtime tuple without requiring an already-known epoch. Session requests and discovery use non-interchangeable grant scopes. Historical signed payload encoding remains unchanged when the optional session field is absent.

The helper checks strict JSON/body limits, dedicated authority and current helper generation before the executor. The owned runtime independently binds start operation/hash, verifies the current guest capability/epoch and serializes each bounded exchange against file/exec and teardown. Other runtime identity fields remain trusted-issuer attestations at this helper boundary. Exchanges have a five-second runtime deadline, further shortened by caller or grant expiry. The shell does not hold that lifecycle fence between requests.

Terminal bytes and writer leases are not written to host operation journals or generic events. Ambiguous input is not automatically resent. A same-sequence exact retry can retrieve the guest manager's latest result during the same epoch; this is not durable recovery across restart. Process-group escape and in-kernel cancellation limitations from the [foundation](../bounded-guest-pty-plan.md) remain.

## Source validation

Focused Linux race suites passed with Go 1.27.3: execution grants 1.064 seconds, shared PTY 1.015 seconds, guest protocol 7.243 seconds, host runtime 5.566 seconds and helper 6.453 seconds. Command: `go test -p 1 -race -count=1 -timeout=5m ./internal/executiongrant ./internal/guestpty ./internal/guestprotocol ./internal/hostruntime ./internal/localhelper`. Focused vet and four static Linux builds passed. The final merged source was rebuilt after incorporating PRs #52/#53; the tested changed Go files are unchanged. See [test log](evidence/m3-owned-guest-pty/initial-race-vet-build.log) and [changed source hashes](evidence/m3-owned-guest-pty/tested-changed-source-sha256.json).

Source review found no blocking issue in authority, bounded transport, lifecycle cleanup or result privacy. Live evidence is recorded below. No guest-agent restart/crash injection, public authorization, browser streaming or full M3/M0–M7 closure is claimed.

The opt-in fixture and its guarded candidate-mode plumbing compile; help and invalid/mutually exclusive mode checks pass. A 47-request mock flow passed, including the cold-incarnation callback. This is simulation only. Both PTY-agent builds, `candidate-HyMlpykt` and `candidate-3U4iDylO`, completed successfully. Actual disk bytes and selected pinned input hashes match in the [comparison](evidence/m3-owned-guest-pty/images/reproducibility-comparison.json). Root SHA-256 is `b4ea0498c220ba4ecaebe6348e52ba453b0921e88683511ea9718ec367f033ee`, data SHA-256 is `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17`, and agent SHA-256 is `5e9ab2c375b04d5278422c74868fadffe44b3103d8317e7cb09b5ab486d46db1`. Immutable build manifests retain unqualified status; the separate comparison establishes scoped two-build reproducibility only. Actual qualification and PTY acceptance passed at `e8ac250686cc12e8b0d7a8a92ea0438e72aa3c49`, with 394 matching tracked source hashes.

## Actual jailed-guest acceptance

[Run `service-split-939e8ab6f236`](evidence/m3-owned-guest-pty/service-split-939e8ab6f236.json) qualified the rebuilt artifacts and completed the entire two-Ubuntu-guest fixture. Its [394-file source manifest](evidence/m3-owned-guest-pty/service-split-939e8ab6f236-source-sha256.json) matches the tested revision. Across 47 real helper requests, five PTY sessions opened and explicitly closed. Assertions passed for cwd/environment preservation across separate connections, one append side effect after an exact input retry, changed-sequence rejection, `stty` resize, peer and same-guest session isolation, the four-session cap, and scope/hash/node/expiry/epoch/start/generation negatives.

A 1,200,000-byte producer wrapped the 1 MiB ring; an old cursor received an explicit gap and subsequent reads respected the 16 KiB bound. The fixture read 17,246 bytes in total and recorded no transcript or lease. Cold restart changed the guest-agent epoch, denied old start authority and rejected adoption of the old session under the new identity. This verifies session loss across cold restart, not restoration of the shell.

The surrounding candidate workflow also passed 31 execs, signed pinned package updates, `hello` installation, root/data/package persistence, peer preservation, both guest deletions, reservation release and unchanged source images. [Parent before](evidence/m3-owned-guest-pty/parent-before.json) and [after](evidence/m3-owned-guest-pty/parent-after.json) checks from 11:55:33.153037 to 12:03:35.976901 UTC match current container identities, running services and normalized firewall rules.

Public terminal authorization/UI, an isolated guest-agent restart, and injected process-crash/lost-response recovery were not exercised. Those fields remain explicitly false in the receipt. The next gate is authenticated attachment/tickets and bounded WebSocket relay before xterm.js browser acceptance; full M3 and M0–M7 remain open.
