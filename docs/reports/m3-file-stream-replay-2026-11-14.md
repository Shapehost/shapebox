# M3 prepared GET spool replay — 14 November 2026

This is a pending implementation and acceptance report for the isolated
`codex/file-stream-replay` branch. No new live replay result is claimed. The
separate natural-retention run is still pending its final outcome; its elapsed
wait or source changes are not evidence for this slice.

## Required behavior and observations

Prepare a GET from known guest source bytes and retain the exact transfer,
command and descriptor identities. Interrupt a real download after observing a
nonzero bounded payload prefix. Do not release or replace that prepared transfer.
Mutate the original source through an ordinary authorized guest operation, verify
its new independent hash, then request the same prepared transfer again with fresh
current authority. Full replay must produce the original prepared bytes and hash,
not recapture the mutated source or append to the interrupted local output.

The replay is from offset zero, not byte-offset resume. The prepared spool's
creation remains a best-effort source capture, not an atomic filesystem snapshot.
A successful streamed delivery receipt does not make delivery durable or free the
spool: exact explicit Release and authoritative held-capacity cleanup remain
required. After release, a fresh transfer should observe the mutated source,
showing both capacity reuse and the distinction between old and new capture.

Required final evidence includes independent original/new guest hashes, interrupted
byte count, exact replay descriptor/hash, no false partial local success,
released receipt and staging reuse, cold/lifecycle compatibility, normal final
cleanup, source/binary identity and current parent/network preservation. No
credential-bearing handoffs or payloads belong in the evidence archive.

## Integration review and pending validation

Read-only review of `eb97e8ab9c64b835229338ffeb91657a9d5582e3` found no blocking
wiring issue. `--file-stream-replay` requires isolated fresh runtime installation,
then enables the existing file-stream path. Other fault, retention and browser
modes remain excluded by the strict option allowlist. The replay fixture executes
before pending stale-generation admission, preserving the single guest staging
slot. Its default arguments preserve existing modes.

The node-owned Go replay client and CP-owned Python fixture are in progress.
Their actual stream interruption, fresh-ticket replay, source mutation and release
ordering still require source review and focused validation. No tests or runtime
acceptance are inferred from mode wiring. Root remains the sole remote executor;
this worktree must not mutate the currently running retention environment.

## Remaining gates

This slice does not qualify arbitrary crash/reboot replay, partial journal repair,
physical retention, membership-removal revocation or remote snapshot durability.
Private previews and the remaining M3-02/M0–M7 requirements stay open. Record
failed attempts separately from later maintenance recovery and preserve bounded
claims when updating the tracker.
