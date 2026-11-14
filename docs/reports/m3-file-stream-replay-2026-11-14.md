# M3 prepared GET spool replay — 14 November 2026

Bounded prepared-GET replay acceptance passed `service-split-a4254f0a3994`
in 533.747123 seconds with normal cleanup. Runtime source was `a15d66e`; the
branch was subsequently rebased onto `5bf9409` at `1d3cb8c`, and all 867 source
entries remained identical to the delivered manifest. Full M3-02/M0–M7 remains
open; this proves full prepared-spool replay, not byte-offset resume.

## Acceptance behavior and observations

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

The node-owned Go replay client and CP-owned Python fixture reached reviewed
source `a15d66e`. Native helper race checks passed in 1.320 seconds; vet and Linux
cross-build passed, along with seven Python fixture/mode tests. Actual Linux source checks subsequently passed as recorded below. Stream interruption, replay and cleanup still
require runtime evidence; no runtime acceptance is inferred from these checks. Root remains the sole remote executor;
this worktree must not mutate the currently running retention environment.

## Remaining gates

This slice does not qualify arbitrary crash/reboot replay, partial journal repair,
physical retention, membership-removal revocation or remote snapshot durability.
Private previews and the remaining M3-02/M0–M7 requirements stay open. Record
failed attempts separately from later maintenance recovery and preserve bounded
claims when updating the tracker.

The separate [natural-retention report](m3-file-stream-retention-2026-11-14.md)
records its completed bounded acceptance, merged in PR #96. Replay has its own
runtime and evidence boundaries.

## Actual Linux source validation

The [Linux log](evidence/m3-file-stream-replay/linux-validation.txt) records replay
client race checks passing in 1.019 seconds, five binary digests and eight Python
tests passing in 0.322 seconds. The [source inventory](evidence/m3-file-stream-replay/source-manifest.json)
contains 867 entries. Original normalized delivery digest:
`a24832bb9c9a75b0ada038688f2d5868d0e6b6f639579f13e9b152c15c2cbc52`;
archived JSON serialization digest: `7493adc6c2946a0f8531562bea3d9f94a8f1f7595dbb7b52efa6966d9dc8b72b`.
These are source/build checks only. The subsequent runtime and cleanup outcome is recorded below.

## Final replay runtime attempt 1

[Final evidence](evidence/m3-file-stream-replay/final-evidence.json) records
`service-split-a4254f0a3994`, 533.747123 seconds, `passed:true` and
`cleanup_verified:true`. A 2 MiB prepared spool was interrupted after 65536
payload bytes. The original source was changed and independently verified, then
two full replays of the same transfer returned original spool SHA-256
`5b766f6d76a999636fd93b4e039d5a32187f84a19c0950449f0c721da0223914`.
Spool identity stayed unchanged. A competing admission received 409 while the
spool held capacity; explicit Release succeeded and a fresh spool captured the
changed source. Cold compatibility and normal lifecycle cleanup passed.

All 867 source entries matched normalized delivery manifest
`a24832bb9c9a75b0ada038688f2d5868d0e6b6f639579f13e9b152c15c2cbc52`, including
verification after the documentation/base rebase. Forwarding was restored to 0
and no owned network namespaces remained. Actual current
[before](evidence/m3-file-stream-replay/parent-before.json) and
[after](evidence/m3-file-stream-replay/parent-after.json) parent containers,
services and firewall matched ([comparison](evidence/m3-file-stream-replay/parent-comparison.json));
historical embedded baseline flags were not substituted for this comparison.

This bounded case does not qualify arbitrary crash/reboot replay, atomic source
capture, byte-offset resume, all malformed journals or complete M3-02/M0–M7.
