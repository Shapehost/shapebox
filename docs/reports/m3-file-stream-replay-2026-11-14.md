# M3 prepared GET spool replay — 14 November 2026

This is a pending implementation and acceptance report for the isolated
`codex/file-stream-replay` branch. No new live replay result is claimed. The separate natural-retention increment merged as PR #96 at
`5bf94096e9fb4acaddc8a4fd80e67afd099c105b`; its successful outcome is not evidence
for this replay slice.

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
These are source/build checks only. No replay microVM runtime, normal cleanup or
parent preservation outcome is yet claimed.

## Active replay runtime attempt 1

Run `service-split-a4254f0a3994` is active at product source `a15d66e` from
`/opt/agents-cloud-lab/file-stream-replay-runtime-07565a9165a4`. Its delivery
inventory contains 867 entries with normalized digest
`a24832bb9c9a75b0ada038688f2d5868d0e6b6f639579f13e9b152c15c2cbc52`.
Root observed two microVMs booted at `2026-11-14T14:35:53Z`; that is setup
progress only. Replay hashes, cleanup and final preservation remain pending.
No rebase or source mutation is authorized during this frozen run.
