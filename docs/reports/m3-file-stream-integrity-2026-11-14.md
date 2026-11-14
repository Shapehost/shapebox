# M3 authenticated upload integrity — 14 November 2026

Pending corrected runtime acceptance in `codex/file-stream-integrity`, based on
`a15d66e`. The first runtime attempt failed before integrity injection; no parser acceptance is claimed. Root is the sole remote
executor; retention and replay have separate evidence and must complete their
owned runtime use before this fixture runs.

## Required cases and evidence boundary

The fixture uses a legitimate authenticated admission and exact prepared PUT
descriptor, then deliberately sends one of three fixed invalid binary streams:
wrong content hash, truncated payload, or missing terminal frame. Each case must
prove rejection without a prepared/committed success, no published guest
destination, exact transfer cleanup and released staging capacity. Fresh valid
transfer reuse and ordinary lifecycle teardown must continue to work.

A gateway rejection qualifies that enforced gateway boundary only. It does not
independently prove that the guest parser encountered and rejected the same bytes;
upstream filtering may stop them first. Guest parser package tests and any direct
signed guest-path validation must be identified separately. Likewise a socket
close alone is insufficient: capture authoritative status, guest absence and
cleanup receipts without interpreting an ambiguous disconnect as successful
release.

Invalid helpers remain bounded fixture-only clients, not production bypasses or
arbitrary fuzz endpoints. Preserve current role/session/incarnation checks,
create-only publication, fixed payload limits and one-use ticket handling. Never
store credentials or malformed payload bodies in the evidence archive.

## Integration review

Read-only wiring review of `b90d4bb5cbe150bf591d07091648745db7d1d2bd` found no
blocking integration issue. The isolated `--file-stream-integrity` mode requires
fresh runtime installation, then enables the existing file-stream path. Its
option allowlist excludes replay, retention, fault and browser combinations. The
new callback executes before the pending old-generation admission, preserving the
single guest staging slot. Defaults retain existing modes.

Node owns the bounded invalid-stream helper and CP owns the Python fixture.
Source `eadeaadd` received CP review approval. Actual Linux source validation
subsequently passed as recorded below. No runtime pass is inferred from wiring
or package checks.

## Runtime ledger and remaining gates

Before execution, record exact reviewed source, candidate and binary identity,
source manifest, current parent baseline and available resources. Each rejected
stream needs its own observed result and cleanup boundary; a failed attempt with
later maintenance recovery remains failed. Overall acceptance requires normal
final cleanup, source preservation and actual before/after parent/network
comparison.

Full M3-02 remains open beyond this bounded slice. Independent guest parser
adversarial coverage, resource exhaustion, membership removal, broader crashes,
physical retention and preview-origin work retain their separate evidence gates.
No independent-host/storage durability or complete M0–M7 readiness is claimed.

## Completed Linux source validation, runtime pending

[Linux validation](evidence/m3-file-stream-integrity/linux-validation.txt) records
race checks passing in 1.022 seconds, vet/build success and seven Python tests
passing in 0.375 seconds. The [source inventory](evidence/m3-file-stream-integrity/source-manifest.json)
contains 872 entries. Original delivery digest:
`f095de4fede08071472a6580d21381ed7db3df1cb86e64a892002b1888e1e040`;
archived JSON serialization digest: `645bf30441c0b03557dd1be09e5ff20ec86dfaab7f323e55f1a40d59431c4614`.
Actual malformed-stream runtime outcomes, normal cleanup and parent preservation
remain pending. The independent active retention run is not modified by this
source-validation work.

## Runtime attempt 1 failed before integrity injection

[Result](evidence/m3-file-stream-integrity/runtime-attempt1-result.json):
`service-split-608999bd1902`, 279.387003 seconds, `passed:false`,
`cleanup_verified:true`. The harness attempted to launch an unavailable
`file-stream-replay-client` before the integrity cases. Its local `replay=cli(...)`
receipt assignment shadowed the boolean replay-mode argument, incorrectly enabling
the replay branch. This was a fixture routing error, not an observed malformed
stream rejection or production integrity failure.

The [failed source inventory](evidence/m3-file-stream-integrity/attempt1-source-manifest.json)
preserves the delivery with original normalized digest
`f095de4fede08071472a6580d21381ed7db3df1cb86e64a892002b1888e1e040`.
[Actual parent comparison](evidence/m3-file-stream-integrity/parent-comparison-attempt1.json)
uses current before/after containers, services and firewall, separately from
historical embedded baseline flags. Normal fixture cleanup passed.

Root renamed the receipt variable `commit_replay`, added a mode-flag rebinding
regression guard and rebased onto the merged PR #97 base. Corrected source is
`344f1a5`; focused revalidation/resync and a fresh runtime attempt are pending.
The failed attempt remains retained and supplies no integrity-case acceptance.
