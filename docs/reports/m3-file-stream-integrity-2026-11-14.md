# M3 authenticated upload integrity — 14 November 2026

Pending source and acceptance work in `codex/file-stream-integrity`, based on
`a15d66e`. No new runtime or parser acceptance is claimed. Root is the sole remote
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
Source implementation/review, focused tests and actual Linux validation are
pending. No test pass is inferred from this wiring inspection.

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
