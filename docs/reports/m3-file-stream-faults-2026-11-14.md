# M3 file-stream fault acceptance — 14 November 2026

Bounded fault acceptance passed `service-split-cbac2a138f0a` in 503.707467
seconds at source `bfe58be`: `passed:true`, `cleanup_verified:true`. All 857 source
entries were reverified, forwarding returned to 0, and no owned network namespaces
remained. The current parent containers, services and firewall matched the actual
before-run snapshot. Prior browser/CLI evidence remains separate; full M3-02 and
M0–M7 are not declared complete.

The current slice targets active authorization revocation and a lost Commit reply
through the real installed guest path. It advances the original plan's file
transfer, reconnect and authorization requirements and the fault matrix in
[file-streaming implementation](../file-streaming-implementation.md). It does not
replace broader retention, preview or independent-resource gates.

## Required evidence

| Boundary | Required actual observation | Insufficient substitute |
| --- | --- | --- |
| Active revocation | Begin an authorized transfer, observe actual payload progress, revoke the exact issuer authority, and observe bounded stream termination. Fresh write/read/Commit authority is refused. | Revocation before admission, UI hiding, or an unrelated session being revoked. |
| Historical cleanup | System-owned historical Release drains the exact transfer after user authority is lost; authoritative terminal receipt and released staging hold are observed. Guest destination remains absent for an uncommitted upload. | Treating disconnect as release, accepting only a CP phase change, or restoring revoked authority to perform cleanup. |
| Lost Commit reply | Verify prepared bytes, execute Commit successfully, deliberately discard its reply, then recover the same transfer identity and durable committed receipt without retransmitting or publishing again. | Dropping the request before Commit, inventing a receipt, or creating a new transfer. |
| Exactly-once outcome | Independently read the committed guest file hash; retain original command/descriptor/receipt binding and show replay does not change the destination. | HTTP success alone or an expected descriptor that only describes future bytes. |
| Normal final teardown | Delete owned guests normally; verify joined I/O, released holds, absent owned runtime/units/namespaces and parent/network preservation. | A failed run followed by maintenance cleanup. |

Tests must record the observed ordering rather than infer it from sleeps. Live
fault helpers are opt-in fixture code; they must not add production bypasses,
credential output or general-purpose destructive endpoints. Root is the sole
remote executor. Node owns the narrow lost-Commit helper; CP owns the live Python
revocation and lost-reply fixture. Source reviews and tests precede delivery.

## Source boundaries to preserve

`internal/machines/file_stream_cleanup.go` selects historical cleanup for lost
membership/session authority, expiry or explicit releasing state, excluding
already committed transfers. Cleanup must not reacquire a released hold or grant
fresh payload authority. `file_stream_integration_test.go` already tests revoked
fresh work and system cleanup, but these package tests are not proof that a live
stream terminates and its guest I/O joins.

The established protocol separates Prepare, Write and fresh-authorized Commit.
A retained committed receipt while CP phase is `releasing` is not terminal CLI
success. GET delivery receipts do not convert the prepared spool into a durable
completed delivery; full spool replay is distinct from offset resume.

Active-session revocation is the selected live case. It does not independently
qualify project membership removal or role demotion during I/O, even though those
conditions share historical cleanup selection in source. Record these as separate
remaining authorization cases; do not describe one revoked session as proof of
all membership revocation paths.

## Validation ledger

Implemented source `bfe58be` completed the passing attempt below. Local fixture/mode checks
passed five tests in 0.220 seconds. Actual Linux race validation of the
`./scripts/lab/file-stream-fault-client` package passed in 1.017 seconds;
[build evidence](evidence/m3-file-stream-faults/linux-build.txt) records helper
SHA-256 `c5337542a6707683a9073cef993d76998ac5699ae6c3a0ee2e1c0f2c95d4cf4a`.
The original delivery manifest SHA-256 is
`9ea6d0a12cd99a85f404f3bcc6e45ce8fca94354f5e4a193070ea3ec57c9c809`.
The [archived source inventory](evidence/m3-file-stream-faults/attempt1-source-manifest.json)
contains 857 entries; its serialized SHA-256 is `0cf4f86ab6430b9d91f107524aacf61ba19d12515a193074fc70d856630f5fe5`.
The [parent baseline](evidence/m3-file-stream-faults/parent-before.json) is archived.
The final live outcome and preservation evidence are recorded below.
Failures will remain in the ledger even if later maintenance recovery succeeds.
Evidence archives must contain only sanitized metadata, digests, receipts and
logs, never credential-bearing handoffs or payload files.

## Remaining project queue

After this bounded fault slice, compare its evidence with the full M3-02 matrix:
GET spool replay under source mutation, broader corruption/truncation and
resource-exhaustion boundaries, physical retention enforcement and lifecycle
fault combinations remain distinct obligations unless explicitly tested. Private
previews require their separate origin/domain and authorization design. Managed
compressed publication qualification, retention/GC, independent-host/storage,
Android/checkpoint qualification and remaining M0–M7 product gates are not closed
by file-stream fault acceptance.

### Preliminary integration wiring review

Read-only review of the three-script working-tree diff found no blocking wiring
issue: `--file-stream-faults` first requires isolated fresh runtime mode and then
enables the existing file-stream path. The fault callback runs after ordinary
prepared cancellation and before creating the pending old-generation transfer,
avoiding contention with that later guest-stage admission. Existing mode guards
remain in place. The new fault fixture module was not yet present at this review;
its implementation and actual lost-reply/revocation behavior were not reviewed.

Two local parser invocations returned exit 2 with the isolated-mode error before
any host work: the fault flag alone, and the fresh-runtime fault invocation
combined with `--browser-file-stream`. These are argument-guard checks, not a
runtime or full fixture test pass.

## Actual fault acceptance

[Final evidence](evidence/m3-file-stream-faults/final-evidence.json) records run
`service-split-cbac2a138f0a`, 503.707467 seconds, with normal cleanup and both fault
cases complete. Session revocation occurred after 4063232 payload bytes; the
transfer failed 2.931758556 seconds later. The revoked session was denied,
system-owned historical Release was verified, guest payload was absent, and the
independent control session remained usable.

The lost-Commit case deliberately did not read the reply. Recovery returned the
exact same committed receipt and independent guest hashing verified the file.
These observations qualify this injected reply-loss case, not arbitrary process
crash windows or membership-removal revocation.

The normalized final source manifest SHA-256 remained
`9ea6d0a12cd99a85f404f3bcc6e45ce8fca94354f5e4a193070ea3ec57c9c809`, with 857 entries
reverified. Forwarding was `0` and the network-namespace listing was empty.
[Before](evidence/m3-file-stream-faults/parent-before.json) and
[after](evidence/m3-file-stream-faults/parent-after.json) actual container/service
lists and firewall digests compare equal in all three fields
([comparison](evidence/m3-file-stream-faults/parent-comparison.json)). Historical
embedded baseline booleans were not used to establish this interval's result.
