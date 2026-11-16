# Typed transition discovery and conservative accounting

The host accounting reader now understands version-3 transition ownership from
PR #230. It keeps the entire typed owner separately from legacy owners, including
the original v2 history, source/target generations, transition proof, command and
terminal reference fields. Only predecessor-journal validation accesses the
embedded historical owner. No generation or legacy command is rewritten.

Two existing consumers explicitly opt in: fleet resource accounting and lookup
of the original suspend receipt. Fleet accounting retains compute, the original
checkpoint/capture reservation, every undisposed predecessor copy, and one full
transition target-copy reservation. An exact routed transition command is charged
once; a substituted command hash is refused. Missing predecessor retirement
receipts, malformed ownership, unknown schema and operation-ID collisions refuse
projection instead of silently dropping reservations.

Every v3 phase remains active for accounting purposes, including store terminal
retirement and completed collection. Store disposal hashes and collection
metadata do not establish privileged host disposal or control-plane release.
Already verified legacy disposal receipts retain their existing behavior. The
reader can inspect metadata without payload readiness; it does not authorize
restoration of absent or damaged artifacts.

The existing general projection readers explicitly reject any v3 owner. This
keeps all legacy mutation, recovery, cleanup, session and file consumers closed,
including callers whose existing logic does not inspect the active flag. They
must opt in individually after gaining complete typed proof support. No execution
authority, admission, grants, dispatch, terminal host receipts or runtime are
added here.

## Dependencies and next gates

This slice depends on the #223/#230 typed store formats. The #225 policy and
preparation authority remains separate and is not permission to launch. Next work
must implement privileged transition terminal/disposal receipts and their host
consumers, successor checkpoint lineage and session/backing-file cleanup before
CP admission and helper dispatch are enabled. Actual installed historical-to-
current same-RAM restore and complete cleanup remain unproven. Broader M0–M7
milestone gates remain unchanged.

## Validation

Focused native macOS tests cover claimed, running, exited-before-running-ACK,
never-launched quarantine, retired and collected states; exact history retention;
full debt; legacy-reader refusal; source receipt lookup; missing retirement,
changed proof/source, unknown schema, operation collision and cancellation.
A fleet consumer regression verifies one compute owner, exact disk accounting,
no duplicate routed-copy charge and substituted command refusal. The first
terminal fixture omitted a disposal-reference version; only the fixture was
corrected, without weakening validation. Linux installed acceptance is separate.

Final checks: affected native macOS race selection passed in 4.025 seconds;
Linux amd64 hostruntime test compilation passed; `git diff --check` passed.
