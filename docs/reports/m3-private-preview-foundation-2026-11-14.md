# M3 private-preview foundation — 14 November 2026

Source-validated disabled foundation on `codex/private-preview`, based on `5bf9409`.
The [implementation contract](../private-preview-implementation.md) maps original
plan §7: separate registrable domain, private-by-default access, declared-port
routing and fresh attach authorization.

CP owns shared identity/lease contracts and grants; node owns a bounded guest
bridge. The reserved future transport is CID 2/vsock 1027 with literal-loopback
declared-port targets. No listener, API or preview route is enabled. Cross-review and actual Linux source validation passed as recorded below; no
runtime or origin acceptance follows from those source checks.

Required foundation tests cover canonical identity/port binding, malformed and
foreign grants, expiry/late renewal, cancellation, epoch changes, resource bounds
and joined stream release. Actual HTTP/WebSocket origin isolation and browser
proof require later integration. Public DNS/TLS rollout and suspend/wake remain
separate. Existing running replay/integrity work is not modified by this branch.

## Implemented source pending final review

Source through `298b5e` includes shared contracts/grants `fd17f68` and the bounded
bridge. The final configured limits are one to eight declared ports across the
full 1–65535 range, four active attachments, 64 MiB combined bytes per attachment,
1024 retained IDs with fail-closed exhaustion, 30-second renewable leases and a
30-minute hard lifetime. Exact runtime/target/epoch identity remains mandatory.

The initial bridge revision passed native race checks in 1.466 seconds, as
reported by its owner; contract/grant race and vet checks were also reported
passing. Those results predate the latest four-slot/traffic-budget revision and
are not presented as final-head validation. CP/node cross-review completed for `298b5e`; delivered `f8133b6` adds comments only.
No runtime, listener, API route, domain deployment or browser acceptance is claimed.

## Final source validation

Delivered source `f8133b6` differs from cross-reviewed `298b5e` only in comments.
Actual Linux race checks passed for `guestpreview` in 1.015s,
`guestpreviewbridge` in 1.285s and `executiongrant` in 1.178s;
vet passed. [Validation log](evidence/m3-private-preview-foundation/linux-validation.txt).
The [source inventory](evidence/m3-private-preview-foundation/source-manifest.json)
contains 868 entries; original normalized delivery digest is
`0c93c6b1510e017ef34a2beaf8faa71dd1b2b229eeea3127680bd3218b0bf951` and
archived JSON serialization digest is `cb31739ad993f460377876624ca4f14e6c5363d8d2258dec7cd4e82c2b513012`.

This is a disabled source foundation: no installed guest listener, helper adapter,
CP route, preview origin or actual browser acceptance is claimed. PR #98 subsequently merged as `3a54817`. The foundation was rebased onto that
main revision at `752728191239f9338ab6bb512b3a83839b4085a8`.
`git diff f8133b6 HEAD -- cmd internal go.mod go.sum` was empty at that head:
the tested Go core remained unchanged. New main lab fixtures are unrelated
changes; the archived 868-entry inventory is the historical tested snapshot,
not a claim that every file matches the rebased final tree.
