# M3 private-preview foundation — 14 November 2026

Pending disabled foundation on `codex/private-preview`, based on `5bf9409`.
The [implementation contract](../private-preview-implementation.md) maps original
plan §7: separate registrable domain, private-by-default access, declared-port
routing and fresh attach authorization.

CP owns shared identity/lease contracts and grants; node owns a bounded guest
bridge. The reserved future transport is CID 2/vsock 1027 with literal-loopback
declared-port targets. No listener, API or preview route is enabled. Exact source
review and validation results will be recorded when observed; none are inferred
from this design draft.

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
are not presented as final-head validation. CP/node cross-review is in progress.
No runtime, listener, API route, domain deployment or browser acceptance is claimed.
