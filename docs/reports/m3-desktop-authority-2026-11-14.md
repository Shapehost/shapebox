# Desktop authority and guest lease foundation — 14 November 2026

Source `083166cf4d066470d85c68fb11ef66479c0b01e1` adds desktop-specific control-plane authority, signed grants and an unexposed guest bridge. Local database and transport checks passed. No HTTP route, vsock listener, host-helper desktop adapter, display image or browser desktop is enabled. This is implementation progress toward the [desktop contract](../desktop-implementation.md), not live desktop acceptance.

## Implemented boundaries

Migration 29 adds desktop sessions, one-use tickets and attachment records. Sessions bind the owning user/auth session, project and complete machine incarnation to immutable view/control mode. A session starts pending discovery without invented guest or display epochs. The stable challenge must have a persisted grant-issuance marker before its exact result can be accepted from the current authenticated node. Completion also checks the current observed guest boot, principal and runtime, and a 60-second report deadline. Conflicting reports cannot overwrite accepted epochs.

Desktop tickets contain 32 random bytes and are stored only as domain-separated hashes. They expire after at most 30 seconds and can be consumed once. Concurrent consumption produces one winner; a machine can have one active attachment across all sessions/modes. Session retention is capped at 1024 per project, with at most 4 live sessions per authenticated session globally. These fail-closed retention limits are not a GC implementation.

Attachments bind session, runtime, policy, mode and guest/agent/display epochs. Leases last at most 30 seconds and remain capped by the original desktop/auth-session deadlines. Renewal commits only while the prior lease is still live and the new deadline increases. Fresh grant issuance rechecks the latest database time and authorization expiry. An exact owner retaining project read permission can release/revoke historical access after demotion or resource drift. The independent check method is implemented; the periodic gateway checker that will call it is not yet wired.

Separate discovery/open/renew signatures bind exact canonical request hashes and desktop session/attachment IDs. Discovery grants may be shortened to authenticated deadlines. All legacy grant scopes reject desktop fields, while absent fields preserve previous serialization. Renewal grants cannot be interpreted as permission to open a new stream.

The guest bridge connects only to fixed `127.0.0.1:5901`, with no selectable endpoint or listener. It requires an epoch provider supplied by the future actual display supervisor. One stream owns two 32 KiB forwarding buffers. Close/cancellation joins forwarding and cancellation work before releasing the slot. Leases are bounded to 30 seconds and a 30-minute stream ceiling. Its 1024 retired attachment IDs are in-memory manager-lifetime protection; future recreation must rotate the actual authority epoch or retain replay state. Guest cleanup leases do not replace trusted host-side signature/expiry enforcement or the gateway RFB filter.

## Review corrections and validation

Review found a bridge expiry race: a slow epoch provider could cross the old lease deadline while renewal reused a timestamp captured before the call. Open and Renew now recheck time under the lock after that lookup. Blocked-provider regression tests prove expired renewal cannot revive a stream and expired Open neither records an attachment nor dials. Additional review corrections made the auth-session cap global, preserved demoted-owner cleanup, checked the actual observed guest boot, and guarded the final database renewal/update.

The initial PostgreSQL attempt found missing `Version: 1` fields in newly constructed Open/Renew requests. Those constructors were corrected without weakening validation. That failed log is retained in [the evidence directory](evidence/m3-desktop-authority/); its migration package output said no tests ran and is not migration proof.

Final checks:

- `go test -race ./internal/executiongrant ./internal/guestdesktop ./internal/guestdesktopbridge ./internal/terminalrelay` passed. Final grant suite 1.472s and terminal relay 1.612s; shared contract and bridge used previously passing cache entries. The corrected bridge suite passed 1.452s when executed directly.
- Actual isolated PostgreSQL desktop race suite passed 5.732s. Tests cover exact discovery/epochs, foreign and stale authority, concurrent ticket consumption, mode/grant substitution, demotion/revocation, expired leases and shortened authentication bounds.
- Actual terminal/desktop compatibility suite passed 15.608s; full migrations suite passed 6.129s, including migration 29 upgrade/replay coverage.
- Vet and diff checks passed. Native builds of control-plane, node-agent and vmctl passed.
- Exact source review found no remaining blockers.

The disposable local PostgreSQL container and private configuration were removed; all seven pre-existing containers remained unchanged. No remote host or existing application was changed. No full Linux runtime or real desktop claim is made from these local tests.

## Required continuation

Integrate these pieces into the dedicated authenticated desktop stream: node/helper grant checks, owned runtime/vsock routing, host-CID checks, actual desktop epoch supervision, bounded queues/rates, independently scheduled revocation, and complete stream cleanup. Build a separate pinned Xfce/browser image with an explicit resource shape, then integrate pinned noVNC assets. Verify both interactive control and hostile-client view enforcement with an actual desktop, reconnect, cold-restart persistence, revocation and peer/control responsiveness. M3-03 and the original M0–M7 exit gates remain open.
