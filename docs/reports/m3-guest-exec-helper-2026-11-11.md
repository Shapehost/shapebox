# Owned helper guest execution — validation pending, 11 November 2026

This increment adds the immutable guest-exec command, dedicated `linux_guest_exec` grant and durable executor behind the owned Unix helper boundary. It is not an authenticated public API or CLI capability. Actual execution through the new helper endpoint has not yet been verified.

## Current validation

Shared command/grant race tests passed in 1.020 s and 1.026 s, with vet passing. The initial helper suite passed in 6.365 s. Runtime fixtures initially failed their trusted-path setup and reached a three-minute timeout; production trust requirements remain intact. The fixtures were corrected to use `/run` and bounded waits. Their rerun and actual two-guest helper acceptance remain pending. These are interim results, not final revision acceptance.

## Required actual evidence

Use two already-running, owned microVMs through the configured unprivileged agent identity. Verify distinct root/data markers and correct targeting, exact durable replay with one side effect, denial of wrong scope/hash/node/expired grants, bounded output and execution timeout. Preserve both runtimes and their existing lifecycle ownership. Export sanitized source-bound results and cleanup evidence. Crash/uncertainty, stop/shutdown concurrency and private result expiry require their corresponding focused tests; a successful normal command does not establish those cases.

The [contract](../architecture/authenticated-guest-exec.md) specifies canonical command identities, fixed guest UID/GID 0, a maximum five-minute command lifetime, short-lived grants, retrieval expiry 15 minutes after command expiry, and permanent no-rerun tombstones. Physical private-content removal occurs on access or an instantiated executor's sweep; offline bytes may remain until access.

## Next vertical slice

Control-plane admission must authorize the current project manager and current running machine assignment/incarnation, create an immutable exec identity and private request record, and deliver the exact shared command to the current node. Dedicated grants must bind that command's digest and owner incarnation. The node must persist intent before sending, persist results before acknowledgement and retain UNKNOWN without rerunning after an ambiguous guest reply.

Proposed HTTP routes are POST `/v1/projects/{project}/machines/{machine}/exec` and GET `/v1/projects/{project}/machines/{machine}/exec/{exec_id}`. Current membership and exec permission apply to reads and replay disclosure, with Origin/CSRF on cookie mutations. Private argv/environment/output must stay out of generic events, outbox payloads and logs. Before public enablement, fix aggregate admission/storage limits, implement expiry enforcement and permission/crash tests, then verify authenticated CLI execution end to end. No control-plane implementation is claimed in this increment.

Guest files, PTY, desktop/private previews and the wider M0–M7 gates remain open.
