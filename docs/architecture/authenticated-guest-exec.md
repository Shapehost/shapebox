# Authenticated bounded guest execution

Status: the shared command/grant and owned helper foundation passed bounded actual acceptance ([helper report](../reports/m3-guest-exec-helper-2026-11-11.md), PR #44). The authenticated end-to-end slice (control-plane admission, node delivery, HTTP access and `shapebox user exec`) followed in PR #45 and passed bounded actual acceptance ([report](../reports/m3-authenticated-guest-exec-2026-11-13.md)). This page describes the first increment: a shared command, dedicated grant, durable owned host executor and helper boundary. Neither phase includes PTY, files, desktop or arbitrary host access.

## Existing foundations

`internal/guestprotocol` already implements one length-prefixed JSON request per vsock connection, with a 65,536-byte frame limit. Its exec operation accepts explicit argv, environment, cwd and numeric guest credentials, a maximum 30-second deadline and 16 KiB combined output. It reports exit, timeout, cancellation and truncation. It has no durable execution deduplication. Process-group cancellation does not contain deliberate guest daemonization.

`internal/hostruntime/persistent_linux.go` owns the runtime and FD-anchored vsock endpoint. The new executor must resolve that owned endpoint itself. `internal/executiongrant` supplies Ed25519 capabilities for start, stop and delete; execution requires a distinct `linux_guest_exec` scope, never an interchangeable lifecycle grant. Tenant requests cannot select host paths, sockets, CIDs, clock-control operations or helper profiles.

## Proposed public contract

- `POST /v1/projects/{project}/machines/{machine}/exec`: `{key, argv, env, cwd, timeout_ms, max_output_bytes}`. Return HTTP 202 with immutable exec identity and status/result links after durable admission; exact idempotent retry returns the same identity. A changed request under the same key conflicts.
- `GET /v1/projects/{project}/machines/{machine}/exec/{exec_id}`: authorized metadata and, while retained, the bounded result. Expired content is explicitly unavailable; it never creates a new execution.

Mutations require a current authenticated project manager, exact Origin and CSRF validation for cookie sessions. Viewers cannot execute. Result reads and cached replay disclosure also require current project membership and the exec permission; identifiers alone convey no access. Admission requires the current running incarnation, current assignment and qualified node authority. A historical startup success does not establish current liveness.

The initial guest identity is fixed UID/GID 0 inside the microVM. Caller-selected identities are excluded. Argv must name an absolute executable; cwd must be absolute. Environment entries are unique `KEY=value` strings, canonically sorted, with nil normalized to empty. There is no implicit shell or inherited host environment. Invoking a guest shell explicitly remains guest execution.

## Immutable command and grant

The shared command binds Version, ExecID, ProjectID, MachineID, AssignmentID, StartOperationID, StartCommandSHA256, NodeID, NodeGenerationSHA256, MachineGeneration, AssignmentEpoch, Argv, Env, Cwd, TimeoutMS, MaxOutputBytes, IssuedAt and ExpiresAt. Canonical validation and SHA256 cover the complete command. IssuedAt and ExpiresAt are canonical UTC values with a maximum five-minute lifetime; execution also requires a short-lived grant whose expiry is checked immediately before sending to the guest.

The dedicated grant binds its lifecycle owner OperationID to StartOperationID, ExecOperationID to ExecID, the complete command digest and the exact node/generation/assignment authority. Neither a valid start grant nor an exec grant for another incarnation authorizes this request. The helper verifies local ownership and current incarnation again; control-plane assertions do not permit PID adoption.

## Durable uncertainty and lifecycle concurrency

Persist and fsync immutable execution intent before the first vsock send. Persist and fsync the validated result before acknowledging delivery. A completed exact replay returns the stored result without sending again. A pre-send rejection means the request was definitely not sent. The `rejected` result with `error_code: result_expired` is different: retrieval has expired, and the command may already have produced side effects. It must never be interpreted as permission to rerun. Once sending may have occurred, an interrupted response or recovery from intent without a durable result becomes UNKNOWN and must never automatically rerun. The guest protocol cannot promise exactly-once effects. A user may deliberately submit a new key after inspecting that uncertainty, with the risk of repeated effects made explicit.

Results bind Version, ExecID and CommandSHA256 and distinguish completed, unknown and rejected. Completed results may have nonzero exit status, timeout or cancellation; unknown/rejected cannot fabricate output or an exit code. StartedAt records the host attempt boundary, not proof that the guest process began. Error codes are a fixed whitelist rather than arbitrary host diagnostics.

Serialize admission with owned runtime transitions, then release the global lifecycle lock before waiting for guest output. Stop/delete must cancel or interrupt the owned exec session without waiting behind a tenant-held 30-second global lock. Restart fences the old incarnation; no session silently reconnects to its successor. Helper shutdown must finish bounded cancellation and persist uncertainty where completion cannot be established. A disconnected HTTP caller does not authorize rerunning the command.

## Privacy and retention

Private argv/environment and output belong in protected bounded storage, not generic operation events, transactional outbox payloads, SSE notifications or logs. The proposed private result lifetime is 15 minutes after command ExpiresAt. Admission expiry is five minutes. Retrieval expires exactly at command expiry plus 15 minutes. Physical deletion occurs on access or on the live instantiated executor’s 30-second sweep; offline or uninstantiated storage may retain private bytes until its next access. This is a retrieval deadline, not a guarantee of immediate offline physical erasure. Output is capped at 16 KiB combined, with bounded command and concurrent-execution counts enforced at each admission boundary. Concrete aggregate storage/concurrency limits must be fixed before enabling the public endpoint.

After private payload/output expiry, retain a permanent opaque exec identity, request digest and terminal/unknown tombstone so a retry cannot cause execution again. Purge must not erase the deduplication boundary. Current authorization applies to every result fetch; revocation blocks future admission and disclosure but cannot undo side effects already performed inside the guest. A previously issued short-lived grant has bounded revocation latency, not instantaneous offline revocation.

## Acceptance gates

First helper increment: canonical validation and scope/digest/incarnation negatives; owned socket selection; durable intent/result crash boundaries; exact replay and UNKNOWN refusal; output/deadline limits; stop/shutdown concurrency; no effects on the peer microVM. This does not establish authenticated public execution.

Subsequent vertical slice: real PostgreSQL admission/idempotency and private expiry tests; project/viewer/cross-project/CSRF/revocation negatives; durable node delivery and ACK loss; actual authenticated CLI execution in two networked guests with distinct markers; stale-generation denial after cold restart; lost guest reply producing UNKNOWN without a second side effect; result expiry without rerun; private data absent from events/logs. Preserve both guests and parent applications, export source-bound receipts and verify cleanup.

File transfer, persistent terminals, desktop/private previews, arbitrary resource profiles, independent-host qualification and the remaining M0–M7 gates stay open.

## Public vertical slice status — 13 November 2026

HTTP/store/node/CLI integration is implemented locally and under validation; actual authenticated acceptance is pending. See the [interim report](../reports/m3-authenticated-guest-exec-2026-11-13.md). The CLI uses redirected JSON stdin and persists only an opaque request identity/key/input digest. Control-plane private retrieval expires exactly at the stored deadline; a 30-second purger removes up to 256 expired rows per five-second-bounded query. These current mechanisms supersede the earlier proposal's unspecified public limits/retention implementation, without claiming runtime completion or instantaneous physical deletion.
