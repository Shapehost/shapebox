# Terminal WebSocket relay — 13 November 2026

Branch `codex/terminal-websocket-relay` implements the next terminal transport increment. Source validation passed after the integration fixes. Product revision `50eb904129da522218dddf78f47484393ca178ff` was reviewed with no blocking findings. The current source and harness revision is `71b663dd74bd066ed5229658d40f2b2b826d4024`: the reviewed product source, a source-identical main merge, and a reviewed cleanup-only harness correction. Actual run `service-split-62bcba685881` passed in 405.890796 seconds with cleanup verified and 414 matching source hashes. This establishes bounded authenticated WebSocket relay acceptance, not browser terminal UI or process-crash qualification. The existing session/ticket foundation and prior actual owned-PTY qualification are separate evidence.

## Implemented transport

The path follows the source plan: browser WebSocket to authenticated gateway, then a dedicated outbound mTLS node WebSocket and the existing owned helper/guest PTY boundary. This is initially a single-control-plane broker, not a distributed relay. The control plane enables it explicitly with `--terminal-relay`; the node requires `terminal_relay: true` and its configured helper socket. Existing heartbeat and lifecycle workers remain independent.

Session-authenticated POST creates metadata and issues a short-lived single-use ticket. Tickets are not placed in bearer URLs: the attachment presents its ticket in the first bounded WebSocket message after cookie and exact-Origin checks. Consumption now binds project, machine and terminal path in the same transaction before any ticket mutation or attachment allocation. A ticket sent to the wrong path remains usable only at its correct path. Writer ownership remains restricted to the exact authenticated session.

The gateway rechecks authorization before dispatch and private output delivery, and performs periodic checks and bounded attachment renewal. Grants bind the exact immutable terminal identity, epoch and request; their lifetime is capped by database-derived authentication, terminal and attachment expiry. Discovery uses a separate scope and is capped by authentication and terminal expiry. Node stream validation checks current certificate/node authority without inventing a separate Ready promotion; per-request authorization checks the actual machine incarnation and policy.

The relay stores terminal requests, output and guest writer leases only in bounded memory. PostgreSQL retains session metadata and ticket hashes, not transcripts or PTY input. The broker caps nodes and global pending requests at 64, with two pending requests per node and 64 KiB messages. Fresh correlation IDs and stream ownership fence late results after replacement. Per-stream monotonic sequence validation prevents duplicate dispatch without keeping an unbounded history of all IDs. Streams do not force a reconnect every 60 seconds; certificate expiry, identity rotation, cancellation, protocol failure or revocation terminate them. Request deadlines remain bounded independently of stream lifetime.

Control-plane restart loses transient replies. Ambiguous mutation outcomes must not be resent automatically with a new input sequence. Exact original OpenID replay can recover the same session only while the guest epoch and immutable identity match; a changed epoch does not reopen a replacement shell. The actual run verified same-shell reconnect and exact sequence retry; process-crash recovery remains unverified.

## Initial validation attempt

The [initial log](evidence/m3-terminal-websocket-relay/initial-tests.log) retains the first attempt. Race checks passed for the relay package (1.032 seconds), execution grants (1.078 seconds), real-PostgreSQL machines (86.425 seconds), migrations (11.325 seconds) and authentication (10.051 seconds). These are partial results from a failed combined run, not final validation.

Node compilation failed on an import cycle `localhelper → installer → nodeclient`. HTTP compilation failed because `websocket.Subprotocols` is undefined for the pinned library API. Vet and builds were not executed after those failures. The node and gateway integration fixes were subsequently validated in the affected rerun below.

## Final source validation

The [affected test log](evidence/m3-terminal-websocket-relay/affected-tests.log) records passing race checks: relay 1.032 seconds, node client 11.492 seconds, HTTP 18.218 seconds and node-agent command 1.015 seconds. The control-plane package has no tests. Earlier passing execution-grant, machines, migration and authentication suites were unchanged by these integration fixes.

Vet passed across relay, grants, node client, HTTP, machines, migrations and authentication. Four Linux binaries, the Darwin `vmctl` binary and the lab client built successfully. The exact current guest binary differs from the prior image artifact. Candidate `3Wrppo2X` built in 97.691 seconds with guest SHA-256 `7f12df2f84f6a068660368ba880a4fc5c4b033b2fc079c3d90f38544b60977bd`; [whitelisted build metadata](evidence/m3-terminal-websocket-relay/images/candidate-3Wrppo2X) records its inputs. This is one new build, not a new reproducibility pair. All 414 tracked source hashes matched the VM preflight manifest. The successful actual run used this candidate and verified cleanup.

## Actual acceptance

The [actual receipt](evidence/m3-terminal-websocket-relay/service-split-62bcba685881.json) records `passed: true` and `cleanup_verified: true`. Its terminal assertions verified the same shell across attachment recovery, one execution of an exact sequence retry, resize, ticket replay denial, writer-lease redaction, denial for another login and a viewer, and wrong-path denial. After cold restart, the original authenticated session could not attach to the old machine incarnation. The receipt explicitly records `browser_ui_verified: false` and `process_crash_verified: false`.

The surrounding candidate acceptance qualified the rebuilt guest, ran two isolated Ubuntu guests with distinct boot IDs and runtime UIDs, rejected a third admission, and denied unqualified shape/artifact admissions without allocating reservations. All 31 authenticated exec attempts completed with exit code zero. Package `hello` version `2.10-3build1` was installed from the pinned Ubuntu snapshot; root/data markers and the package survived generation-2 cold restart. The peer retained its state through the first guest's stop, restart and deletion. Both guests were deleted, reservations released, and source images remained unchanged.

The [parent comparison](evidence/m3-terminal-websocket-relay/parent-preservation.json) covers 12:53:52.600037–13:01:01.695517 UTC: current containers, services and firewall were identical. This is preservation of this run's baseline, not restoration of any older historical baseline.

## Remaining gates

Source tests cover replacement and late correlations, node sequence validation, backpressure/cancellation, current authorization and capped grants, ticket-path atomicity, identity rotation, session revocation and private-output handling. The bounded actual receipt does not turn every source-test scenario into a live qualification claim. Process-crash recovery and broader failure/resource-stress cases remain open.

No xterm.js user interface is included in this increment. Public browser terminal usability, production multi-gateway behavior, live crash/failure qualification beyond the actual fixture, desktop access and the remaining M0–M7 gates remain open. Passive output reads and WebSocket keepalives must not be counted as future machine-idle activity; current guest-shell idle behavior is a separate timer bounded by its absolute TTL.
