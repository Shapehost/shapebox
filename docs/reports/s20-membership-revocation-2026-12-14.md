# S20 · Project isolation and idle session revocation, 14 December 2026

[BRW-16](../security/findings-register.md#brw-16) remains open. This local run
used a clean archive of `032ed1285259ed268a7bb78941f990a8e714f107` on macOS
ARM64, Go 1.27.3 with the race detector, and disposable PostgreSQL 16.16 over a
private Unix socket. Loopback HTTP and WebSocket clients exercised the gateway
and database with simulated node, PTY and desktop endpoints.

## A1 · Foreign project access

The [route matrix](../../internal/httpapi/authz_matrix_integration_test.go)
passed 6,680 cases, including 1,745 project isolation cases. It covered
146 browser routes (101 project routes) and 172 node routes. The
[dispatcher coverage check](../../internal/httpapi/authz_matrix_test.go) passed.

The [gateway probes](../../internal/httpapi/gateway_membership_integration_test.go)
used an ordinary account owning a separate project. For both an existing
session and a random session ID in the target project, GET and ticket POST
returned HTTP 403 `unauthorized`. WebSocket upgrades returned HTTP 403
`terminal_denied` or `desktop_denied` respectively. No foreign socket opened.
The authorized member then obtained a ticket and attached successfully.

## A2 · Membership removal

An administrator removed the ordinary member through the provisioning service
after the PTY reported running or the RFB handshake finished. The client
sent no further input. Timing starts immediately before the removal call and
ends when the client receives the WebSocket close frame.

| Elapsed time | Run 1 | Run 2 | Run 3 |
| --- | ---: | ---: | ---: |
| Desktop viewer | 5.002 s | 5.004 s | 5.004 s |
| Terminal operator | 4.979 s | 4.974 s | 4.983 s |

Each connection closed with `4401 unauthorized`. The same login still
authenticated and its next ticket request returned HTTP 403 `unauthorized`.
The [terminal relay](../../internal/httpapi/terminal_relay_integration_test.go)
received no further requests. The [desktop fixture](../../internal/httpapi/desktop_integration_test.go)
used a viewer in view mode. The terminal used an operator because its
[only supported ticket mode](../../internal/httpapi/terminal.go) is control.

## A3 and V2 · Interrupted upload and preview cookie

A second clean archive, `ef398b8b0d298e4102e3686409817eb670aab6c7`, added
two probes and repeated the terminal and desktop membership tests with the
same race detector and isolated database setup.

The [file relay](../../internal/httpapi/file_stream_integration_test.go)
returned HTTP 403 for foreign and missing transfers on GET, ticket POST and
WebSocket upgrade. An operator began a 384 KiB upload. The simulated guest
acknowledged staging the first 64 KiB before the administrator removed
membership. The socket closed with `4401 unauthorized` and the receiver
reported an interrupted stream containing exactly that first chunk. Both
the next ticket and commit returned HTTP 403. No commit reached the node.

The [preview gateway](../../internal/httpapi/preview_sec60_integration_test.go)
served the operator's preview with HTTP 200 before removal. Reusing the
same preview cookie immediately afterwards returned HTTP 409
`preview unavailable` without creating another attachment or opening a
node connection. The project owner's preview still returned HTTP 200.
Both removed operators retained valid dashboard logins.

| Elapsed from removal call to client result | Run 1 | Run 2 | Run 3 |
| --- | ---: | ---: | ---: |
| Upload close | 5.001 s | 5.002 s | 5.002 s |
| Next preview response | 5.410 ms | 6.601 ms | 3.087 ms |
| Desktop close | 5.002 s | 5.003 s | 5.003 s |
| Terminal close | 4.971 s | 4.972 s | 4.975 s |

The upload used in-memory staging. Only the installed A3 drill can check
the guest workspace for partial files. The preview fixture issued requests
through the Go handler with simulated request metadata. Installed V2 still
requires a real preview listener and guest.

## Reproduction and limits

With the integration database configured on a disposable instance, run

```sh
go test -race -p 1 -v -count=1 -tags integration -timeout=5m -run '^Test(AuthorizationMatrixEveryBrowserAndNodeRoute|AuthzMatrixCoversEveryDispatcherRoute)$' ./internal/httpapi
go test -race -p 1 -v -count=3 -tags integration -timeout=5m -run '^Test(TerminalGatewayMembershipRemoval|TerminalGatewayTicketAttachReconnectAndRevocation|DesktopGatewayOneUseModeAndIndependentRevocation)$' ./internal/httpapi
# On the second archive
go test -race -p 1 -v -count=3 -tags integration -timeout=5m -run '^Test(FileStreamHTTP.*|PreviewPendingOpensDoNotStarveOtherTenant|TerminalGatewayMembershipRemoval|DesktopGatewayOneUseModeAndIndependentRevocation)$' ./internal/httpapi
```

[Installed A1 and A2](../runbooks/m3-installed-fault-matrix.md#authorization-and-revocation-lw3)
still require the release under test, ordinary accounts in distinct projects,
denial across all route classes and membership removal through the installed
CLI during active terminal and desktop sessions. This run used no browser,
real VM, node transport certificate exchange or installed service.

## Revocation before ticket use on 15 December

At `2457eb7b9` both [terminal](../../internal/httpapi/gateway_membership_integration_test.go)
and [desktop](../../internal/httpapi/desktop_integration_test.go) gateways
accepted a WebSocket upgrade before membership removal. The user had
already obtained a one-use ticket. Submitting it after removal closed
the connection with 4401 before stream data. The login still worked.
A new ticket request failed. The only existing ticket for each session
remained unconsumed with no attachment ID. The terminal sent no node
request and the desktop created no attachment.

The initial run at `5de8ac8fa` skipped the opt-in desktop expiry case.
The repeat included the new database assertions and enabled natural
lease expiry. Control reconnection was busy with 29.979 seconds remaining
on the original lease and succeeded after expiry. This case is distinct
from permission loss.

Go 1.27.3 ran the two gateway tests with race detection on macOS ARM64
against disposable PostgreSQL 16.16 over loopback. All eight desktop
and both terminal cases passed without skips. The cluster stopped and
was removed. Installed L03 remains open.

```sh
SHAPEBOX_DESKTOP_LEASE_EXPIRY=1 go test -tags integration -race -p 1 -v -count=1 \
  -run '^Test(TerminalGatewayMembershipRemoval|DesktopGatewayOneUseModeAndIndependentRevocation)$' ./internal/httpapi
```

## Active preview and terminal lease on 15 December

At `ff42bb33d` the [preview regression](../../internal/httpapi/preview_sec60_integration_test.go)
opened a streaming HTTP response and read the first guest bytes before
removing membership. The next request returned HTTP 409 in 4.021 ms.
The existing response ended unexpectedly and the guest disconnected
5.003 seconds after removal. The client context was still live. The
database had no remaining live attachment, no new node open occurred
and the owner could still use the preview.

The terminal case also verified that neither attachment ID nor expiry
was set on the terminal session after a refused ticket. Both tests
passed under the race detector on macOS ARM64 with disposable
PostgreSQL 16.16. The preview used synthetic TLS metadata and a
loopback HTTP guest. These are sample times, not an installed latency
guarantee. V2 and L03 remain open.

## A1 · Comparing one identifier at a time, 15 December 2026

The [local workflow comparison](../../internal/httpapi/authz_foreign_resource_integration_test.go)
uses the authorization matrix's in-process HTTP handler and disposable
PostgreSQL. For each of seven reads, the target owner received 200 for
the fixture and 403 for an unknown ID. The foreign account then made
paired requests with just that ID changed. Child resource comparisons
kept both the project and the machine fixed.

| Route | Pairs | Response to both requests |
|---|---:|---|
| Machine listing, idle policy, terminal, desktop, file, file transfer and preview reads | 7 | 403 `unauthorized` |
| Terminal, desktop, file transfer and preview bootstrap ticket requests | 4 | 403 `unauthorized` |
| Terminal, desktop and file transfer upgrades | 3 | 403 `terminal_denied`, `desktop_denied` or `file_transfer_denied` for the corresponding route |

The comparison checked status and trimmed response body. Database
fingerprints matched across refusals, excluding request-limit counters.
All three runs passed with Go 1.27.3 and PostgreSQL 16.16 on a private
Unix socket. With the disposable database configured, reproduce using

```sh
go test -tags=integration -race -v -count=3 -shuffle=on -run '^Test(ForeignAndUnknownWorkflowResources|AuthzMatrixCoversEveryDispatcherRoute)$' ./internal/httpapi
```

No browser, live gateway or installed guest participated. W1 and
installed A1 remain separate.
