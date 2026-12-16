# Terminal access changes during a read, 16 December 2026

**[BRW-16](../security/findings-register.md#brw-16) remains open.**
The [earlier membership tests](s20-membership-revocation-2026-12-14.md)
verified idle revocation and denial before ticket consumption. The
[new test](../../internal/httpapi/terminal_revocation_integration_test.go)
at `846dae33f` covers the interval after the gateway dispatches a read
but before it delivers the reply. Its parent is `f846ec378`. The commit
adds coverage without changing the production gateway.

## What the client received

An ordinary operator created a terminal, obtained a control ticket and
attached through the [WebSocket gateway](../../internal/httpapi/terminal.go).
The [node fixture](../../internal/httpapi/terminal_relay_integration_test.go)
held the read until the provisioning service finished the selected change.
The gateway checked authorization again after receiving the reply.

| Project membership during the read | First result after releasing the response |
| --- | --- |
| Operator retained | Expected terminal output, with no writer lease in the response |
| Membership removed | WebSocket close 4401 `unauthorized` |
| Operator changed to viewer | WebSocket close 4401 `unauthorized` |

Both refusals came before any output frame. The login still authenticated,
and the next control ticket request returned HTTP 403. The fixture counted
one dispatch for the read and no further node work. Across the three
shuffled runs, elapsed time from the start of attachment to the close
frame was 37.4–39.8 ms. This includes opening the terminal and changing
access. Both closes preceded the five-second idle authorization poll.

The [attachment release path](../../internal/machines/terminal_ticket.go)
also checks current permissions. A closed socket can therefore leave a
lease until its original expiry. The test allows immediate release or
the original attachment with no extension. The optional expiry check
polls the database every 250 ms until PostgreSQL's clock reaches the
original deadline. Each check requires that the lease is absent or has the
same ID and an expiry no later than its original deadline. A separate local
65-second timeout bounds this check without relying on clock synchronization.
No timestamps or clocks are changed.

## Verification

Go 1.27.3 on macOS ARM64 ran the integration tests under race detection.
Disposable PostgreSQL 16.16 clusters listened only on private Unix sockets
and were stopped and removed. A clean archive of `846dae33f` passed the
focused test with both optional lease waits in 63.708 s. That version
compared the database deadline with the client clock. A follow-up changed
the test to poll PostgreSQL directly.

The following results used that archive with only the updated test
file (Git blob `a27088822`, committed at `970e96c63`). All 12 top-level executions of the four
selected tests passed in 44.799 s without skips. The focused run with
both optional lease checks passed in 64.022 s, including 60.00 s per
expiry check run in parallel. Both vet configurations passed.

With `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database where the
test role can create schemas, run from the repository root.

```sh
pattern='^TestTerminalGateway(PermissionChangeDuringRead|MembershipRemoval|EarlyReconnectDuringRead|TicketAttachReconnectAndRevocation)$'
go test -tags integration -race -v -count=3 -shuffle=1797395993434279000 -run "$pattern" ./internal/httpapi
SHAPEBOX_TERMINAL_LEASE_EXPIRY=1 go test -tags integration -race -v -count=1 \
  -run '^TestTerminalGatewayPermissionChangeDuringRead$' ./internal/httpapi
go vet ./internal/httpapi
go vet -tags integration ./internal/httpapi
```

The HTTP handler, authorization service, terminal relay broker and database
were real. Go clients used loopback connections to a simulated node and
PTY. The timing samples give no installed latency guarantee. L03 still
requires an installed release, browser and guest evidence for project
isolation and active revocation.

## Revocation during input and resize

At `5cc99f4ba` the loopback node held its response after receiving input
or a resize to 30 rows and 100 columns. Removing project membership or
demoting an operator closed the connection with 4401 before the idle poll,
without returning a frame. The login still worked, a new control ticket
returned 403 and the lease did not extend. Each request reached the node
once. Unchanged permissions yielded the next sequence and the requested
resize geometry. Only acknowledged input advanced the idle input sequence.

The guest may already have applied a dispatched write. This test exercises
gateway decisions with a simulated node. It cannot prove guest rollback,
installed service crash recovery or natural lease expiry for these mutations.

With disposable PostgreSQL 16, all 33 top-level executions passed in
158.150 seconds without skips. Both vet configurations above passed.

```sh
go test -tags integration -race -v -count=3 -timeout 6m \
  -shuffle=1797410050304856000 -run '^TestTerminalGateway' ./internal/httpapi
```
