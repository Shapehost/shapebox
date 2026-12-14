# Enrollment and heartbeat after process death, 14 December 2026

**One node identity survived two lost replies and two process deaths.**
The [Linux integration test](../../internal/httpapi/nodeclient_liveness_integration_test.go)
uses the client journal and the TLS 1.3 control-plane handler on separate
processes. It extends the [rotation and revocation tests](s12-node-rotation-2026-12-14.md)
that close and reopen a client in the same process.

## Sequence

1. Reserve an ID on a disposable installation and issue a test ticket.
   The first client writes its key and certificate request. The handler
   commits enrollment and produces HTTP 200 into an in-memory recorder.
   The parent terminates only this test client with `SIGKILL` before any
   response bytes are sent. The stored heartbeat sequence is zero.
2. Start a second test process with the same state directory. Its
   enrollment retry succeeds. It then uses its issued client certificate
   for the first heartbeat. The server commits sequence 1 and withholds
   the response. The parent again confirms the test process exited by
   `SIGKILL`.
3. Remove the fixture ticket and open a client on the same state
   directory in the parent. Enrollment completes locally. The next
   authenticated heartbeat commits sequence 2.

After each step the catalog held one node, one certificate for that
reserved node, one consumed ticket and one `enrollment.redeem` audit
event. Across all steps the handler received exactly two redemptions
and two heartbeats. Each child received only the fixture configuration
on standard input and a flag selecting the child code. Neither child
received the database URL.

This tests application process loss with the operating system and
filesystem still running. It leaves service manager restart policy,
installed ticket provisioning, physical power loss and host reboot open.
The fixture uses no installed identity, guest or helper.

## Verification

Go 1.27.3 built the Linux ARM64 race binary from a clean archive at
`e50c1fbbb` with local vendored dependencies. Its SHA-256 was
`7049b1e9f90176fd75cfd3489029ccfd10749b7c5a12cae376c50cbe3de12045`.
Both tests passed three times with PostgreSQL 16.16 in a non-root
container with external networking disabled and all capabilities dropped.
The journal and database used a private tmpfs. The database listened
only on the private Unix socket. Linux ARM64 integration vet passed for
the HTTP package.

Five enrollment tests also passed three times with race detection on
macOS ARM64 and separate disposable PostgreSQL 16.16. Both catalogs
showed zero remaining fixture schemas before server shutdown. Both
temporary workspaces were removed.

With `SHAPEBOX_TEST_DATABASE_URL` selecting an isolated database, run
the HTTP tests on Linux and the enrollment tests on either platform.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestNodeClient(EnrollmentProcessDeath|RotationRestartAndRevocation)$' ./internal/httpapi
tests='^Test(AuditEnrollmentTicketsAndRedeem|RotationReplayOverlapAckAndSequence|ReservedNodeIdentityIssueRedeemReplay|RotationFencesCompetingHostGenerations|UpgradeHeartbeatInvalidation)$'
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run "$tests" ./internal/enrollment
```
