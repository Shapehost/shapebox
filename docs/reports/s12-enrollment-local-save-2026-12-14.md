# Node enrollment after a failed local save, 14 December 2026

The [node client](../../internal/nodeclient/client.go) published the
assigned node ID to the relay before saving its certificate. Four
[Linux test cases](../../internal/nodeclient/enrollment_persistence_linux_test.go)
observed this during a failed file or directory sync. The client also
retained the issued identity in memory after reporting an error.

The client now publishes the ID only after both syncs succeed. If either
fails, it restores the prior in-memory state under the existing lock.
The operating system may already have applied the rename when the directory
sync fails. The client leaves that file alone.

| Injected error | Retry on the same client | Close and reopen |
| --- | --- | --- |
| Temporary file sync | Requires the original ticket and CSR | Original CSR remains on disk and redemption runs again |
| State directory sync after rename | Requires the original ticket and CSR | The visible identity passes validation after the fixture ticket is removed |

After either error, the relay saw no new ID. A heartbeat failed locally
and a retry with a missing ticket failed. After recovery, the original
CSR remained in use. A second open without the ticket completed one
authenticated heartbeat at sequence 1.

## Scope and verification

The client tests used ephemeral test certificates and a loopback TLS
fixture inside a non-root Linux ARM64 container with external networking
disabled. The fixture issues certificates locally. Separate PostgreSQL
tests cover the control plane's replay and audit behavior. The
[process-death test](s12-enrollment-process-death-2026-12-14.md) covers
response loss before the client receives any bytes. None of these tests
establishes physical power-loss durability or installed service restart
behavior.

Go 1.27.3 ran ten Linux client tests three times under the race detector.
The three enrollment tests passed with race detection on macOS ARM64
using disposable PostgreSQL 16.16 on a private Unix socket.

```sh
tests='^Test(EnrollmentRequiresDurableIdentity|ExpectedNodeEnrollmentBinding|EnrollmentTicketRequiredOnlyBeforeIdentity|VerifiedRevocationStopsAndPersists|HeartbeatLostReplyThenStaleAcknowledgementAfterRestart|TicketlessRestartRetainsEnrolledIdentity|NodeTrustEnrollmentUsesActiveMember|RotationSurvivesLostResponsesAndRestarts|IdentityPersistsAndExcludesConcurrentAgent|SaveIsPrivateAndSequenceSurvives)$'
go test -race -count=3 -run "$tests" ./internal/nodeclient
go vet ./internal/nodeclient
# Use a disposable database selected by SHAPEBOX_TEST_DATABASE_URL.
go test -race -count=1 -tags integration \
  -run '^Test(ReservedNodeIdentityIssueRedeemReplay|RotationReplayOverlapAckAndSequence|AuditEnrollmentTicketsAndRedeem)$' ./internal/enrollment
```
