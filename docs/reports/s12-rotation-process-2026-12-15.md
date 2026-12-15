# Node-agent rotation and revocation across process death

Two isolated Linux ARM64 exercises ran on 15 December 2026 UTC. Each used
fresh test credentials, loopback TLS, socket-only PostgreSQL 16.16 and
disposable storage without external networking. Neither used an installed
service manager, guest, helper or shared lab. The [earlier client reopen
test](s12-node-rotation-2026-12-14.md) covers response loss separately.

## Repeatable process test

At `0ad42a45ff36e176277c152378babef9d7fbe70f` the
[integration test](../../cmd/node-agent/rotation_crash_linux_integration_test.go)
passed three times with Go 1.27.3 race detection. On Linux, set
`SHAPEBOX_TEST_DATABASE_URL` to a disposable database and run

```sh
go test -tags integration -race -count=3 -v \
  -run '^TestNodeAgentRotationCrashAndRevocation$' ./cmd/node-agent
```

The test executes the agent entry point in child processes. A handler
blocks the first acknowledgement after seeing the new client certificate.
The test kills the rotating process with SIGKILL and verifies the installed
pending identity and both certificate states. A fresh process using the
same directory retries only the acknowledgement. The original certificate
moves from overlap to retired. There is one rotation request, one receipt,
one audit event and two acknowledgement attempts. The next heartbeat
reaches sequence 2. After revocation, two launches exit 77 with one
revocation message each. The second uses the local revocation marker and
makes no further request.

## Separate running process observation

A separate private harness built the CLI, control plane and node agent from
`5053a2a200093901d68d04ab2ef187f39b0e08d8` for Linux ARM64. A disposable
database trigger paused the acknowledgement update and forced rollback.
After observing that wait, the harness killed the rotating process, removed
the test trigger and confirmed one unacknowledged receipt. A new process
completed that receipt. The database held two certificates, one acknowledged
receipt and one rotation audit event. The following heartbeat reached 2.

In the first run the administrator revoked access before the next start.
In a fresh second run the agent was already running at sequence 3 when
the administrator revoked access. The active process exited 77 about
29.9 seconds after the harness finished confirming revocation and signing
out. This measures the remaining wait after confirmation, not the full
interval from commit. Two subsequent starts in each run exited 77.
Each exit emitted one revocation message. After another 35 seconds the
sequence was still 2 and 3 respectively.

The process exercise does not establish a maximum enforcement interval,
systemd restart behavior, installed relay shutdown, or revocation of
independent storage credentials. Installed M1-05 acceptance remains open.

## Revocation timing on 16 December

The same race command at `3f989fb594f6c845114051ffa31d7fd5757dc23d`
kept a process running with `run --ensure-enrolled` after rotation.
The test waited for heartbeat 3, then revoked the node. In all three
Linux ARM64 runs, the next heartbeat was refused and the process exited
77 with one revocation message. Two restarts each exited 77 without
further requests. The marker and accepted sequence stayed unchanged.

| Run | Lower bound in seconds | Upper bound in seconds |
| --- | ---: | ---: |
| 1 | 30.027003541 | 30.036340640 |
| 2 | 30.037352558 | 30.047179075 |
| 3 | 30.001557945 | 30.008802320 |

The test used one monotonic clock. The commit falls between invocation
and return of the revoke call. The process was still running when the
refused heartbeat reached the handler and had exited when the wait
returned. Subtracting the inner timestamps gives the lower bound and
subtracting the outer timestamps gives the upper bound. Each observed
interval exceeded 30 seconds. None establishes a worst-case limit.
The installed service and relay checks remain open.
