# Machine creation across two control-plane crashes, 16 December 2026

**Five runs passed.** The [Linux test](../../internal/httpapi/machine_create_crash_linux_integration_test.go)
sent an authenticated machine creation request to the actual HTTPS
service. Each run used three separate control-plane processes, one
loopback address and one disposable PostgreSQL schema. The same session
and idempotency key survived both service deaths. The database stayed up.

## Evidence for M2-05

1. A separate transaction locked the audit chain head. PostgreSQL
   reported the service waiting for that transaction on the final
   audit read. Its backend held write locks on operations, machines,
   reservations, incarnations and outbox events. Other connections saw
   no admission rows.
2. The test sent SIGKILL to that child and verified its signal exit
   and the interrupted HTTPS connection. It released the blocker and
   waited for the abandoned backend to disappear. All five tables were
   empty. The audit head sequence and hash were unchanged and there was
   no machine creation event.
3. The second process returned HTTP 202 with a fresh admission. The
   test killed this process after receiving the response and before
   any node acknowledgement.
4. The third process returned HTTP 202 with the replay flag and the
   same machine response. Another key returned HTTP 409 with
   `no_capacity`. The simulated node was still Ready. The sole
   reservation still charged one vCPU, 768 MiB of memory and 768 MiB of
   disk. The operation, assignment, machine, inventory admission result,
   outbox event ID and payload, and audit event agreed. There were no
   command receipts. The replacement stopped cleanly on SIGTERM.

The earlier [store test](../../internal/machines/create_retry_integration_test.go)
terminated the database backend during outbox insertion. The
[event-stream test](s42-machine-replay-2026-12-14.md#local-control-plane-restart-and-cli-precision)
followed an existing operation through restart. This test interrupts
the service during creation. Node qualification and capacity were
fixtures. No node agent ran. Installed Firecracker, TAP and disk cleanup,
power loss and two-host placement remain open.

## Reproduction

Use an isolated disposable Linux environment with PostgreSQL 16, a fresh
`shapebox_test` database and an explicit `SHAPEBOX_TEST_DATABASE_URL`.
The [shared process fixture](../../internal/httpapi/oidc_restart_linux_integration_test.go)
requires a user, literal loopback address and port in the URL. The only
optional query is `sslmode=disable`. It clears ambient PostgreSQL settings,
pins the fresh schema in the child and uses a temporary TLS certificate.
Remove the environment even if the test times out.

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -f "$work/control-plane" "$work/http.test" && rmdir "$work"' EXIT
  export CGO_ENABLED=0 GOMAXPROCS=2
  go build -trimpath -o "$work/control-plane" ./cmd/control-plane
  go test -tags integration -trimpath -c -o "$work/http.test" ./internal/httpapi
  export SHAPEBOX_TEST_CREATE_CONTROL_PLANE="$work/control-plane"
  export SHAPEBOX_TEST_OIDC_CONTROL_PLANE="$work/control-plane"
  "$work/http.test" -test.v -test.timeout=120s -test.count=5 \
    -test.run='^Test(OIDCRestartDatabaseGuard|OIDCPendingProcessRestart|MachineCreateControlPlaneCrash)$'
)
```

The run used Go 1.27.3 static Linux ARM64 binaries without race
instrumentation and PostgreSQL 16.16 in a loopback-only container with
a read-only root, no capabilities, no host mounts and a private tmpfs.
All 15 results explicitly passed, including the shared database guard
and OIDC restart regression. No HTTP test schema remained. PostgreSQL
stopped and the container was removed. Linux ARM64 integration vet passed.

| Binary | SHA-256 |
| --- | --- |
| Control plane | `bcfb4d37a45da89e57525a8edb0c2caa14d47c03c8b0d43a2c0fcb3e1fc34ada` |
| HTTP integration test | `b0ecd8927369ca20a98e0d0b22624b167393ebfe4ff8c6f8514dd7b8500b9565` |

## Post-acknowledgement extension on 27 December

The five historical runs above ended before node acknowledgement.
At `ede5fb3b7` and `c373a6b16` the third service returns the pending
assignment over mTLS and records its acknowledgement. The fixture
kills that process and sends the same acknowledgement to a fourth
service. Require the original receipt including its timestamp, scope
`assignment_received` and `executed=false`. A changed command digest
must return HTTP 409. The next poll must return a null command.
The same project request must replay the original admission and the
database must still hold the exact assignment, CPU, memory and disk.

The [loopback job](../ci.md#why-cmdshapebox-has-its-own-job) requires
this path explicitly. At `b293b62782ab790a220c5f57df496742d59ed606`
the [hosted job](https://github.com/Shapehost/shapebox/actions/runs/52071094686/job/161005879435)
logged the mTLS replay with one held assignment and no redelivery.
`TestMachineCreateControlPlaneCrash` passed in 0.81 seconds, including
the receipt, conflict, reservation and clean shutdown checks. The client uses a
fixture identity and keeps the first acknowledgement for comparison.
This covers neither node journal recovery nor a running guest.
