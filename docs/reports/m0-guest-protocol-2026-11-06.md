# Go guest protocol and VMM adapter — 6 November 2026

First swarm implementation increment, not complete M0. Implemented standard-library Go guest readiness/exec over vsock and a typed Firecracker 1.16 Unix HTTP adapter. The [execution queue](../build-execution.md) assigns continued work; the durable task goal remains active.

## Verified

Inside `agents-cloud-m0-01` (Go1.22.2), `go test ./...`, `go test -race ./internal/guestprotocol ./internal/vmm/firecracker ./cmd/lab-runtime`, and `go vet ./...` passed. Both command binaries built with CGO disabled. No dependencies or hosted workflows added.

The updated static guest binary booted through jailer and completed a real vsock readiness request and bounded exec reading `/data/probe`; exact version, request ID, capabilities, exit code and stdout were checked. The [final run receipt](evidence/m0-guest-protocol/m0-8492edea963246d3.json) pins harness and guest binary hashes and records inspected limits/isolation plus successful cleanup. Existing boot behavior remains available without the optional agent flag.

Protocol tests cover malformed/oversized frames, explicit numeric credentials, real UID/GID drop, empty environment, argv handling, combined output bounds, timeout and shutdown cancellation. The agent accepts only host CID2 and bounds active connections. Guest statements are not identity proof; host assignment/generation authorization remains future integration work.

Peer review found that stopping the initial agent could orphan active child commands without their watchdog. The fix propagates server cancellation, closes connections, terminates ordinary command process groups and waits for bounded handler cleanup. A shutdown/reaping regression test and race checks pass; the fixed binary is the one tested live. Deliberate process-group escape remains outside this guest execution mechanism's guarantees.

The typed adapter and `cmd/lab-runtime` driver passed Unix-socket contract tests for API fields, state inspection, deadlines, bounded bodies and errors. Full restore is paused by default. Actual checkpoint/restore tests are next; mocked API success is not checkpoint correctness.

## Harness improvements and limits

Scoped cleanup now records termination failures, refuses file deletion while the cgroup has processes and attempts independent cleanup actions. Serial polling reads a bounded tail and rejects excessive log size. Checkpoint memory lifetime is not covered by this boot-only harness; its separate experiment must retain mapped files until restored runtime exit.

No DNS/egress, hostile-guest network test, clock recovery, full checkpoint or Android result is claimed. M0-02/03/04 remain in progress. The next swarm wave implements restricted networking, checkpoint/restore and a separate Android kernel build candidate. All runtime work remains inside the isolated lab VM; parent applications remain out of scope for mutation.
