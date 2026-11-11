# Owned helper guest execution — verified bounded acceptance, 11 November 2026

This increment adds the immutable guest-exec command, dedicated `linux_guest_exec` grant and durable executor behind the owned Unix helper boundary. It is not an authenticated public API or CLI capability. Actual run `service-split-150186a19f4c` passed with verified cleanup in 522.810566 seconds. Both running guests returned their distinct root/data markers, exact replay produced one side effect per guest, all four grant negatives were denied, and the 64-byte output/200-millisecond timeout bound passed. This is helper-level evidence, not public project authorization acceptance.

[Final receipt](evidence/m3-guest-exec-helper/service-split-150186a19f4c.json) and [source manifest](evidence/m3-guest-exec-helper/tested-source-sha256.json) bind 285 matching source files.

## Current validation

Shared command/grant race tests passed in 1.020 s and 1.026 s, with vet passing. The initial helper suite passed in 6.365 s. Runtime fixtures initially failed their trusted-path setup and reached a three-minute timeout; production trust requirements remain intact. The fixtures were corrected to use `/run` and bounded waits. Final runtime race tests passed in 8.024 s and helper race tests in 6.377 s, with vet, four Linux component builds and the Darwin CLI build passing. The added concurrency regression passed race testing in 1.025 s with vet after permitting legitimate EOF during shutdown. [Contract tests](evidence/m3-guest-exec-helper/contract-tests.log), [runtime/helper tests and builds](evidence/m3-guest-exec-helper/runtime-helper-tests-builds.log) and [concurrency regression](evidence/m3-guest-exec-helper/concurrency-test.log) preserve the validation results. The live result above separately establishes bounded two-guest helper acceptance.

Validation commands (Go 1.27.3 inside the isolated VM):

```sh
go test -p 1 -race -count=1 -timeout=3m ./internal/guestexec ./internal/executiongrant
go vet ./internal/guestexec ./internal/executiongrant
go test -p 1 -race -count=1 -timeout=3m ./internal/hostruntime ./internal/localhelper
go vet ./internal/hostruntime ./internal/localhelper
go test -race -count=1 -timeout=30s -run '^TestRuntimeExecHTTPBoundDoesNotStarveLifecycleAndShutdown$' ./internal/localhelper
```

Linux builds used `CGO_ENABLED=0 go build` for node-agent, vmctl, control-plane and guest-agent. The vmctl cross-build used `GOOS=darwin GOARCH=arm64 CGO_ENABLED=0`.

## Retained live setup failure

First actual attempt `service-split-9b087c18ae51` failed before guest boot because CPU delegation was again missing at the isolated VM root cgroup. Automatic cleanup was verified. Root restored the documented delegation only inside the isolated VM immediately before retry; this is lab prerequisite restoration, not a verified persistent production fix. The subsequent retry passed; this does not establish persistent delegated-service provisioning. No guest-exec acceptance is credited to this failed setup attempt.

## Scope of verified evidence

The fixture used two already-running owned microVMs through the configured unprivileged agent identity. It verified distinct root/data markers and correct targeting, exact durable replay with one side effect, wrong start-scope/hash/node/expired grant denial, and bounded output/timeout. The encompassing lifecycle fixture completed with cleanup. Crash/uncertainty, stop/shutdown concurrency and private result expiry are covered by focused tests; they were not injected into this live two-guest run.

The [contract](../architecture/authenticated-guest-exec.md) specifies canonical command identities, fixed guest UID/GID 0, a maximum five-minute command lifetime, short-lived grants, retrieval expiry 15 minutes after command expiry, and permanent no-rerun tombstones. Physical private-content removal occurs on access or an instantiated executor's sweep; offline bytes may remain until access.

## Parent comparison

[Before](evidence/m3-guest-exec-helper/parent-before.json) at 13:42:40.493620Z and [after](evidence/m3-guest-exec-helper/parent-after.json) at 13:55:34.904034Z show identical containers and firewall. Service `askio-phase1-original500-domain-validation-d20b46ea1a5c-v1.service`, added during the previous observation interval, was no longer running. Read-only systemctl inspection reported failed/exit-code 1. Its cause is unknown; this task made no parent application writes or remediation. There is no blanket service-preservation claim.

## Next vertical slice

Control-plane admission must authorize the current project manager and current running machine assignment/incarnation, create an immutable exec identity and private request record, and deliver the exact shared command to the current node. Dedicated grants must bind that command's digest and owner incarnation. The node must persist intent before sending, persist results before acknowledgement and retain UNKNOWN without rerunning after an ambiguous guest reply.

Proposed HTTP routes are POST `/v1/projects/{project}/machines/{machine}/exec` and GET `/v1/projects/{project}/machines/{machine}/exec/{exec_id}`. Current membership and exec permission apply to reads and replay disclosure, with Origin/CSRF on cookie mutations. Private argv/environment/output must stay out of generic events, outbox payloads and logs. Before public enablement, fix aggregate admission/storage limits, implement expiry enforcement and permission/crash tests, then verify authenticated CLI execution end to end. No control-plane implementation is claimed in this increment.

Guest files, PTY, desktop/private previews and the wider M0–M7 gates remain open.
