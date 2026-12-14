# Checkpoint export request validation, 14 December 2026

[CheckExportRequest](../../internal/checkpointpublication/export_request.go)
compares synthetic records for the three proposed scopes in
[§2.2](../design/m5-06-durable-suspend-fenced-recovery.md#22-what-is-uploaded).
It compares the helper node and generation with the pinned manifest and
checks the entire source against an independently supplied owner record.
That covers project, assignment, disk owner, start and suspend operations
and their command hashes. A second node still fails when its request,
binding and hold agree with each other.

The [hold](checkpoint-export-hold-2026-12-14.md) uses the stable command
digest. A separate digest binds the complete request, including scope,
attempt and any byte range or terminal decision. Changing attempts requires
a new binding. An unreadable hold blocks every scope.

| Scope | Additional checks |
| --- | --- |
| Begin | Matching observed KVM digest, absent or matching hold, no terminal decision |
| Read | Exact hold, no terminal decision, positive range within one role and at most one 8 MiB codec chunk in length |
| Release | Matching terminal decision digest, no range, matching hold or confirmed absence on retry |

The [tests](../../internal/checkpointpublication/export_request_test.go)
cover all five roles, final bytes, integer overflow, changed range, wrong
scope, owner substitutions, competing holds and terminal replay. On macOS
ARM64 with Go 1.27.3, both commands passed.

```sh
go test -race -count=3 -run '^TestExportRequest' ./internal/checkpointpublication
go test -count=1 ./internal/checkpointpublication
```

These bindings are unsigned. The fixture assumes independently verified
inputs, including the current attempt and terminal decision. It cannot
detect identical replay within that attempt, authenticate a node, enforce
expiry or serialize cancellation. No execution grant, helper route, store
access, guest memory read, upload or production admission was added.
