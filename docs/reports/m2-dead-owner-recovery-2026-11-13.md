# Explicit dead-owner recovery — 13 November 2026

Status: implementation pending validation on `codex/runtime-dead-owner-recovery`, based on merged [PR #62](https://github.com/ccycv/agents-cloud/pull/62), commit `31e7c269`, reviewed at `c543a8e`. No source-check or actual helper-crash qualification is claimed yet.

## Planned boundary

Provide an explicit root-operator helper API and vmctl command. The manager/fleet must persist recovery intent and an immutable receipt, verify that the recorded owner is dead, and validate exact same-boot resource ownership before cleanup. Missing, ambiguous, live or replaced ownership must fail closed.

Recovery must not signal processes, adopt an existing runtime or automatically resurrect a guest. Retained disks remain charged; a cleanup receipt is not authority to release disk reservations or erase durable guest data. Existing ownership records supply evidence, not blanket permission to mutate resources.

## Acceptance pending

Test durable intent/result ordering and replay, dead-owner checks, live/reused PID rejection, boot mismatch, replaced resource identities, partial cleanup and interrupted recovery. Then qualify a deliberately owned helper crash with exact source and runtime evidence, explicit operator recovery, retained disks, no resurrection and complete fixture cleanup. No actual result is claimed before that run.

Root owns API/CLI integration and remote execution; source workers own common/Linux manager and fleet behavior. Offline disk snapshots remain the next substantive product capability after this recovery boundary. Broader helper/guest failure matrices, M3 desktop/private previews, durable off-host snapshots and full M0–M7 acceptance remain open.

## Focused source validation

The focused command `go test -p 1 -race -count=1 -timeout=5m ./internal/hostruntime ./internal/localhelper ./internal/serviceinstall ./cmd/node-agent ./cmd/vmctl` passed: hostruntime 5.979 seconds, localhelper 6.469 seconds, serviceinstall 1.050 seconds, node-agent 1.015 seconds and vmctl 1.086 seconds. Vet passed for the same packages. Linux node-agent (including helper), control-plane and vmctl builds and Darwin arm64 vmctl passed. A later CLI error-wording change is nonbehavioral and was made after these checks; the results bind the tested revision.

The first transfer failed with an SSH multiplexing file-descriptor `Message too long` error before the source build. Transfer and validation succeeded using a fresh strict SSH connection without multiplexing. This was transport tooling failure, not product acceptance. Actual helper-crash/recovery evidence remains pending.

## Explicit operator invocation

Run as root against the configured protected helper and its separate root-only recovery socket:

```sh
vmctl node runtime-recover --helper-config /etc/agents-cloud-services/helper.json --operation START_OPERATION_ID --command-sha EXACT_START_COMMAND_SHA256 --recovery-id STABLE_RECOVERY_ID
```

Use the exact original operation and command digest, with one stable recovery ID. The CLI checks the recovery socket's root ownership, Unix-socket type and mode 0600. The helper must independently prove dead ownership and exact resource identity; the operator invocation does not bypass those checks. If the response is lost or uncertain, inspect or retry the same recovery identity. Do not substitute a new ID or infer that cleanup did not happen.

A successful receipt records bounded cleanup and preserved disks. It does not release disk reservations, delete guest data, signal or adopt a process, or start a replacement VM. Control-plane stopped-state reconciliation and any later explicit cold start are separate actions. If startup or identity proof fails, retain the records and resources; do not manually remove them to make the qualifier pass.
