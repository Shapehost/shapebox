# Explicit dead-owner recovery — 13 November 2026

Status: [PR #63](https://github.com/ccycv/agents-cloud/pull/63) is draft; source `0516086` failed actual qualifier `17b492888579` during post-recovery cold start; correction is in progress on `codex/runtime-dead-owner-recovery`, based on merged [PR #62](https://github.com/ccycv/agents-cloud/pull/62), commit `31e7c269`, reviewed at `c543a8e`. Focused source checks are recorded below; final combined helper-crash qualification remains pending; the failed attempt and completed fixture cleanup are recorded below.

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

## Retained failed actual attempt

Run `17b492888579` at source `0516086` failed after 281.377032 seconds with 450 matching source hashes. The owned helper restarted from PID 61300 to 61920 following SIGKILL (systemd code 2/status 9), with `NRestarts` advancing from 0 to 1. Both recorded VMMs were dead. Explicit root recovery produced replayable receipts and preserved disk seals. Control-plane Stop completed, compute reservations were released, and fresh qualification passed.

Cold start then returned `no_capacity`. The original machine generation was `41dd69a72ad646756e5215f319e2440ac60607f51685d8d5047a1cf4fb2bd700`, whereas the current qualified generation was `8562d3f7f2e0a7cf08d5f5f5c507e1de9590c311f4b3c496e809df2664a161ea`. The harness initially compared generations only after automatic renewal; it is being corrected to retain the original generation before the crash. A separate authenticated CLI diagnosis after full readiness also returned `no_capacity`. A timing race is not established as the root cause.

Separate maintenance through the authenticated CLI deleted both machines successfully and completed all owned fixture cleanup. The original run remains failed; these follow-up actions do not convert it into a pass. The retained `service-split-17b492888579-parent-preservation.json` compares 16:36:49.517153–16:54:46.515132 UTC and records unchanged current containers, services and firewall. Source-code acceptance remains failed despite successful separate maintenance cleanup. The narrowly constrained control-plane generation rebind correction passed source validation below; corrected actual acceptance remains pending.

## Corrected source validation

The control-plane inode-only generation rebind correction was implemented and reviewed with no blocking findings. `go test -p 1 -race -count=1 -timeout=5m ./internal/machines ./internal/localhelper ./cmd/vmctl` passed: machines 1.019 seconds, localhelper 6.471 seconds and vmctl 1.093 seconds. Vet passed for the same packages. Linux node-agent, control-plane and vmctl builds and Darwin vmctl passed.

`go test -p 1 -race -tags=integration -count=1 -timeout=5m ./internal/machines` passed in 91.669 seconds, including ten new cases. Nine Python tests passed in 0.018 seconds. These checks do not convert the earlier failed attempt into a pass; the corrected actual run remains pending.
