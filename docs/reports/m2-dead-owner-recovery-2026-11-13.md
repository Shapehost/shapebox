# Explicit dead-owner recovery — 13 November 2026

Status: corrected source `6c20fc8` passed actual run `service-split-138318dfd488` in 523.624518 seconds with cleanup and 453 matching tracked-source hashes. [PR #63](https://github.com/ccycv/agents-cloud/pull/63) is ready for final review; the earlier failed run remains below. This is bounded isolated-VM acceptance, not completion of M0–M7.

## Implemented boundary

The explicit root-operator helper API and vmctl command persist recovery intent and an immutable receipt, verify that the recorded owner is dead, and validate exact same-boot resource ownership before cleanup. Missing, ambiguous, live or replaced ownership must fail closed.

Recovery must not signal processes, adopt an existing runtime or automatically resurrect a guest. Retained disks remain charged; a cleanup receipt is not authority to release disk reservations or erase durable guest data. Existing ownership records supply evidence, not blanket permission to mutate resources.

## Actual acceptance

[Run evidence](evidence/m2-dead-owner-recovery-2026-11-13/service-split-138318dfd488.json) records exact owned-helper SIGKILL (PID 63782 to 64361; systemd code 2/status 9; restart count 0 to 1), both old VMM identities dead, two explicit recovery receipts with exact replay, wrong-hash and live-owner denial, and preserved disk seals. Stop completion and compute release were verified before requalification. Retained disks remained charged until normal deletion.

The original qualified generation `ed1ba6ff469075d50060978e956932c7baf561878183021d5215e80e23fd9c6e` changed to `12ac752e2c285d0c426f567702c176192aced459b82f0d53123fae918e733bbc`. Validated historical and current qualification receipts may authorize an explicit cold start only when the delegated cgroup inode is the sole differing generation field on the same nonzero device. Host boot, helper binary, artifacts, profile, policy, CPU/kernel and storage identity remain exact. The new command binds the current generation while preserving the old command hash and disk lineage; old grants do not become current.

Both guests explicitly advanced from generation 1 to 2 with new boot identities, preserved root/data markers and installed package. A further normal cold start advanced the first guest to generation 3. All 36 guest executions completed; five runtime ownership pairs were checked. Normal deletion released reservations, source images remained unchanged, and fixture cleanup passed.

[The source manifest](evidence/m2-dead-owner-recovery-2026-11-13/service-split-138318dfd488-source-sha256.json) matches 453 tracked files. [Parent preservation](evidence/m2-dead-owner-recovery-2026-11-13/service-split-138318dfd488-parent-preservation.json) verified unchanged current containers, services and firewall from 16:58:45.350321 to 17:08:17.429838 UTC. No parent application mutations were made.

This does not qualify host reboot recovery, arbitrary kernel-held namespace references, hostile concurrent root mutation, active-I/O crash consistency, or clean guest shutdown. Namespace process/descriptor and named-alias checks are bounded. Offline snapshots require separate clean-stop provenance; off-host durability, desktop/private previews, independent-host qualification and full M0–M7 remain open.

## Focused source validation

The focused command `go test -p 1 -race -count=1 -timeout=5m ./internal/hostruntime ./internal/localhelper ./internal/serviceinstall ./cmd/node-agent ./cmd/vmctl` passed: hostruntime 5.979 seconds, localhelper 6.469 seconds, serviceinstall 1.050 seconds, node-agent 1.015 seconds and vmctl 1.086 seconds. Vet passed for the same packages. Linux node-agent (including helper), control-plane and vmctl builds and Darwin arm64 vmctl passed. A later CLI error-wording change is nonbehavioral and was made after these checks; the results bind the tested revision.

The first transfer failed with an SSH multiplexing file-descriptor `Message too long` error before the source build. Transfer and validation succeeded using a fresh strict SSH connection without multiplexing. This was transport tooling failure, not product acceptance. Corrected actual evidence is recorded above.

## Explicit operator invocation

Run as root against the configured protected helper and its separate root-only recovery socket:

```sh
vmctl node runtime-recover --helper-config /etc/agents-cloud-services/helper.json --operation START_OPERATION_ID --command-sha EXACT_START_COMMAND_SHA256 --recovery-id STABLE_RECOVERY_ID
```

Use the exact original operation and command digest, with one stable recovery ID. The CLI checks the recovery socket's root ownership, Unix-socket type and mode 0600. The helper must independently prove dead ownership and exact resource identity; the operator invocation does not bypass those checks. If the response is lost or uncertain, inspect or retry the same recovery identity. Do not substitute a new ID or infer that cleanup did not happen.

A successful receipt records bounded cleanup and preserved disks. It does not release disk reservations, delete guest data, signal or adopt a process, or start a replacement VM. Control-plane stopped-state reconciliation and any later explicit cold start are separate actions. If startup or identity proof fails, retain the records and resources; do not manually remove them to make the qualifier pass.

## Retained failed actual attempt

Run `17b492888579` at source `0516086` failed after 281.377032 seconds with 450 matching source hashes. The owned helper restarted from PID 61300 to 61920 following SIGKILL (systemd code 2/status 9), with `NRestarts` advancing from 0 to 1. Both recorded VMMs were dead. Explicit root recovery produced replayable receipts and preserved disk seals. Control-plane Stop completed, compute reservations were released, and fresh qualification passed.

Cold start then returned `no_capacity`. The original machine generation was `41dd69a72ad646756e5215f319e2440ac60607f51685d8d5047a1cf4fb2bd700`, whereas the current qualified generation was `8562d3f7f2e0a7cf08d5f5f5c507e1de9590c311f4b3c496e809df2664a161ea`. The harness initially compared generations only after automatic renewal; the corrected harness retains the original generation before the crash. A separate authenticated CLI diagnosis after full readiness also returned `no_capacity`. A timing race is not established as the root cause.

Separate maintenance through the authenticated CLI deleted both machines successfully and completed all owned fixture cleanup. The original run remains failed; these follow-up actions do not convert it into a pass. The retained `service-split-17b492888579-parent-preservation.json` compares 16:36:49.517153–16:54:46.515132 UTC and records unchanged current containers, services and firewall. Source-code acceptance remains failed despite successful separate maintenance cleanup. The narrowly constrained control-plane generation rebind correction passed source validation below; corrected actual acceptance is recorded separately above.

## Corrected source validation

The control-plane inode-only generation rebind correction was implemented and reviewed with no blocking findings. `go test -p 1 -race -count=1 -timeout=5m ./internal/machines ./internal/localhelper ./cmd/vmctl` passed: machines 1.019 seconds, localhelper 6.471 seconds and vmctl 1.093 seconds. Vet passed for the same packages. Linux node-agent, control-plane and vmctl builds and Darwin vmctl passed.

`go test -p 1 -race -tags=integration -count=1 -timeout=5m ./internal/machines` passed in 91.669 seconds, including ten new cases. Nine Python tests passed in 0.018 seconds. These checks do not convert the earlier failed attempt into a pass; the corrected actual run is recorded separately above.
