# Control-plane Linux qualification challenges

The isolated installed-service run `service-split-e1768cd38aac` passed in 19.965044 seconds, including a fresh challenged jailed microVM, control-plane acceptance, exact replay after server restart and generation-reversion invalidation. Cleanup and normalized lab-network preservation passed. This adds durable control-plane acceptance of a scoped Linux smoke; node state remains `Validating` and responses explicitly retain `ready:false`.

## Contract and persistence

Migration 6 adds per-node reported generation and monotonically increasing qualification epoch, plus durable challenge/result records. Composite foreign keys prevent cross-node qualification pointers, and completeness constraints require an expiry for every accepted receipt. Existing inventory, certificate identities and heartbeat sequences survive upgrade. Missing or changed `capabilities.host_generation_sha256` invalidates the current qualification and advances the epoch. A later A→B→A transition cannot resurrect an old result. Stale heartbeat sequences cannot perform the update.

Two machine-only POST endpoints use the existing verified mTLS chain and database certificate identity checks, reject browser cookies/origins and accept strict bounded JSON:

- `/v1/nodes/qualification/challenge`: canonical 32-hex `key` and 64-hex `generation_sha256`. A heartbeat from that generation must be less than two minutes old. The server generates the challenge ID, used as the helper smoke operation ID, with a five-minute expiry. Same-key retries return the exact challenge; another uncompleted live challenge in the same epoch is refused.
- `/v1/nodes/qualification/result`: the version-2 helper receipt itself. The server requires full network/isolation/block/resource-limit/cleanup evidence, valid host-generation binding, the authenticated node's challenge, matching current epoch/generation, execution after challenge issuance and completion within its expiry. A future completion is allowed at most five seconds of clock skew, and smoke duration is bounded to two minutes.

The identity row lock serializes challenge creation and acceptance with heartbeat changes, rotation and revocation. Accepted evidence receives a canonical SHA-256 digest and a fifteen-minute validity window. An exact replay returns the original result without refreshing validity; changed evidence under the same challenge conflicts. Challenge expiry still applies to acceptance/replay. Accepted receipts and their timestamps remain historical evidence after invalidation.

Admin inventory and heartbeat responses expose `linux_smoke_current`. Inventory computes this against qualification expiry, fresh heartbeat, certificate expiry and revocation; it does not rely on a background sweep to hide stale evidence. This field is not schedulability or Ready. Qualification history is currently bounded to 1,024 records per node and fails closed at that limit pending a retention design.

A node certificate authorizes host-reported evidence; this is not remote attestation against a compromised node. Approved package/image policy, complete preflight binding, automatic node-agent orchestration, broader resource stress and the final readiness decision remain separate work. The production inventory agent currently omits the generation field and thus cannot retain a prior qualification by accident; the lab fixture explicitly drives the new protocol with its enrolled identity.

## Validation

On Go 1.27.3 / PostgreSQL 16.15 in the isolated Ubuntu 24.04 lab:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/hostruntime ./internal/enrollment ./internal/httpapi ./migrations
go vet -tags=integration ./internal/hostruntime ./internal/enrollment ./internal/httpapi ./migrations
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --qualification
```

The live run passed. Final race tests after adding API rejection, stale-heartbeat and version-5 upgrade coverage passed in 1.952, 8.143, 2.654 and 4.252 seconds respectively; vet passed. The first live run `service-split-a11a51c574ad` (19.84185 seconds, cleanup passed) passed before final review tightened the cross-node pointer and non-null expiry constraints; it is retained separately from the final-source run. Python syntax and diff checks passed. [135 final source/module/SQL/harness hashes](evidence/m1-control-plane-qualification/tested-source-sha256.json) match the tested VM; [the live receipt](evidence/m1-control-plane-qualification/service-split-e1768cd38aac.json) separately binds the executable and harness digests.

Database tests exercise challenge and result replay, concurrent acceptance, conflicting receipts, generation reversion, omitted generation, expired challenges/results, stale heartbeat, cross-node submission, revocation, legacy/incomplete/incorrect evidence and future/predating timestamps. HTTP tests reject missing certificates, browser credentials and unknown fields on both endpoints. Migration tests exercise concurrent/checksummed apply, replay and version-5 inventory preservation.

The actual protocol flow used the installed root helper and authenticated unprivileged smoke client, not fabricated success evidence: report a generation, obtain a challenge, boot a fresh jailed guest with that operation ID, submit its receipt, restart the control plane, verify exact result replay, confirm `linux_smoke_current:true` with state `Validating`, then change/revert generation and confirm stale result HTTP 409 plus `linux_smoke_current:false`. Existing runtime cancellation/restart and network isolation checks also passed.

## Preservation and remaining work

All runtime changes remained inside `agents-cloud-m0-01`. The fresh read-only [parent observation](evidence/m1-control-plane-qualification/parent-observation.json) retained all eight baseline container ID/name pairs and normalized firewall rules. The previously recorded rtkit-daemon discrepancy persists: 54/55 baseline services running; uuidd and `askio-phase1-lock-attribution-checks-c08486d07db0-v1.service` additionally running. These unrelated services were only observed. Cause remains unknown; no parent service was changed or restarted.

Next is node-agent/helper integration to observe the current generation, persist challenge progress, run mandatory qualification and retry safely without silently changing operation identity. Complete preflight/policy binding and a reviewed Ready transition follow. Runtime reconciliation, supported installation/recovery and the original independent-host/off-host, Android-cycle, active-I/O and M2–M7 gates remain open.
