# Node certificate rotation — 6 November 2026

Current increment `codex/node-certificate-rotation` adds durable rotation receipts, a certificate identity table/backfill in migration 5, persisted pending agent key/CSR, bounded old-certificate overlap and new-certificate acknowledgement. Unit/real-PostgreSQL/race/vet progress is recorded below; actual process smoke subsequently passed as recorded below. Exact commit `77507443d8bccb9fb458810a08bec4552765a382` passed review with no blockers and source/harness hash verification; [PR #12](https://github.com/ccycv/agents-cloud/pull/12) merged as `f1315c6`.

## Contract

The agent persists its new private key, CSR and stable rotation key before requesting rotation. The store locks the node, validates eligibility with fresh database time, issues one new active identity and permits the old identity to overlap for at most five minutes, capped by its expiry. Matching rotation-key/CSR replay returns the exact issued certificate; another CSR conflicts. A second rotation is rejected while its predecessor remains unacknowledged.

The agent durably installs the new certificate and acknowledges using that exact new identity. Acknowledgement retires the old certificate and is idempotent. Heartbeat sequence is global across both identities; revocation rejects both. A lost response is retried with the persisted CSR while authentication remains valid. Beyond the recovery overlap/expiry, the agent fails closed for explicit operator recovery rather than silently re-enrolling. Nodes remain Validating, not Ready.

## Validation progress and corrected finding

Root reports full unit and real-PostgreSQL race checks plus vet passed before a response-handling review found that an interrupted response body was incorrectly classified as a permanent failure. The client was corrected and a partial-acknowledgement-body-drop/restart regression test added. The later focused race run passed enrollment (7.790 seconds), HTTP API (2.130 seconds), node client (1.145 seconds), node PKI (1.074 seconds) and vmctl (1.031 seconds); full vet also passed. Do not relabel the earlier full run as testing the later body-read fix.

Executed checks (Go 1.27.3, PostgreSQL 16.15):

```sh
go test -p 2 ./...
go test -p 2 -race -tags integration -count=1 ./...
# After the response-body fix and additional competing-rotation test:
go test -p 2 -race -tags integration -count=1 ./internal/enrollment ./internal/httpapi ./internal/nodeclient ./internal/nodepki ./cmd/vmctl
go vet -tags integration ./...
python3 -m py_compile scripts/lab/node_rotation_smoke.py
```

Migration 5 backfills existing certificate identities and issuer-directory creation now fsyncs its parent; root reports their tests passed. `scripts/lab/node_rotation_smoke.py` exercised actual processes. Its passing result and hash-bound receipt are recorded below; final reviewed commit `77507443d8bccb9fb458810a08bec4552765a382` and PR #12 merge `f1315c6` are recorded.

## Remaining gates

No complete M1 or production readiness claim follows. Ready requires mandatory isolated smoke qualification; installer/preflight/apply, scheduling, node commands/remote fencing, certificate/receipt retention and operator recovery workflows remain separate work. Original independent dedicated-host and Android full-VM/checkpoint/100-cycle requirements remain open.

## Actual process rotation, outage and revocation

Run [`node-rotation-42fafe7a98c0`](evidence/m1-node-rotation/node-rotation-42fafe7a98c0.json) passed in 1.967409 seconds with cleanup verified. The receipt pins source/binary hashes and harness SHA-256 `540add3197b497f54ff5194e86ae41846cb96189f977d286f89c8cf62a700071`.

The server restarted from PID 146208 to 146230 and the agent retained identity/sequence. Rotation then replaced the private key and certificate while preserving node identity and sequence continuity. After acknowledgement, the old certificate received HTTP 403. A new-certificate CLI heartbeat succeeded. Root started the daemon while the control plane was unavailable, observed bounded retry, restored the server and verified recovery to sequence 5. Revocation caused HTTP 403 and inventory remained Revoked at sequence 5, without an update from the rejected heartbeat.

This actual-process smoke ran within the same isolated VM; its short duration is not a reliability/latency SLO. The response-body finding was resolved and review reported no blockers; final committed-source review passed and PR #12 merged as recorded above. Root subsequently completed a read-only post-rotation parent preservation check: all eight baseline containers and all 55 baseline services were running, and normalized nftables rules were unchanged. Runtime cleanup is recorded by this run's receipt.
