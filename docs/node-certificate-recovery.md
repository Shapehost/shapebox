# Expired node certificate recovery — implementation in progress

This operator recovery is required by the retained cold-owner lifecycle fixture. It is not accepted runtime evidence yet. Normal node startup and mTLS continue to reject expired certificates. Ordinary rotation requires a valid current identity; recovery does not relax that path or create a replacement node.

## Bound authority and durable client state

The offline client prepares a fresh private key and signed CSR under the existing node-state exclusive lock, persisting the exact pending request before ticket issuance. It exposes only node ID, SHA-256 of the prior certificate DER and SHA-256 of CSR DER. Existing server/node CA trust remains pinned. Private key and token files stay protected; credentials must not enter command arguments or logs.

An administrator requests `POST /v1/nodes/{id}/certificate-recovery` with `key`, `prior_fingerprint`, `csr_sha256` and `ttl_seconds` (60–600). Issuance requires the exact current expired certificate and a non-revoked node. Redemption at `POST /v1/node-certificate-recoveries/redeem` uses `token` and `csr_pem` over authenticated server TLS, without presenting expired mTLS. It rechecks administrator eligibility, node/certificate authority and exact CSR binding. The requested key must differ from the prior certificate key.

The ticket authorizes one immutable replacement identity. Exact lost-response redemption may replay only that receipt while its replacement remains current, active and unexpired. Another CSR, stale predecessor, revoked node or ineligible issuer must fail. Client installation verifies the pinned chain, node SAN, fresh validity and pending key before atomic identity replacement; it never falls back to enrollment.

Node ID, pool, sequence, assignments, runtime ownership, command journals and resource holds are preserved. Readiness is invalidated and fresh qualification is required for new work. Historical qualification attempts remain available for explicit typed recovery, and historical cleanup keeps its existing authority rules. Certificate renewal is not proof of runtime readiness or safe resource release.

## Acceptance gates

Tests must cover expired-current success, unexpired/stale/revoked refusal, administrator revocation, wrong CSR/key/token, single-use races, exact lost-response replay, replacement supersession/expiry and preserved node/accounting identity. Offline tests must cover protected pending-state reopening and atomic installation without changing unrelated journals. Actual retained-fixture recovery must prove the same node and holds survive, then complete the existing typed Stop/Delete maintenance through normal authority. That maintenance remains separate from the unchanged failed lifecycle result; a fresh lifecycle run is still required for acceptance.
