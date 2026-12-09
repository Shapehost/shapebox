# Expired node certificate recovery — implementation in progress

This operator recovery is required by the retained cold-owner lifecycle fixture. It is not accepted runtime evidence yet. Normal node startup and mTLS continue to reject expired certificates. Ordinary rotation requires a valid current identity; recovery does not relax that path or create a replacement node.

## Bound authority and durable client state

The offline client prepares a fresh private key and signed CSR under the existing node-state exclusive lock, persisting the exact pending request before ticket issuance. It exposes only node ID, SHA-256 of the prior certificate DER and SHA-256 of CSR DER. Existing server/node CA trust remains pinned. Private key and token files stay protected; credentials must not enter command arguments or logs.

An administrator requests `POST /v1/nodes/{id}/certificate-recovery` with `key`, `prior_fingerprint`, `csr_sha256` and `ttl_seconds` (60–600). Issuance requires the exact current expired certificate and a non-revoked node. Redemption at `POST /v1/node-certificate-recoveries/redeem` uses `token` and `csr_pem` over authenticated server TLS, without presenting expired mTLS. It rechecks administrator eligibility, node/certificate authority and exact CSR binding. The requested key must differ from the prior certificate key.

The ticket authorizes one immutable replacement identity. Exact lost-response redemption may replay only that receipt while its replacement remains current, active and unexpired. Another CSR, stale predecessor, revoked node or ineligible issuer must fail. Client installation verifies the pinned chain, node SAN, fresh validity and pending key before atomic identity replacement; it never falls back to enrollment.

Node ID, pool, sequence, assignments, runtime ownership, command journals and resource holds are preserved. Readiness is invalidated and fresh qualification is required for new work. Historical qualification attempts remain available for explicit typed recovery, and historical cleanup keeps its existing authority rules. Certificate renewal is not proof of runtime readiness or safe resource release.

## Acceptance gates

Tests must cover expired-current success, unexpired/stale/revoked refusal, administrator revocation, wrong CSR/key/token, single-use races, exact lost-response replay, replacement supersession/expiry and preserved node/accounting identity. Offline tests must cover protected pending-state reopening and atomic installation without changing unrelated journals. Actual retained-fixture recovery must prove the same node and holds survive, then complete the existing typed Stop/Delete maintenance through normal authority. That maintenance remains separate from the unchanged failed lifecycle result; a fresh lifecycle run is still required for acceptance.

## Explicit CLI sequence

Stop the node process before opening its existing state directory. Run preparation as the configured node UID with its protected configuration:

```sh
node-agent certificate-recovery-prepare --config /ABSOLUTE/PRIVATE/node.json
```

An authenticated administrator uses the returned nonsecret bindings to issue a ticket into a new file in an existing private directory:

```sh
shapebox user certificate-recovery-ticket --origin https://CONTROL-PLANE \
  --ca-file /ABSOLUTE/PRIVATE/server-ca.pem --state-dir /ABSOLUTE/PRIVATE/admin-profile \
  --node NODE_ID --prior-fingerprint PRIOR_DER_SHA256 --csr-sha256 CSR_DER_SHA256 \
  --request UNIQUE_REQUEST --ttl-seconds 300 --output /ABSOLUTE/PRIVATE/recovery-ticket.json
```

Transfer that protected file through the authorized operator procedure without printing its contents. The node UID redeems it using the same configuration and pending state:

```sh
node-agent certificate-recovery-redeem --config /ABSOLUTE/PRIVATE/node.json \
  --ticket-file /ABSOLUTE/PRIVATE/recovery-ticket.json
```

A lost issuance reply cannot reproduce the bearer token: the replay names the ticket ID; cancel it ([cancelling a certificate recovery ticket](operator/nodes.md#cancelling-a-certificate-recovery-ticket)), then use an explicit fresh issuance request. An outstanding ticket that is no longer wanted, or whose file may have leaked, is cancelled the same way. A lost redemption reply retries the same pending CSR and ticket. Later independent expiry archives the exact completed recovery before preparing a new request; an unresolved predecessor is retained. Successful installation permits ordinary startup but does not itself establish qualification or release any runtime hold. Delete the operator-owned ticket file after successful installation and verification.

Source review cleared CP expiry and SQL corrections `ff773d9`/`e175304`, migration registration `fb7326b`, and offline clients `b83dfe2a40538b0678b252a9326e945796182088`. Actual PostgreSQL recovery passed three tests in 3.708s; HTTP and upgrade tests passed in 2.984s and 2.952s. Native client races passed nodeclient 1.851s/userclient 2.077s, with command-package compile-only credit and four-package vet passing. Installed same-node recovery remains pending.

Actual Linux at frozen `b83dfe2` subsequently verified 1,222 source hashes, passed nodeclient recovery/checkpoint/cancellation tests in 29.180s and userclient in 1.051s, CLI compilation and vet. The executor is attempting installed recovery and typed maintenance; no terminal result is yet established.

Installed maintenance has now exercised preparation, administrator issuance and redemption under the configured UID 61002/service bind layout, then independently verified the exact installed replacement/key/CSR and unchanged NodeID. Earlier configuration-refused attempts made no identity mutation. Normal typed Stop/Delete and final teardown remain pending; this is not fresh lifecycle acceptance.

The retained fixture subsequently completed typed Stop/Delete and normal teardown at 07:45:41.813569 UTC, with all CP holds released before schema disposal. Same-node certificate recovery has bounded installed maintenance evidence; fresh full lifecycle acceptance remains separate and pending. See the [maintenance evidence index](reports/evidence/m5-cold-owner-lifecycle/failed-attempt-1-maintenance/index.json).
