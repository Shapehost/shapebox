# Node enrollment and inventory

An active platform administrator can issue a pool-scoped ticket valid for one minute to one hour. Issuance is idempotent by administrator/key; pool or requested TTL changes conflict. Only the first response returns the random 256-bit token. Metadata replay cannot recover a lost raw token; issue a new key if the issuance response was lost. The database stores only its domain-separated hash.

Redemption validates the signed CSR, locks the ticket, checks database-time expiry after lock acquisition, and atomically records a new Validating node with its certificate, exact CSR digest and consumed receipt. A matching consumed-ticket retry returns the same certificate while that node certificate remains active and unexpired, even if the original ticket TTL passed. A different CSR conflicts; revocation/expiry disables replay. The issuer signs one-hour client certificates; the store independently checks key match, chain, client purpose, node URI and a maximum 24-hour validity span.

Heartbeat transport must verify TLS client chains before calling the store. The store additionally matches exact certificate DER fingerprint and serial against current database identity, re-checks expiry/revocation after acquiring the node lock, and accepts only increasing positive sequences. Capabilities are a bounded JSON object and are untrusted observations. Nodes remain Validating and unschedulable: no Ready transition, installer validation or resource placement is implemented. Revocation serializes against heartbeat updates. Read inventory is limited to 1,000 records and errors beyond that pending pagination.

There is no enrollment ticket cancellation, audit stream, reservation, node command execution or remote generation fencing in this increment. Platform administrator permission is checked against current database user state. Application code must not treat user-supplied actor IDs or unverified certificate objects as transport authorization.

Real PostgreSQL integration tests use disposable unique schemas and cover issuance replay/admin checks, concurrent same-CSR redemption, different-CSR conflict, rollback, expiry while blocked on a row lock, stale heartbeat sequence, certificate expiry and revocation. Run with `go test -race -tags integration ./internal/enrollment` using the protected lab DSN.

## Certificate rotation

`Rotate` requires a verified node TLS identity, a stable rotation key and a signed CSR with a new public key. The agent must persist its pending key/CSR before sending. The transaction locks the node first, validates certificate eligibility using fresh database time, moves the previous certificate into overlap for at most five minutes (capped by its own expiry), installs the new active certificate and writes an immutable receipt. Current certificate fields on `nodes` remain a projection; `node_certificates` is authoritative for individual identity eligibility.

Identical-key/CSR replay can use the receipt's still-usable old overlap identity or its new active identity and returns the exact original certificate. A changed CSR conflicts. No second rotation is accepted while a receipt is unacknowledged. `AcknowledgeRotation` requires that receipt's exact new active certificate, retires the old identity and is idempotent. Heartbeat sequences remain global to the node across both identities. Node revocation denies all identities immediately on subsequent requests. The original enrollment ticket cannot recover a retired certificate.

If the response is lost, retry the persisted pending CSR while the old identity is still usable. After installing the new certificate durably, acknowledge with it. An agent offline past both its recovery overlap and old-certificate expiry cannot bypass TLS authentication to recover; explicit operator recovery is required. This increment does not make Validating nodes Ready or provide remote command fencing. Certificate/receipt cleanup and retention remain future work.

## Scoped Linux qualification

Migration 6 adds fresh mTLS challenge/result acceptance, heartbeat-bound generation epochs and effective qualification expiry. `linux_smoke_current` is a scoped evidence flag, never Ready or schedulability. Missing generation invalidates prior evidence. See [contract, protocol and verified limits](../../docs/reports/m1-control-plane-qualification-2026-11-07.md). Automatic production-agent orchestration and retention beyond 1,024 records per node remain open.
