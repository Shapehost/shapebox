# Node enrollment and inventory

An active platform administrator can issue a pool-scoped ticket valid for one minute to one hour. Issuance is idempotent by administrator/key; pool or requested TTL changes conflict. Only the first response returns the random 256-bit token. If the issuance response was lost, replay the same request for its non-secret metadata. Reconcile and withdraw unused authority before considering a replacement. The database stores only its domain-separated hash.

Redemption validates the signed CSR, locks the ticket, checks database-time expiry after lock acquisition, and atomically records a new Validating node with its certificate, exact CSR digest and consumed receipt. A matching consumed-ticket retry returns the same certificate while that node certificate remains active and unexpired, even if the original ticket TTL passed. A different CSR conflicts; revocation/expiry disables replay. The issuer signs one-hour client certificates; the store independently checks key match, chain, client purpose, node URI and a maximum 24-hour validity span.

Heartbeat transport must verify TLS client chains before calling the store. The store additionally matches exact certificate DER fingerprint and serial against current database identity, re-checks expiry/revocation after acquiring the node lock, and accepts only increasing positive sequences. Capabilities are a bounded JSON object and are untrusted observations. Revocation serializes against heartbeat updates. Enrollment starts in
`Validating`. The [inventory view](../../migrations/0008_qualification_retirement.sql)
reports `Ready` for `linux_microvm` when current Linux smoke evidence and
a matching approved artifact policy are both present. Placement still
checks capacity and other admission conditions. [Inventory pages](node_pages.go)
contain up to 1,000 nodes, ordered by ID. The legacy unpaginated listing
refuses larger results.

Platform administrator permission is checked against current database user state. Application code must not treat user-supplied actor IDs or unverified certificate objects as transport authorization.

Real PostgreSQL integration tests use disposable unique schemas and cover issuance replay/admin checks, concurrent same-CSR redemption, different-CSR conflict, rollback, expiry while blocked on a row lock, stale heartbeat sequence, certificate expiry and revocation. Run with `go test -race -tags integration ./internal/enrollment` using the protected lab DSN.

## Ambiguous enrollment handoff

The issuing administrator can call [ReconcileTicket](ticket_reconciliation.go)
inside the control plane with the original request key, pool, TTL, ticket ID,
reserved node ID and exact database expiry. Retain the fractional seconds
from issuance. A transport's whole-second deadline is insufficient.
The method has no HTTP endpoint. It never needs the ticket token or its hash.

`InspectTicket` returns the status while holding the same row lock used by
redemption. A pending observation can immediately become stale.
`WithdrawUnusedTicket` settles the race in one transaction. If unused, even
after expiry, the ticket is cancelled with the existing audited withdrawal
reason. Prior cancellations retain their original reason and timestamp.
On a failed or uncertain commit, preserve the staging journal and query
the same attempt again.

Both modes require exactly one matching issuance event and, for a settled
ticket, exactly one corresponding redemption or cancellation event. The
[audit lookup](../audit/enrollment.go) checks the selected row hashes,
administrator identities, reservation, requested TTL and event order.
It preserves a different administrator's prior cancellation and checks the
recorded reason. A missing, duplicate or contradictory event prevents a
receipt and any new withdrawal. This includes reservations issued before
audit logging began. Administrators can still use [CancelTicket](ticket_cancellation.go)
to cancel an unused legacy ticket. Full audit chain verification and
external anchoring remain separate.

For a consumed ticket, both modes check the originally issued certificate
against the reserved node, pool, certificate record and a locally trusted CA
at redemption time. A reconciler without a signing key can use a locally
configured active or verify-only CA fingerprint. The redemption event must
match the original certificate fingerprint and CSR digest even after key
rotation. The result includes that fingerprint and current node revocation
status. Supply the intended host's signed CSR independently to
check its exact digest and public key. Without it, `CSRMatched` is false.
A mismatch or missing issuer evidence requires investigation. Reconciliation
does not revoke the node, prove host possession, certify current access or
authorize cleanup. Check the installed identity and credential retirement
separately before proceeding.

## Certificate rotation

`Rotate` requires a verified node TLS identity, a stable rotation key and a signed CSR with a new public key. The agent must persist its pending key/CSR before sending. The transaction locks the node first, validates certificate eligibility using fresh database time, moves the previous certificate into overlap for at most five minutes (capped by its own expiry), installs the new active certificate and writes an immutable receipt. Current certificate fields on `nodes` remain a projection; `node_certificates` is authoritative for individual identity eligibility.

Identical-key/CSR replay can use the receipt's still-usable old overlap identity or its new active identity and returns the exact original certificate. A changed CSR conflicts. No second rotation is accepted while a receipt is unacknowledged. `AcknowledgeRotation` requires that receipt's exact new active certificate, retires the old identity and is idempotent. Heartbeat sequences remain global to the node across both identities. Node revocation denies all identities immediately on subsequent requests. The original enrollment ticket cannot recover a retired certificate.

If the response is lost, retry the persisted pending CSR while the old identity is still usable. After installing the new certificate durably, acknowledge with it. An agent offline past both its recovery overlap and old-certificate expiry cannot bypass TLS authentication to recover; explicit operator recovery is required. The [Linux retry test](../../docs/reports/s12-node-rotation-2026-12-14.md)
covers lost replies at both stages and revocation before retry.

## Scoped Linux qualification

Challenges and results require mTLS. Missing or changed generations
invalidate prior evidence, even if a node later reports the original
generation again. The [rotation and generation test](identity_liveness_integration_test.go)
checks sequence ordering across overlapping certificates and requires
fresh qualification after a generation change.
[History retention](qualification_retention.go) preserves the newest
40 records, compacts older eligible rows and caps live history at 1,024
rows per node.
