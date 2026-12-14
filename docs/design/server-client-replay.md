# Replay and request limits for server clients

[X04](../plans/completion/integrations.md#x04) reviews standalone
behavior. The [X01 proposal](server-client-trust.md) covers a single
operation status read. There is no registered server identity, delegated
grant, client budget or delegated mutation in this implementation.

## Existing replay boundaries

| Path | Durable identity and result |
|---|---|
| [Machine create](../../internal/machines/admission.go) | Current project management authority, then project, action and key. SHA-256 binds the typed template request. An exact match returns the admission, a different template conflicts. Two authorized operators share this key space. Another project admits independently. |
| [Keyed project actions](../../internal/machines/key_reuse_ownership_integration_test.go) | For actions on an existing resource, check its project before disclosing a replay or changed-body conflict. An unknown or foreign resource must give the same refusal with fresh and reused keys. |
| [Provisioning](../../internal/auth/provisioning.go) | Administrator ID, admin action and key with a request digest. Recheck administrator authority for replay. |
| [Ordinary guest exec](../../internal/machines/guest_exec.go) | Project and key with machine and input digest. Environment order is normalized. Argument order matters. Current project managers can retrieve retained output. |
| [Terminal open](../../internal/machines/terminal_session.go) | Project and key with machine and open spec digest. Matching requests still require the original live user session. A second session cannot adopt the terminal. Pruned keys are checked before admitting new opens. |
| [Socket tickets](../../internal/machines/ticket_adversarial_integration_test.go) | One-use credentials. Check kind, resource, project and live authority at redemption. Wrong scope cannot consume a valid ticket. Concurrent valid terminal redemptions have [one winner](../../internal/machines/terminal_ticket_integration_test.go). |

Machine create serializes same-key admission in PostgreSQL. The
[operator race](../../internal/machines/server_client_replay_integration_test.go)
checks one machine, reservation, operation and outbox event, matching assignment
IDs, independent admission in another project and denial after membership loss
for both unchanged and changed requests. A fresh store uses the same durable
records. A timeout alone gives no evidence that the transaction rolled back.
Retry a keyed operation with the same key and body within its supported window.

[Legacy exec identities](../exec-request-retention.md) remain durable. For
expiring v2 identities the [time checks](../../internal/execidentity/identity.go)
allow five minutes for admission, 30 seconds of future skew and 30 minutes from
the original timestamp for replay. The project watermark rejects collected
identities. Inspect an uncertain expired operation separately. A new key may
repeat the side effect.

**Review gap for private output.** The CLI binds its local exec name to the
user. In an isolated PostgreSQL check a second operator in the same project
received the first operator's retained stdout both by exact API replay and
by direct exec ID lookup. The server checks management rights on both paths.
The requester recorded for execution does not confer exclusive access to
the result. Decide the intended sharing policy for both paths before offering
any client access to exec. The proposed status read excludes these fields.

## Request accounting and retry signals

[Address resolution](../../internal/httpapi/forwarding.go) precedes charging.
Untrusted TCP peers sending forwarding headers receive 400
`untrusted_forwarding`. For trusted peers, scan X-Forwarded-For from the right
through at most 16 trusted hops. Stop at the first untrusted address and ignore
everything to its left. Use the leftmost hop if all are trusted and the peer
when the header is absent. Reject malformed entries including IPv6 zones in
the portion inspected. IPv4-mapped addresses use IPv4 buckets and IPv6 uses
/64. A forwarded address grants no authority.

[Shared classes](../../internal/httpapi/shared_limits.go) charge PostgreSQL
after local limits. Per-process ceilings still apply. The
[shared cells](../../internal/sharedlimit/sharedlimit.go) survive handler
replacement and refill over time independently of operation records.

| Shared class | Budget refusal | Shared limiter unavailable |
|---|---|---|
| Login address, login account and redeem address | 429 `try_later`, Retry-After 2 seconds | 503 `temporarily_unavailable`, Retry-After 1 second |
| Ticket issuance per user | 429 `rate_limited`, user scope, Retry-After rounded up to at least one second | Same 503 |
| Listed project mutations per user | Same user 429 | Continue through normal handler validation and authorization with local limits still in force |

[Session and route tests](../../internal/httpapi/server_client_replay_integration_test.go)
use independent handlers and pools on one schema. Switching sessions, projects
and routes within a class preserves the user's budget. Expired sessions
receive 401 before that charge. A retry can spend another request even if
the operation replays. Respect Retry-After and retain the original operation
identity. These tests simulate process replacement, without exercising a
live deployment or database failover.

## Remaining X01 evidence

The proposed five-minute pending handle needs atomic consumption, grant and
audit recording, and a single winner across restarts. On lost response revoke
the request and any child grant before starting over. Never return the secret
again. Verify that every read rechecks the same registered client and key,
person, session, project, operation and action. The proposed five-minute
access lifetime also ends at any earlier certificate, session or policy
deadline. Test revocation and concurrent exchange against durable records.

Independent address, client, user and project budgets for those proposed
routes remain unimplemented. Any later write proposal needs explicit binding
of those identities, action, resource and typed request digest, with reviewed
expiry, durable duplicate suppression, audit and response disclosure rules.
Existing project-wide keys alone cannot provide client isolation.
