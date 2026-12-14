# Optional server clients and delegated project access

**Proposal for review.** Shapebox has no delegated server grant at
`b2451d8c31d976fb1fc10512e52e651671520a81`. This design adds no routes,
credentials, configuration or support claims. The initial use case is a
self-hosted application showing a person the status of one operation in one
project. A second application needs its own registration and consent even
when serving the same person.

## Current boundaries and compatibility

[ServeHTTP](../../internal/httpapi/server.go) checks the host, transport,
forwarding, request limits, query policy and any supplied Origin before
dispatch. Sockets and operation events branch **before** ordinary session
handling. Updating only the session branch would miss both. The current
browser routes ignore an extra Authorization header. They can succeed with
a valid cookie despite that header. They offer no bearer authentication.

| Client or path | Current contract to preserve with the feature off and on | Proposed access |
|---|---|---|
| Dashboard and local recovery | One session cookie on authenticated HTTP requests. Authenticated mutations require exact Origin, no cross-site fetch, JSON and CSRF. Login, bootstrap and [OIDC](../oidc-authentication.md) retain their own checks. | Approval only in the dashboard using the same checks plus fresh authentication. No server secret reaches the page. |
| [User CLI](../../internal/userclient/client.go) | Local password login subject to [policy](../operator/authentication-policy.md), cookie, Origin and CSRF. No device or OIDC login. | No protocol, profile, recovery or refusal changes. |
| [Operation SSE](../../internal/httpapi/operation_events.md) | Cookie, project and operation checked at open and on each one-second poll. Origin may be absent on GET. A scoped cursor resumes history. No socket ticket. | No delegated stream in the first version. |
| [Terminal, desktop and file sockets](../operator/stream-close-reasons.md) | Exact Origin, session, resource check and one subprotocol before upgrade. Redeem a one-use ticket from the first message after upgrade. | No delegated attachment or ticket issuance. |
| [Private preview](../../internal/previewgateway/gateway.go) | Separate domain, bootstrap POST, host-bound cookie, origin and TLS host checks. Platform cookies and Authorization are stripped before guest forwarding. | No access through preview, including a guest application's WebSocket. |
| Nodes and helpers | Enrolled mTLS identity on relay sockets, separate enrollment and recovery flows, signed execution grants for helper work. | No shared CA, key, credential, trust store or grant audience. |
| Registered server | Unsupported today. | Explicitly enabled installations only. One versioned read capability after approval. Other versions and features refuse. |

Install, upgrade, run, restore and recover without a registered client, network
callback or hosted service. Default off means no server listener, registration
or approval UI, background worker, external dependency or advertised capability.
A client outage must leave ordinary use available.

## Proposed data flow

```text
 Operator ──local registration and account link──▶ Shapebox
                                                     │
 Person ──HTTPS, dashboard session, consent──────────▶│ browser handler
   │                                                 │        │
   └──application session──▶ Application server      │        ▼
                                │                    │  local authority
                                ├──mTLS, request────▶│    and audit
                                ├──mTLS, exchange───▶│        ▲
                                ◀──bound handle──────│        │
                                ├──mTLS + handle────▶│ server handler
                                ◀──permitted status──│
```

1. The operator enables a separate TLS listener and registers a unique
   client ID, dedicated certificate issuer and public key pin, installation
   audience, project allowlist, permitted actions and budgets. Verify the
   certificate chain, client usage, validity, exact registered identity and
   active key on every connection. Check key status again on every call.
   Reject proxy identity assertions. Keep private keys at the client.
2. The operator links an immutable application account reference under that
   client to one existing local user. A link confers no permissions.
   Never match by email, adopt an account, accept asserted roles or trust a
   submitted local user ID. The application must authenticate its own user
   and isolate each user's pending requests and results.
3. Over mTLS the client requests a specific project, operation and action for
   that link. Shapebox validates the link, membership and action, then returns
   a random pending handle and non-secret request ID to that server. In the authenticated dashboard
   the linked person sees the registered client, linked account, project,
   operation, action and expiry. Require explicit approval of that exact
   immutable request, current policy and fresh sign-in. Denial ends it.
   A public display ID cannot redeem a request.
4. Only the same client and key can exchange an approved handle. Recheck
   authority and atomically consume approval, record the grant and append
   audit evidence before returning one opaque access handle. Concurrent
   exchange has one winner. A lost response requires revoking the request
   and any child grant before beginning again. Never replay a secret response.
5. The client presents its certificate and one access handle to the server
   read handler. Return only the approved operation ID, status and revision.
   The application can present this result to its own user. Exclude command
   bodies, desired and observed state, outbox records and audit data.

Treat the application as potentially compromised. It can disclose results it
has legitimately received. Constrain every call independently, including
retries, to the intersection of registered permissions, explicit consent,
current [membership](../runbooks/project-membership.md) and resource policy.
Even a platform administrator needs membership. A viewer may read status.
No role can delegate a mutation, host operation, invitation or administrative
action under this proposal. Charge address and client limits before expensive
work, then user and project budgets after authenticating the respective scope.

## Credential and revocation rules for review

These are proposed ceilings, subject to security and compatibility review.

| Authority | Lifetime and invalidation |
|---|---|
| Client certificate | At most 30 days. Stage a distinct key, explicitly activate it and retire the old key atomically. Require new consent after cutover. No automatic trust of a new certificate from the same issuer. |
| Pending handle | Five minutes absolute from creation, including approval and exchange. Single use. |
| Approval | Bind the approving local session and its original authentication time. Require authentication within five minutes or the configured shorter maximum age. Approval cannot reset that clock. |
| Access handle | Five minutes absolute, capped at certificate, session and policy deadlines. No refresh, offline use or onward exchange. |
| Future relay ticket | Outside this proposal's read scope. If approved separately, at most 30 seconds, single redemption, bounded by the parent grant. |

Generate 256 random bits per handle. Store only domain-separated hashes on
the core side and hold raw handles in server memory. Keep the two handle
types distinct. Require mTLS alone to request approval or revoke by ID,
mTLS plus exactly one pending handle to exchange, and mTLS plus exactly
one access handle to read. Refuse cookies, Origin, duplicate or combined
authorization values, query credentials, unsupported schemes and wrong
credential types on the server listener. Never fall back to the browser
handler. Reject a recognized delegation credential on browser routes before
dispatch, even beside a valid cookie. Never infer a CSRF exemption from a
header. Review compatibility before changing treatment of unrelated headers.

Bind each request to installation and versioned audience, client and key
generation, link, local user, project, operation, exact action, policy and
membership versions, and expiry. At approval add the session ID and
authentication time. Retain all bindings on exchange. Check database time and
all current bindings in the same consistent read as the protected data.
Serialize exchange against revocation. A missing row, stale version,
unavailable authority store or ambiguous result denies access. A limiter
cache or cursor cannot answer an authorization question.

- User withdrawal, application sign-out and operator revocation cancel pending
  approvals and descendants. The authenticated client can revoke only its
  own grants. On application logout discard cached results and handles, retry
  unacknowledged revocation by non-secret record ID and report it as pending.
  A disconnected client cannot guarantee immediate remote logout.
- Local logout, session pruning, expiry, password change or reset, account disablement,
  OIDC unbinding, link removal, role or policy change and key retirement must
  invalidate all affected descendants. Re-adding membership cannot revive a
  previous grant. Current [OIDC login](../oidc-authentication.md) does not
  propagate provider disablement or global logout. Require a verified signal
  or local revocation before claiming provider-wide termination.
- Disabling the integration stops admission, invalidates the installation's
  delegated grants and closes delegated streams across replicas before rollback. On restore start
  disabled with a fresh installation epoch. Require re-registration and new
  approval. Test migration and rollback before enabling a deployment.
- For future streams authenticate again on reconnect, recheck before each
  batch or action and at least once per second while idle, and close on
  expiry, revocation or lost authority. Discard unsent data. Bytes already
  in flight cannot be recalled. Keep relay ticket issuance and redemption
  separate from exchange. Bind a ticket to client, grant, person, project,
  machine generation, session, mode and protocol. Preserve browser Origin
  checks. A ticket cannot mint or refresh any credential.

Record both actors, approving session ID, non-secret record IDs, scoped
action, decision, reason and correlation ID in [audit](audit-log.md).
Require durable audit of issuance, revocation and authorized reads before
success. Bound refusal logging and avoid foreign resource details. Keep
server credentials out of URLs, browser payloads, cookies, socket protocols,
logs, metrics, traces and error messages. Disable body and header capture
at both ends and intermediaries. Use no-store responses and no redirects.

## Evidence and handoff

Under the [isolated test setup](../development.md), run

```sh
go test -count=1 -run '^TestServerClient' ./internal/httpapi
go test -tags integration -count=1 -run '^TestServerClient' ./internal/httpapi
```

The [socket fixture](../../internal/httpapi/boundary_server_client_test.go)
checks missing Origin or cookie, ticket query refusal and missing node
identity with an Authorization header. The [database fixture](../../internal/httpapi/session_integration_server_client_test.go)
presents a live session in that header, checks missing or duplicate cookies,
foreign project paths, refused logout without Origin or CSRF, cross-site
requests, revocation and application log output. Skips provide no evidence.
These tests cover existing handlers only.

| Review before implementation or support | Required negative cases and evidence |
|---|---|
| Identity and access (S11) | Confirm which session facts survive sign-in, MFA, step-up, password refusal, user disablement and role changes. Test an evicted session and an already-open stream. Identify how to invalidate stale approvals after a policy change. Distinguish provider logout from local logout. |
| Delegation and security (X02, S37) | Two clients, users and projects. Substitute key, audience, account link, session, operation or scope. Race exchange and revocation, lose the response, rotate keys, remove then restore membership, interrupt audit and restart. No escalation, second disclosure or stale success. Verify log and trace redaction with synthetic markers. |
| Compatibility and release (X13, S41) | Independently review this flow and the [threat model](../security/threat-model.md). Exercise both feature states, legacy browser and CLI behavior, recovery, upgrade, restore and rollback. Record exact client and server versions, capabilities and deployment profile. Withhold untested support. |
