# Delegated sessions for a single operation

**X02 design and compatibility review, 13 December 2026.** The proposed
version allows a registered application server to read the status of one
operation for one consenting person. **Keep delegation disabled.** The current
system has no client registration, delegated session, exchange, remote
revocation endpoint or delegated stream. This review adds no authority.
Implementation still needs the security and compatibility decisions in the
[integration brief](../plans/completion/integrations.md#x02).

The [X01 trust model](server-client-trust.md) defines the client, account link,
listener and data flow. This proposal specifies the decisions the core must
make at each transition. It deliberately leaves project enumeration and
application roles outside the first capability. A client must already know
which project and operation to request.

## Authority and lifetime

Proposed capability `operation.status.read` returns only the approved operation
ID, status and revision. The core assigns a distinct, exact audience for this
installation, listener and protocol version. Compare the configured audience
and saved audience to the requested one at every server call. Never derive it
from Host, forwarding headers or an application URL. Another installation,
version, client, project, operation, scope or credential type fails the check.
No wildcards, global administrator access, write, refresh or onward exchange.

Persist the following facts with a non-secret request ID. Never retarget a
request after creation.

| Established by | Bound facts |
|---|---|
| Operator | Installation epoch, audience, active registration and key generation, exact client identity, permitted projects, scope and budgets |
| Authenticated client request | Client-specific immutable account link and link version, resolved local user ID, exact project and operation, single action, current policy and membership versions, creation and expiry |
| Dashboard approval | Approving local session ID, original authentication time, verified method and policy decision under the same policy version, approval time |
| Exchange | Parent request ID, distinct grant ID, all preceding bindings and the absolute access deadline |

Use the database clock. Pending requests expire five minutes after creation,
including time spent approving and exchanging. Reject at equality with the
deadline. The proposed access deadline is the earliest of exchange plus five
minutes, certificate expiry, local session expiry, any policy cutoff and
original authentication time plus the shorter of five minutes and any
configured positive maximum authentication age. An expired request cannot be
exchanged. A consumed request's exchange window does not renew or determine
the child's deadline. Polling, retries and later sign-ins never extend it.

The [existing session](../../internal/auth/auth.go) can expire or be pruned.
Its creation timestamp alone cannot establish delegation eligibility.
[OIDC login](../../internal/httpapi/oidc.go) currently forwards provider
`auth_time` to session creation only when maximum age is configured. Require
verified fresh provider evidence for delegated approval even when ordinary
step-up is off. Refuse missing, invalid or stale evidence. Preserve the
[configured password and MFA requirements](identity-access-matrix.md),
including additional administrator checks. Require a new sign-in for sessions
without the necessary evidence. Record a versioned decision without saving
raw claims. Make approval explicitly sensitive in the
[step-up gate](../../internal/httpapi/stepup.go). A new login must never
refresh a grant tied to an older session.

## Request and exchange decisions

Use a separate TLS listener. Authenticate the client before looking up a link
or creating person-scoped state. Verify client certificate chain, purpose,
validity, registered identity and pinned active key. Recheck registration and
key status on each call, including reused connections. Do not accept a proxy
assertion, node certificate or browser session as client authentication.

Use distinct authorization schemes for pending and access handles. Generate
256 random bits per handle, encode canonically and persist only
domain-separated hashes in the core. Keep raw values in server memory.
Require exactly the credentials below. Reject repeated or comma-joined
authorization values, unsupported schemes, cookies, Origin, query credentials
and ambiguous framing on the server listener. Never redirect, set a cookie,
cache a response or record credentials in telemetry.

| Transition | Required proof and result |
|---|---|
| Create pending request | Client mTLS alone. Resolve its approved account link locally. Check current account, membership, operation ownership and registration scope. Return one pending handle and public request ID to that server only. A supplied local user ID, role or email cannot establish identity. |
| Approve or deny | Separate dashboard mutation with one matching local session, exact Origin, same-site checks, JSON and CSRF. Display the registered application, linked account, project, operation, scope and expiry. Require explicit consent and fresh authority. Denial is terminal. A display ID cannot redeem a request. |
| Exchange approved request | Same client and key over mTLS plus one pending handle. Lock the request, recheck all bindings and deadlines, consume approval once and create one child. Commit with its audit event before disclosing the access handle. A competing exchange receives no secret. |
| Read status | Same client and key over mTLS plus one access handle. Recheck all bindings and read the authorized projection in one transaction. Commit required audit evidence before sending the result. Never return command, outbox, session or audit contents. |
| Withdraw or sign out | Client mTLS alone may revoke its own request and child by public ID. The person may withdraw through the protected dashboard. The operator may disable a registration locally. Revocation is terminal and idempotent. Return no foreign record details. |

Serialize exchange and reads with invalidation of the applicable authority
rows. Use a consistent lock order and take the audit head last. Recheck time
after any lock wait. If revocation commits first, no later decision may
succeed. If exchange commits first, revocation must also invalidate its child.
After a lost exchange response, revoke by request ID before starting over.
Never return an already-issued secret on retry. If creation itself loses its
response, an unredeemable pending handle expires within its original window.
Bound outstanding requests per client and account.

Apply address and client limits before expensive work, then shared user and
project budgets. Multiple sessions and key rotation must not multiply quota.
Preserve existing admission limits. Return a bounded retry delay for rate
limits. Distinguish invalid authentication, stale approval requiring fresh
login, policy refusal and temporary authority failure. Do not distinguish
foreign from absent resources. Client authentication failure must precede
person-specific errors. Fail closed on unavailable state or audit failure.

## Rotation, sign-out and outages

- Stage a new distinct key and certificate with a proposed lifetime of at most
  30 days. Staging conveys no access. Atomically activate the new generation,
  reject the old generation and invalidate its requests and children. Require
  new consent. Test an existing TLS connection across cutover.
- On application logout, stop serving cached results immediately, erase raw
  handles and persist a retry for revocation by non-secret ID. Show remote
  sign-out as pending until acknowledged or expiry is established. A server
  can revoke only its own delegation. It cannot end another application's
  grants, the person's dashboard session or provider login.
- Local logout invalidates that session's descendants. Expiry, eviction,
  password recovery or change, account disablement, issuer unbinding, link
  removal and policy or membership changes invalidate affected authority.
  Keep versions monotonic across deletion and recreation. Verify current
  membership even for platform administrators. A removed then restored role
  must not revive an old grant. Provider logout requires an independently
  verified signal or local revocation.
- Disable admission and use across replicas before rollback. Invalidate the
  installation epoch and drain delegated work. Restore disabled under a fresh
  epoch, then register clients and obtain new approvals. An old backup must
  never reactivate credentials. Keep operator recovery local and independent
  of application availability.

Version one refuses delegated SSE, WebSockets, previews and relay tickets.
For [future feeds and relays](../plans/completion/integrations.md#x07),
recheck before each batch or control action, on reconnect and at least once
per second while idle. Close on expiry, authority loss or failed recheck,
discard queued output and release capacity. Already delivered bytes cannot be
recalled. Require a separate one-use ticket for relay redemption. Test active
revocation on each transport and replica before claiming a termination bound.

## Compatibility evidence

Reviewed against base `69ddcfa98` in the shared checkout. The following
existing tests passed locally with Go race detection and isolated PostgreSQL
16 fixtures where needed. Concurrent forwarding and compatibility work was
present. This was a handler and client fixture run, without an installed
browser, organizational issuer or enabled integration.

| Existing boundary | Evidence and consequence for X02 |
|---|---|
| [Browser and session](../../internal/httpapi/session_integration_server_client_test.go) | A token in Authorization cannot replace a cookie, Origin or CSRF. Duplicate cookies fail. An unrelated header beside a valid cookie still works. Reject recognized delegated schemes before browser dispatch, including early event and socket paths. Preserve unrelated header behavior. |
| [Sockets](../../internal/httpapi/boundary_server_client_test.go) | Header-only attachment fails. Missing Origin, missing cookie, query tickets and absent node identity remain refused. |
| [Sign-in and policy](../../internal/httpapi/authpolicy_integration_test.go) | Browser bootstrap, signed synthetic issuer claims, password refusal, step-up and session-scoped reauthentication passed. Policy changes alone do not revoke all existing sessions. |
| [Operation streams](../../internal/httpapi/oidc_access_matrix_integration_test.go) | Membership and session loss close existing streams on recheck. Password changes also revoke preview, terminal and desktop authority. These checks do not establish delegated stream closure. |
| [CLI](../../internal/userclient/client_test.go) and [operator recovery](../../cmd/shapebox/auth_recovery_integration_test.go) | Session handling, redaction, redirects, authorization loss and local recovery passed. Preserve local cookie login and protected recovery input without client registration. |

Reproduce with the [disposable database setup](../development.md). The CLI
recovery tests require their own loopback database named `shapebox_test`.
Check that the selected tests run without skips.

```sh
go test -p 1 -race -count=1 -tags integration -v \
  -run '^Test(ServerClient|BrowserBootstrapSessionAndScope|AuthenticationPolicy|OIDCAccessMatrix|OperationSSEAuthorizationRevocation|PasswordMutationRevokes|SessionRevocationExpiry|SessionCapConcurrent|DisableAccountRevokes|TokenAndCSRFDomain|OriginAndStateSafety|AuthorizationFailurePreserves|RedirectNeverForwards|SessionRedactionExpiry|WatchStreamAuthorizationLoss)' \
  ./internal/auth ./internal/httpapi ./internal/oidclogin ./internal/userclient
go test -p 1 -race -count=1 -tags integration -v -run '^TestLocalRecovery' ./cmd/shapebox
```

## Decisions and evidence still needed

1. **Identity and security.** Review the audience and credential schemes,
   certificate custody, account linking, approval UI, freshness rules and
   durable versions. Specify migrations and rollback. Existing sessions lack
   sufficient policy evidence for automatic conversion.
2. **Audit and limits.** Review with [S37](audit-log.md) the proposed durable
   audit of delegated reads, issuance, denial, withdrawal and rotation.
   Define typed client and person attribution, approving session, safe record
   IDs, action, decision, reason and correlation. Bound refusal logging.
   Confirm event retention and legal review before deletion. Test held audit
   head, exhausted budgets and redaction at every intermediary.
3. **Independent acceptance.** Use two clients, people and projects. Substitute
   each binding separately, mix credential types, race exchange against
   revocation and expiry, restart, lose replies, rotate keys and remove then
   restore membership. Check absence of second disclosure, stale success,
   foreign data and leaked secrets. Repeat standalone browser, CLI, recovery,
   upgrade and rollback with the feature disabled and enabled. Record exact
   versions and results in [X13](../plans/completion/integrations.md#x13).
   All delegated cases remain unverified.
