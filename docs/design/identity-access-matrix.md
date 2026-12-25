# Identity and access matrix

S11 covers local behavior at `b2451d8c31d976fb1fc10512e52e651671520a81`.
The [OIDC verifier](../../internal/oidclogin/oidc_access_matrix_test.go) uses a
loopback TLS issuer, an ephemeral ES256 key and synthetic ID tokens. The
[HTTP tests](../../internal/httpapi/oidc_access_matrix_integration_test.go)
use a stub provider for callbacks and local PostgreSQL sessions for operation
events. The [service tests](../../internal/auth/oidc_access_matrix_integration_test.go)
use multiple service instances sharing one database. These are separate checks.
No organizational provider has been chosen or qualified.

## Claim mapping

The fixture uses the [optional policy](../operator/authentication-policy.md)
with a 900-second maximum authentication age and `refuse_platform_admin` for
password sessions. Its strings describe test inputs only.

| Input | Ordinary account | Platform administrator |
|---|---|---|
| Verified issuer and subject | Exact local binding to an enabled account | Same, with local platform administrator flag |
| ID-token `acr` | `urn:test:mfa` or `urn:test:phr` | `urn:test:phr` |
| ID-token `amr` | Array including `mfa` | Array including both `mfa` and `hwk` |
| Missing, null or malformed `auth_time` with step-up enabled | Refuse | Refuse |
| Valid strength with hour-old `auth_time` despite requested `max_age=900` | Admit login and reads, refuse sensitive actions | Same, including administrator mutations |
| Correct local password | Admit without MFA | Refuse with 403 after password verification |
| Incorrect local password | 401 | 401 |

The administrator requirement is additive. A key method alone fails the base
check. Email and group claims grant no authority. The [operator binds the
issuer and subject](../oidc-authentication.md) explicitly. For D-04 and
INS-02/05, record the selected tenant, exact issuer, client and registered
callback, stable subject policy, signing algorithms and observed ID-token claim
types and values for password, MFA and administrator MFA. Verify whether
`max_age` actually forces fresh authentication and advances `auth_time`.
Include negative cases, signing-key rotation and provider outage. Keep tokens,
credentials and personal identifiers out of the evidence.

## Session and role changes

| Starting authority and change | Next decision |
|---|---|
| Viewer, operator, project admin or owner with a live session | May read that project's operation and events. Project role alone grants no platform administration. |
| Platform administrator without membership | May use administrator inventory. Project operation and event reads return 404. |
| Viewer loses membership | Session remains valid. An open operation stream closes on recheck. Reconnect returns 404. |
| Viewer session evicted, identity unbound or local account disabled | Open operation stream closes on recheck. Reconnect returns 401. The fixture commits a later revision and verifies it never reaches that stream. |
| Fresh login after step-up refusal | A new session and CSRF value are issued. The older session remains stale. Sensitive requests on it still require reauthentication. |
| Local logout | Only the named session ends. Other local sessions and provider sign-in can survive. |
| Later provider callback returns `access_denied` | No new session. Existing local sessions retain access. Provider disablement or logout has no automatic local revocation channel. |
| New MFA or password restrictions | Apply to new logins. Existing password and OIDC sessions can still read administrator inventory. |
| Unbind during code exchange, then bind again | Login while unbound fails. Rebinding revives neither a consumed flow nor a revoked session. |

[Local sessions](../../internal/auth/auth.go) store the user, token hash,
session ID, authentication timestamp, expiry and revocation state. The
timestamp is the database login time unless step-up supplies the provider's
`auth_time`, capped at the database clock. Expiry is 12 hours from issuance.
A login retains up to nine prior active sessions ordered by timestamp and ID.
There is no provider refresh or rolling extension. Session rows carry no MFA
claims, policy version, project role or provider session identifier.

For immediate local removal, [disable an eligible account](../runbooks/project-membership.md)
or unbind the exact identity. Both revoke all local sessions for that user.
Disablement refuses platform administrators and last enabled owners. Unbinding
alone leaves permitted password login available. An open operation stream
polls once per second. Data already sent cannot be recalled. These observations
do not establish termination deadlines for terminal, desktop, files or preview.

## Local recovery and project demotion, 14 December 2026

At `e93e77efb93165efd8460aaeb19d4297d3a76277`, the local password path
worked without a shared sign-in provider. The optional synthetic binding
case exercises the service after identity verification. It requires no
provider connection. The HTTP password restrictions in the earlier fixture
still apply when configured. Changing a password does not change policy.

| Starting authority and action | Observed result |
|---|---|
| Enabled platform administrator with bootstrap and password sessions, local recovery | Both sessions lost authentication, freshness and inventory access. The old password failed. The new password retained the administrator ID, platform authority and project ownership. |
| Same administrator with an additional OIDC session | That local session also ended. A new login using the existing synthetic issuer and subject still worked. Recovery leaves the binding in place. |
| Project admin without platform authority, targeted by local recovery | Recovery refused. The existing session, password and project admin role continued to work. Platform inventory remained unavailable. Recovering the platform administrator left this account unchanged. |
| Recovery blocked on the user row while a fixture transaction removed platform authority or disabled the account | Both attempts refused after the transaction committed. Neither changed the password hash, added a change receipt or marked a session revoked. Disabled accounts still fail authentication. |
| Active desktop operator demoted to viewer | The idle control socket closed with `4401 unauthorized`. Its next ticket and a new control request returned 403. The same dashboard login could create a view-only session (202) and obtain its ticket (201). |

The [service matrix](../../internal/auth/local_recovery_matrix_integration_test.go)
used two service instances sharing one database. The lock tests observed
a blocked recovery query before committing the eligibility change. Direct
database changes simulate those races only. The
[CLI test](../../cmd/shapebox/auth_recovery_integration_test.go) invoked
the command handler with protected configuration and redirected input.
It verified one matching `auth_password_changes` receipt and prior login
revocation. A missing migration ledger caused refusal without schema
creation. The receipt is separate from the tamper-evident audit chain.

The [desktop check](../../internal/httpapi/desktop_integration_test.go)
used the provisioning service after a simulated RFB handshake.
The first demotion took 5.006 seconds from the role change call to the
client receiving the close frame. Each run required closure before the
ten-second read deadline.
See [related membership removal tests](../reports/s20-membership-revocation-2026-12-14.md)
for full removal. No installed guest, organizational provider or browser
was used.

### Local reproduction

Three race-enabled runs used a clean source archive on macOS ARM64,
Go 1.27.3 and disposable PostgreSQL 16.16. Use
`SHAPEBOX_TEST_DATABASE_URL` for both commands. The CLI guard requires
a literal loopback IP and database named `shapebox_test`. The test used a
private cluster on an ephemeral loopback port with SCRAM authentication.
The service and gateway tests used a separate private Unix socket cluster.

```sh
go test -p 1 -race -count=3 -tags integration -timeout=5m -run '^TestLocalRecovery.*$' ./cmd/shapebox
go test -p 1 -race -count=3 -tags integration -timeout=5m -run '^Test(LocalRecovery.*|PasswordRecovery.*|TerminalGatewayMembershipRemoval|FileStreamHTTPMembershipRemoval|DesktopGatewayOneUseModeAndIndependentRevocation)$' ./internal/auth ./internal/httpapi
```

## Limits and follow-up

- An exhausted global login bucket still admits one callback for a flow
  started on the same process, including a denial. Replay under that limit
  gets 429. Another process can consume a pending database flow under normal
  limits. It does not inherit the first process's callback reserve.
- [Rate-limit recognition](../operator/request-limits.md) cannot authorize
  operation reads. A refused 401 reconnect discards the session hint. A
  revocation elsewhere can still charge a user's budget on unauthenticated
  routes for up to one minute after authentication (SEC-22). Matching login statuses and bodies
  leave response-time equality unmeasured (SEC-20).
- [Pending login across a process restart](../reports/oidc-process-restart-2026-12-15.md)
  passed five times with a synthetic issuer. INS-13 still needs a provider
  logout and disablement policy and verification with that provider.
- For [proposed server clients](server-client-trust.md), bind approval to
  the session, original authentication time, policy version and membership
  version. Require fresh authentication under the current policy and reject
  stale versions at exchange and on use, including after membership is
  restored. No such grant or version check exists today.

## Reproduction

Use a [disposable database](../development.md) via
`SHAPEBOX_TEST_DATABASE_URL`. A skipped integration test provides no evidence.

```sh
go test -p 1 -parallel 1 -count=1 -tags integration ./internal/auth ./internal/oidclogin ./internal/authpolicy
go test -p 1 -parallel 1 -count=1 -tags integration -run '^Test(OIDCAccessMatrix|AuthenticationPolicy|AccountDisableOverHTTP|OIDCHTTP|OperationSSEAuthorizationRevocation|LoginThrottleKeyed|LogoutForgetsSessionHint|OIDCReserve|OIDCStartReserve)' ./internal/httpapi
```

## Local operation streams across two projects, 15 December 2026

The [local stream test](../../internal/httpapi/local_access_stream_integration_test.go)
opens three simultaneous HTTP event streams for two ordinary password
accounts. Both accounts have viewer access to a shared project. The
first account also owns a second project. The second account receives
404 for that project. A separate administrator manages membership.

At the two-stream session limit, another authorized request receives
429 with session scope and a Retry-After header. Pairing the shared
operation with the owned project returns only a generic 404, even
though the account can read both operations in their correct projects.

| Change | First account | Second account |
|---|---|---|
| Remove the first viewer from the shared project | Its shared stream closes without delivering revision 1. Reconnect returns 404. The same session receives revision 1 in its own project. | The original shared stream receives revision 1. |
| Reuse the freed slot in the first session | A second stream in the owned project replays revisions 0 and 1. At capacity, another owned stream returns 429 and the removed membership still returns 404. | The shared stream stays open. |
| Change the first account's password | Both owned streams close without revision 2. Reconnect with the old session returns 401. | The original shared stream receives revision 2. |
| Sign in again with the replacement password | The owned project replays revisions 0 through 2. The shared project still returns 404. | No further action. |

All stream slots returned to the pool. Three shuffled race runs passed on
Go 1.27.3 with a disposable PostgreSQL 16.16 cluster on a private Unix
socket. Set `SHAPEBOX_TEST_DATABASE_URL` as above and check for skips.

```sh
go test -tags=integration -race -v -count=3 -shuffle=on -run '^Test(LocalAccessStreamRevocationScope|PortableAccountsLocalMembershipAndDisable|AccountPasswordHTTPAuthorityAndRevocation)$' ./internal/httpapi
```

The test uses loopback HTTP and service calls for membership and password
changes. Installed L03 checks and provider sign-in remain separate.

## Signing key replacement and endpoint outages, 15 December 2026

The [loopback TLS issuer test](../../internal/oidclogin/provider_test.go)
uses two verifiers for the same issuer. One has already verified the
current RSA signing key. The other has completed discovery with
`max_age=900` and has an empty key cache.

| Issuer state | Observed verification |
|---|---|
| Key endpoint returns HTTP 503 | The cached key verifies the current signature. The new verifier rejects it. A replacement signature with the same key ID also fails on the warm verifier. |
| Key endpoint recovers with only the replacement key | Both verifiers accept the replacement and return the expected subject, ACR, AMR and authentication time. Both reject the retired signature after refresh. |
| Token endpoint returns HTTP 503 and then recovers | The step-up verifier rejects the exchange even with the key cached. A subsequent exchange succeeds after recovery. |

Every refusal returned an empty identity with no strength claims.
Retirement was checked **after** refresh. This test establishes no
deadline for eviction of a key that still verifies incoming tokens.
It covers local verification only. The selected provider's rotation
procedure and installed sign-in recovery still need L03 evidence.

Five shuffled race runs passed on Go 1.27.3.

```sh
go test -race -count=5 -shuffle=on ./internal/oidclogin ./internal/authpolicy
```
