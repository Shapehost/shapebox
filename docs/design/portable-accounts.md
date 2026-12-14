# Portable accounts and project membership

**X05 compatibility review and proposal, 13 December 2026.** A self-hosted
operator can already create local accounts, assign project roles and revoke
access without an identity provider or mail service. Preserve that path.
The [optional integrations](../plans/completion/integrations.md#x05) below
remain unapproved and unimplemented. This review adds a local compatibility
test and grants no new access.

## What clients can rely on today

| Task | Existing contract and limit |
|---|---|
| Provision a local user | A platform administrator supplies an initial password and arranges private delivery. A repeated creation key or existing email returns 409. Inspect current inventory after an uncertain result. No adoption by email or automatic invitation. |
| Read projects | The authenticated person's [project list](../../internal/auth/auth.go) returns current ID, name and role. A person can hold different roles in different projects. Platform administration confers no project membership. |
| Manage roles | [Provisioning](../../internal/auth/provisioning.go) requires current platform administrator and session authority, including on replay. A project owner or project admin alone cannot list the administrative member directory or change roles. Inventory is capped at 256 entries and reports truncation. |
| Remove access | Remove a membership to revoke that project's access. Disable an eligible ordinary account to revoke all its local sessions. A project must retain an enabled owner. Disablement preserves membership history. There is no reactivation command. |
| Sign in or recover | Local password login follows [authentication policy](../operator/authentication-policy.md). Optional OIDC requires explicit issuer and subject binding. Self-service password change requires the current password. Protected local operator recovery remains separate. |
| Inspect sessions | The current session endpoint returns its own information. The service retains at most ten live sessions per user, with absolute 12-hour expiry. There is no user-facing directory of all sessions or provider-wide logout. |

Use the [local provisioning runbook](../runbooks/project-membership.md) for
existing API and CLI operations. An exact membership replay returns a historical
receipt after current authorization. Always reread membership before displaying
current permissions. Never turn a historical receipt into a new assignment.

## Proposed changes for separate review

### 1. Optional identity and notification interfaces

Keep local account and project IDs stable when an application or provider
changes. A provider adapter verifies issuer, audience, signature, nonce,
expiry, original authentication time and required strength. Resolve only the
exact configured issuer and subject binding. An email, verified address,
display name or group claim alone cannot link an account, change a role or
grant recovery. Preserve [administrator assurance and password refusal](identity-access-matrix.md).
On provider failure, deny that login. Never relax local policy automatically.

A separate notification adapter accepts a purpose, delivery ID, destination,
expiry and bounded template parameters. It returns a delivery receipt or a
retryable or permanent failure. The core owns identity checks, verification,
expiry and consumption. A delivery receipt proves no identity or membership.
Commit durable intent before delivery. Send outside the authority transaction.
Deduplicate by delivery ID, bound attempts and queue size, stop at expiry and
cancel superseded deliveries. Keep any necessary delivery secret encrypted
with a separate key and erase it after delivery or cancellation. Exclude
addresses, secrets and message bodies from logs, audit details and metrics.
Review transport, key custody, retention and deletion before enabling delivery.

Default off requires no provider, worker, callback, outbound request or mail
credential. Hide unsupported actions. An outage must leave existing permitted
local login, provisioning and operator recovery available. Do not silently
switch a pending challenge to another delivery channel.

### 2. Delegated project reads and membership changes

The [X02 proposal](delegated-sessions.md) covers a single operation. It grants
no discovery or roster access. Review a separate capability for a person's
own project summaries. Require authenticated server identity, an explicit
link and separate consent for each selected project. Intersect consent with
the registration allowlist and current local membership on every page. Return
only scoped project ID, approved display name and the person's role. Bind
cursors to client, person, project scope and authority versions. Exclude
emails, other members, operator metadata and total counts outside the scope.

Retain platform-only mutations unless a separate owner decision defines who
may assign each role. For any new path require a fresh authorized session,
exact target project and local user IDs, expected membership version and
actor-scoped replay key. Serialize with existing provisioning and account
disablement. Recheck issuer authority, target eligibility and remaining
enabled owners after lock waits. Advance a durable membership version even
on removal so re-adding a member cannot revive old grants. Invalidate affected
streams and descendants. Commit the change and typed audit event together
with actor, project, affected user ID and previous and resulting role.
Refuse ambiguous retries or changed input. Keep external application roles
outside the platform authorization decision.

### 3. Invitations and recovery

Start with invitations to **existing enabled local accounts**. An authorized
administrator selects an immutable account ID, one project and a proposed
viewer role. No implicit user creation, provider binding, promotion or
replacement of a current membership. Store the issuer and target versions,
purpose, original expiry and a domain-separated digest of a random single-use
secret. Present the secret through a protected channel and submit it in a
protected POST body. Require the exact signed-in target, Origin and CSRF.
A link preview or GET cannot accept an invitation.

At acceptance, lock and recheck the invitation, database deadline, issuer,
target, project and membership. Commit consumption, membership and audit as
one transaction. Denial, withdrawal, expiry, replacement and successful use
end that challenge. A resend invalidates the old secret. Only one concurrent
redeemer may succeed. Lost success responses require a membership reread.
Review onboarding of unknown users separately.

Keep recovery distinct from invitation acceptance. Require a previously
verified recovery method and an independent purpose and secret. Public
requests should give the same response for absent, disabled, ineligible and
eligible accounts. Apply shared address and account limits and test timing
and delivery side channels. Refuse recovery through an invitation, a newly
asserted email or an external server grant. Successful recovery must revoke
existing sessions, pending recovery attempts and delegated descendants
atomically. Require fresh login under current policy. Preserve the separate
local administrator recovery path.

### 4. Session inventory and sign-out

Propose a local, self-only inventory with opaque revocation IDs, issue time,
absolute expiry and a current-session marker. Keep authentication time
separate from issuance time. Omit cookies, CSRF values, token hashes, raw
provider claims and other users' activity. Require current authority inside
each read and revocation. Protect changes with Origin and CSRF. Allow logout
of the current session independently of fresh authentication. Require fresh
authentication for remote session management. Reject foreign and absent IDs
identically. Recheck open streams, stop new output and release allocations.
Distinguish local logout, application sign-out and provider logout in the UI.

## Evidence and remaining decisions

At base `2d3890186`, the local review used isolated PostgreSQL 16 fixtures
and race detection in a shared checkout. The following selection passed
13 top-level tests without skips.

```sh
go test -p 1 -race -count=1 -tags integration -v \
  -run '^Test(PortableAccounts|LoginThrottleKeyedWithoutAccountEnumeration|Provisioning|DisableSerializes|BootstrapConcurrencySingleUse|OIDCFlowSingleUse|OIDCMappingLoginAndUnbind|AccountDisableOverHTTP|OIDCAccessMatrixOpenStream)' \
  ./internal/auth ./internal/httpapi
```

- The [new local fixture](../../internal/httpapi/portable_accounts_integration_test.go)
  uses no OIDC configuration. Two independent password sessions retain
  ownership of Alpha after removal from Beta. Replaying Beta's old admin
  assignment restores no access. Disabling Alpha's sole owner fails. Adding
  an enabled co-owner allows disablement and both sessions lose access.
  Wrong password, unknown user and disabled user return matching 401 bodies.
- [Provisioning tests](../../internal/auth/provisioning_integration_test.go)
  exercise concurrent owner demotions and revocation during lock waits.
  [Login limits](../../internal/httpapi/principal_limits_integration_test.go)
  cover matching refusal sequences. [Stream tests](../../internal/httpapi/oidc_access_matrix_integration_test.go)
  exercise local authority loss during an operation feed.
- [Bootstrap](../../internal/auth/auth_integration_test.go) and
  [OIDC state](../../internal/auth/oidc_integration_test.go) demonstrate
  single-use controls in their own flows. Invitation and recovery redemption,
  timing equality, provider delivery and delegated access remain unverified.

Before implementation, review each change separately with identity and
[audit](audit-log.md) owners. Decide who may issue invitations and change
roles, acceptable recovery assurance, verification lifetimes, notification
custody and legal retention. Test two installations, clients, users and
projects, including revoked and restored authority, concurrent redemption,
audit failure, uncertain delivery, provider outage and rollback. Restore
disabled with old challenges invalidated. Repeat standalone provisioning
and recovery with each adapter absent and enabled before claiming support.
