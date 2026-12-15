# Operator OIDC authentication

Status: bounded single-provider OIDC acceptance passed at product `fddee20`; see the [validation report](reports/m1-oidc-2026-11-14.md). This follows merged PR105 development Compose acceptance. Existing local login and administrator recovery remain available. No organizational identity-provider deployment or full M1 completion is claimed.

## Identity and authority contract

OIDC is optional and disabled when provider configuration is absent. The operator configures one exact HTTPS issuer, client ID and protected client-secret file. Callback location is derived from the configured dashboard origin; browsers cannot select an issuer, token endpoint or arbitrary return URL. Provider configuration must not leak secrets through JSON responses, logs or command arguments.

The flow uses Authorization Code with PKCE S256, unpredictable state and nonce, and a browser-bound transaction. Transactions persist for five minutes with a bounded1024-flow capacity; expiry is not permission to reuse a consumed transaction. Callback consumption is atomic and single-use **before** exchanging the authorization code. A failed/ambiguous exchange requires a new login flow, not automatic replay of the consumed callback. Provider ID-token signature, algorithm, issuer, audience, applicable authorized-party claim, lifetime and nonce must validate before local session issuance.

Federated identity is the exact `(issuer, subject)` pair. A trusted local operator explicitly binds that pair to an existing enabled user's email-selected account. Email claims do not link accounts, and claims do not create users, promote administrators or alter project memberships. Binding is a privileged local administration operation, not an unauthenticated HTTP endpoint. The command must use protected configuration/secret inputs and preserve exact identity spelling; it must not silently normalize issuer/subject into another identity.

Unbinding revokes all sessions of the affected user atomically with removing the mapping. Subsequent callbacks must recheck the mapping and enabled-user state under the relevant transaction locks. Existing local session issuance, project authorization and active-stream authority checks remain authoritative; provider authentication does not bypass them. Local administrator recovery must continue to work when the provider is unavailable.

No access/refresh token is exposed to browser JavaScript. Do not retain provider tokens unless explicitly necessary for the implemented contract. Logout terminates the local session. Provider-wide logout, immediate IdP account-disable propagation, group synchronization and organizational provisioning are separate capabilities unless explicitly delivered and verified.

The standards basis is [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) and [OAuth Security BCP RFC9700](https://www.rfc-editor.org/rfc/rfc9700.html). The provider supports RS256 and ES256 in source; this qualification used RS256 only and does not establish ES256 runtime interoperability. Discovery/JWKS networking bounds and CLI flags must match the reviewed implementation before operational use.

## Intended operator procedure

1. Register a confidential web client with the selected provider and the exact configured dashboard callback. Independently verify the issuer and TLS trust. Supply the client secret through a protected file; do not commit it or pass its contents in arguments/environment.
2. Preserve a working local administrator/recovery path. Enable only the explicit reviewed provider configuration and validate connectivity without weakening TLS or accepting browser-selected endpoints.
3. Obtain the intended user's exact issuer/subject through a trusted provider administration channel. Use the local bind command to map it to the existing enabled account. Never substitute a matching email claim for this step.
4. Start a new browser login flow, complete provider authentication and verify the existing account/project access. A consumed or failed callback requires a new flow.
5. To remove federated access, explicitly unbind the exact identity and verify all affected local sessions are revoked. This does not delete the user, erase memberships or revoke provider credentials globally.

Add the optional configuration block to the existing protected control-plane configuration:

```json
"oidc": {
  "issuer": "https://identity.example.test",
  "client_id": "agents-cloud",
  "client_secret_file": "/ABSOLUTE/PRIVATE/oidc-client-secret"
}
```

The registered callback is the exact dashboard origin plus `/v1/oidc/callback`. The secret file must satisfy the current-user private regular-file reader and contain the exact client-secret bytes with no trailing newline: bytes are used verbatim. Keep the CLI configuration owned by the current user with mode0600; never put the secret in arguments or environment. Bind targets must already exist; OIDC does not provision initial/new users. The command uses the same protected configuration and already-migrated schema:

```text
shapebox auth oidc bind --config /ABSOLUTE/PRIVATE/control-plane.json --issuer https://identity.example.test --subject EXACT_PROVIDER_SUBJECT --email existing-user@example.test
shapebox auth oidc unbind --config /ABSOLUTE/PRIVATE/control-plane.json --issuer https://identity.example.test --subject EXACT_PROVIDER_SUBJECT
```

Optional MFA claim requirements (`acr`/`amr`), a stricter platform-administrator requirement, local password-session refusal and `max_auth_age` step-up are configured separately; see [authentication policy](operator/authentication-policy.md). Without that block, OIDC behaves as described here.

OIDC login issues the existing12-hour local session. Local logout does not log out the provider; already issued local sessions are not automatically revoked by an IdP-side disable operation. Explicit unbind revokes affected local sessions. These instructions are not a claim of production provisioning.

## Acceptance checklist and remaining coverage

The items below define the full intended coverage, not a claim that every item was executed. The linked report identifies actual checks. A [later process restart drill](reports/oidc-process-restart-2026-12-15.md) preserved one pending flow and rejected callbacks consumed before or after restart. The drill used a synthetic issuer and did not exercise live stream-specific revocation. Real-provider MFA and back-channel logout remain unqualified.

- Actual HTTPS browser redirect/provider login/callback, authenticated dashboard reload, local logout and mobile layout using a disposable issuer.
- Wrong/missing/replayed state, wrong browser binding, duplicate callback parameters, wrong nonce, wrong issuer/audience/authorized-party, expired token, unsupported algorithm and invalid signature fail without a session.
- Concurrent callbacks consume at most once, including before token exchange; callback retry after an ambiguous exchange cannot reuse the code.
- Unknown identity, matching-email-but-unmapped identity, disabled account and removed mapping fail. Binding/unbinding preserves user roles and project memberships.
- Concurrent unbind/login cannot leave newly authorized sessions after the unbind boundary; all affected sessions are revoked atomically. Existing project/stream authorization checks reject revoked authority.
- Five-minute expiry and 1024-flow capacity fail closed without unbounded growth; process restart preserves valid flow semantics and does not revive consumed state.
- Provider outage, discovery/JWKS failure and signing-key rotation behave within the supported contract. Local login/recovery remain usable during provider failure.
- No state secrets, authorization codes, verifier/client secrets or provider tokens appear in logs, screenshots, URLs after callback cleanup, database audit metadata or committed evidence. Callback query-bearing access logging must be controlled.
- Disposable PostgreSQL concurrency/rollback tests, focused source checks, exact-source review and real browser receipts precede acceptance. Final cleanup removes owned issuer/server/schema/credentials while preserving existing applications.

## Remaining project queue

PR105 delivered bounded native ARM64 development Compose acceptance; native amd64 container runtime and production registry/signing/trust, upgrade/rollback/uninstall remain open M1-03 gates. This OIDC increment does not close general account administration, MFA or enterprise provisioning. Managed M5 suspend/resume, public preview deployment, independent-host/storage durability, Android and the remaining M0–M7 scope remain open.
