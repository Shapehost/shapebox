# Authentication policy: MFA claims, step-up and account disable

Status: source and local tests only ([INS-02](../security/findings-register.md#ins-02),
partial). No identity provider (IdP) is chosen, deployed or qualified here; that
choice and the organizational provider deployment remain open
([INS-05](../security/findings-register.md#ins-05), decision D-04). Nothing in
this document selects an IdP or acr/amr values for you.

For an installation without a shared login provider, start with
[first administrator setup](#first-administrator-with-local-sign-in).
The `authentication_policy` block is optional. By default, enabled users
can sign in locally without a provider, MFA claims or step-up checks.
Normal session expiration still applies.

## What the control plane checks today

The [control plane](../../internal/oidclogin/provider.go) runs these checks on every OIDC login.

- signature (RS256 or ES256) against the discovered JWKS, issuer, audience
  (`client_id`), expiry, and nonce (go-oidc `IDTokenVerifier`);
- `azp` equals the client ID when present, and is present when there is more than
  one audience;
- `sub` is 1–255 bytes of valid UTF-8 with no control characters, and is mapped
  to an enabled local account by `shapebox auth oidc bind` (email claims are never
  used).

The claim names `azp`, `acr`, `amr` and `auth_time` are case-sensitive. For example, `AMR` cannot satisfy
a required `amr` check. A provider returning multiple audiences must
include `azp`. An empty or null `azp` fails verification even for a
single audience. Without an authentication policy, the control plane
ignores strength claims and still checks the authorized party.

The local session lasts 12 hours (`internal/auth/auth.go`, `sessionLifetime`),
for OIDC and password logins alike. Authorization stays local and is rechecked
per request (membership, platform administrator, enabled account).

## What the identity provider must provide

To use the claim checks, the IdP must:

1. Support OpenID Connect Authorization Code with PKCE `S256`, a confidential
   client authenticated with HTTP Basic (`client_secret_basic`), discovery at
   `/.well-known/openid-configuration` with HTTPS endpoints, and RS256 or ES256
   ID-token signing.
2. Give every person a stable `sub` that is never reassigned.
3. Enforce MFA itself (the control plane does not run an MFA ceremony) and report
   what happened in the **ID token**:
   - `acr`: one string naming the assurance level that was actually achieved, and/or
   - `amr`: an array of strings naming the methods actually used
     ([RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html) values such as
     `pwd`, `otp`, `hwk`, `swk`, `mfa`, or provider-specific values).
   Claims only in the access token or only in the userinfo response are not read.
4. For `max_auth_age_seconds`: honour the `max_age` authorization parameter
   (re-authenticate when its own session is older) and return `auth_time`, as
   [OpenID Connect Core §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)
   requires when `max_age` is sent.

If your IdP cannot put a reliable strength claim into the ID token, leave
`accepted_acr` and `required_amr` empty and enforce MFA in the IdP's own sign-in
policy for this client. The control plane then cannot tell an MFA login from a
password-only one.

## Providers with tenant paths

Copy the exact HTTPS issuer from the deployment's trusted provider
configuration. For example, an issuer of
`https://login.example.org/realms/Team` uses discovery at
`https://login.example.org/realms/Team/.well-known/openid-configuration`.
Register the callback at `/v1/oidc/callback` on the dashboard origin.
Use the same issuer, including any trailing slash, for local identity
binding. Discovery and the signed ID token must each name that exact
issuer, even when several tenants share a host and signing keys.

Configuration now refuses issuer spellings that the local binding
operation cannot preserve, including an uppercase URL scheme, a raw
space in the path or an empty fragment delimiter. Before upgrading,
check the issuer against the provider's metadata. A change to the issuer
can change which accounts are bound. Confirm the intended subject with
the provider administrator before making any binding changes.

The [signed claims test](../../internal/oidclogin/oidc_access_matrix_test.go)
uses a disposable loopback TLS provider with a tenant path and ES256.
It verifies the dashboard callback and rejects both a discovery mismatch
and a signed token from another tenant. Each installation still needs
its own provider and MFA claim checks.

## Configuration

Add the block to the protected control-plane configuration next to `oidc`:

```json
"authentication_policy": {
  "accepted_acr": ["VALUE-FROM-YOUR-IDP", "STRONGER-VALUE-FROM-YOUR-IDP"],
  "required_amr": ["VALUE-FROM-YOUR-IDP"],
  "platform_admin": {
    "accepted_acr": ["STRONGER-VALUE-FROM-YOUR-IDP"],
    "required_amr": ["VALUE-FROM-YOUR-IDP"]
  },
  "password_sessions": "refuse_platform_admin",
  "max_auth_age_seconds": 900
}
```

| Field | Meaning |
|---|---|
| `accepted_acr` | If set, the ID token's `acr` must equal one of these strings. |
| `required_amr` | If set, the ID token's `amr` array must contain **every** listed string. |
| `platform_admin` | Additional requirement for accounts with `platform_admin`; the base requirement still applies. Its `accepted_acr` values must also be in the base `accepted_acr` (a token has one `acr`). |
| `password_sessions` | `allow`, `refuse_platform_admin` or `refuse`. Required whenever any acr/amr requirement is set, because a local password cannot satisfy it. |
| `max_auth_age_seconds` | 60–43200. Sensitive actions need an authentication no older than this; OIDC logins send `max_age` and require `auth_time`. |

There are no defaults. Each value list holds 1–16 distinct visible-ASCII strings
of at most 256 bytes. An empty block, an `acr`/`amr` requirement without
`password_sessions`, or acr/amr or password refusal without `oidc` is refused at
start. Values are compared exactly (case-sensitive, no prefix match).

### Password sessions

- `allow`: local email/password login keeps working for everyone. Password
  sessions never carry MFA, so acr/amr requirements are bypassable by anyone who
  has a password. Choose this only if that is acceptable.
- `refuse_platform_admin`: platform administrators can sign in only through OIDC.
  The refusal (`403 password_session_refused`) is given only after the password
  is verified, so it does not reveal administrator status to others.
- `refuse`: every local password login answers `403 password_session_refused`
  before any account lookup.

`shapebox user` signs in only with a local password (there is no CLI OIDC or
device login). With `refuse_platform_admin`, platform administrators therefore
cannot run `shapebox user` administration commands (account, membership, node and
policy administration, including `user-disable`); only the dashboard, signed in
through OIDC, remains. With `refuse`, nobody can use `shapebox user`. Decide this
before enabling a refusal mode.

Both refusal modes also block **local administrator recovery** login
([local-account-recovery.md](../local-account-recovery.md)): the recovery command
still resets the password, but the new password cannot open a session while the
policy refuses it. To recover when the IdP is unavailable, remove the
`authentication_policy` block (or set `password_sessions` to `allow`), restart the
control plane, recover, and restore the block. First-administrator bootstrap
(`/v1/bootstrap`) is not affected.

### Step-up for sensitive actions (`max_auth_age_seconds`)

The session's authentication time is its `created_at`: the login time for
password sessions, and the token's `auth_time` (never later than now) for OIDC
sessions. A sensitive action whose authentication is older than
`max_auth_age_seconds` gets `401 {"error":"reauthentication_required"}`; the
dashboard shows sign-in, and the new login (sent with `max_age`) is fresh. The
refusal does not end the existing session; reads keep working.

Sensitive actions (`internal/httpapi/stepup.go`, pinned to the authorization
matrix by `TestSensitiveRoutesMatchAuthzMatrix`):

- every platform-administrator mutation: account and membership administration
  (`/v1/admin/...`, including user disable), node revoke, maintenance mode,
  enrollment tickets, certificate recovery, artifact policies, quotas, capacities,
  machine templates, transition policies and recovery roots;
- every delete: machine, checkpoint, snapshot, publication delete and
  delete-revoke, desktop `DELETE`;
- project actions that need platform-administrator authority (checkpoint
  transition, resume retirement/disposal, ordinary recovery chain, publication
  collection reassign);
- password change.

No browser route exports key material; local key operations
(`shapebox` control-plane recovery and signing commands) need host authority and are
outside this gate. The `shapebox user` CLI receives the same 401; sign in again with
`shapebox user login` and retry the same `--request`.

## Example settings per IdP family (verify, do not copy)

These are starting points for your own verification, not a recommendation of any
provider and not tested here. Claim values depend on the tenant's configuration
and the provider's version. Before enabling a requirement, sign in with a test
account through the IdP's token-inspection tool and read the actual ID-token
claims; then enable the block and confirm both an MFA login and a password-only
login behave as intended.

| IdP family | Where strength is reported | Candidate settings to verify |
|---|---|---|
| Keycloak | `acr` from the realm/client "ACR to LoA mapping" and step-up flows; `amr` only with an AMR protocol mapper on the client scope | `accepted_acr`: the level names you map (for example a level reached only by an OTP or WebAuthn flow); `amr` only if you add the mapper |
| Okta | `amr` array (for example `pwd`, `mfa`, `otp`, `hwk`); `acr` reflecting the authentication policy when ACR values are used | `required_amr: ["mfa"]`; stricter administrator `required_amr` such as a hardware-key method if your org issues them |
| Microsoft Entra ID | Conditional Access enforces MFA; `amr` (for example `mfa`) is present only in some token versions/configurations | Prefer enforcing MFA in Conditional Access for this application; use `required_amr: ["mfa"]` only after confirming your ID tokens carry it |
| Google Workspace / Cloud Identity | 2-Step Verification is enforced by the organization; ID tokens may not carry `amr`/`acr` | Enforce 2SV for the organization; leave `accepted_acr`/`required_amr` empty unless a test token shows a reliable claim |
| Brokers (for example Dex, or a proxy in front of another IdP) | Depends on whether the broker forwards upstream claims | Check the broker's ID token, not the upstream's |

## Account disable

Platform administrators can now disable an ordinary account through the existing
authenticated provisioning API (see
[project-membership.md](../runbooks/project-membership.md)):

```sh
shapebox user user-disable --request disable-USER-v1 --user USER_ID --spec-stdin < /private/empty-object.json
```

Input is `{}`. The request name is bound to the target account, so it cannot be
reused for another one. The command:

- sets `disabled_at` and revokes **every** session of the account in the same
  transaction. Browser authentication, the dashboard and every session-bound
  ticket, lease and stream authorization check refuse it as soon as the change
  commits. Each of those paths also rechecks that the account is enabled
  (`terminalPrincipal`, `desktopPrincipal` and the membership check in
  `internal/machines`), so an account disabled directly in the database is
  refused there too, even with its sessions left unrevoked. Already attached terminal/desktop/file/preview streams
  follow the same session-authority deadlines as after a password change or OIDC
  unbind; they are not torn down by this command;
- refuses platform administrators (including the caller) and an account that is
  the last enabled owner of any project (`409 provisioning_conflict`); add another
  owner first;
- keeps memberships and OIDC mappings, so the disabled account still appears in
  `admin-users` and `project-members` (`"disabled":true`) and cannot log in by
  password or OIDC;
- records a completed `admin.user.disable` operation receipt under the
  administrator's `admin:<actor-id>` scope and logs
  `account_administration action=user.disable outcome=committed receipt=… user=… actor=…`.
  This is not the tamper-evident audit log of
  [SEC-07](../security/findings-register.md#sec-07), which is not implemented.

There is no reactivation, deletion, invitation or arbitrary account recovery
command; those remain part of INS-02. An IdP-side disable still does not revoke
an already issued local session: disable the local account (or unbind its OIDC
identity) as well.

## Logs

Refusals are logged as `authentication_policy` with `stage`, `outcome=refused`
and a typed `reason`, never with tokens, claim values, subjects or email
addresses:

| Stage | Reasons |
|---|---|
| `oidc_login` | `acr_missing`, `acr_malformed`, `acr_not_accepted`, `amr_missing`, `amr_malformed`, `amr_incomplete`, `auth_time_missing`, `auth_time_malformed`, and the same with prefix `platform_admin_` for the administrator requirement |
| `password_login` | `password_session_refused` |
| `sensitive_action` | `reauthentication_required` (with the local `user` ID) |

The browser still sees only `/login#oidc-error` for a refused OIDC login.

## Rollout and limits

- Sessions issued before the block is enabled are not re-evaluated; they last
  until their 12-hour expiry. With `max_auth_age_seconds` set, their sensitive
  actions are refused as soon as they are older than the limit. To cut over at
  once, disable or unbind affected accounts, or have users change their password
  (each revokes that user's sessions).
- Requirements apply at login. A session that met them keeps them for its
  lifetime; promotion to platform administrator is not possible through the API.
- Not done here (INS-02 remainder): a CLI OIDC/device login for `shapebox user`,
  IdP selection, client registration and
  secret provisioning on a real provider, real-provider MFA and `max_age`
  qualification, provider back-channel logout, reactivation, invitations and
  account recovery for arbitrary users, and the organizational provider
  deployment of INS-05.

## First administrator with local sign-in

Each installation can manage its own administrators and users. No hosted
account or shared login service is required. This local setup uses a
password and provides no MFA. If your deployment requires MFA, choose
and qualify a provider before relying on its claims.

1. Choose the HTTPS dashboard address for this installation. Set
   `external_origin` to that origin without a trailing slash. Follow
   [control-plane installation](install.md#2-control-plane) for TLS,
   protected files and PostgreSQL. Omit `oidc` and `authentication_policy`
   for the default local login. An empty object is invalid for either.
   App previews are independent. If unused, omit `preview` and the
   `--preview` flag. No second domain is needed for local login.
2. Run `shapebox diagnostics --offline --config FILE` to check the
   configuration. This skips database access and does not check the
   contents of any referenced secret or certificate. With the recommended
   [database role split](audit.md#database-role-split), run
   `shapebox db migrate --config FILE` as the migration account before
   issuing a token or starting the control plane.
3. As the account that owns the runtime database URL file, run
   `shapebox bootstrap --config FILE --token-file ABSOLUTE_NEW_FILE --ttl 15m`.
   Use an absolute path in a private directory. The command writes a
   single-use setup token to that file. Keep the token out of URLs,
   logs and chat. If issuance is uncertain, preserve the file and follow
   [bootstrap and renewal](../control-plane-local-setup.md#bootstrap-and-browser-use).
4. Start the configured service and open `/setup` on the dashboard origin.
   Enter the setup token, administrator email, a new password and the first
   project name. Choose **Create workspace**. The resulting local account
   is a platform administrator and the owner of the first project.
5. For later sign-ins, use `/login` with that email and password. For CLI
   access, follow the [user workflow](../runbooks/linux-user-workflow.md)
   to use `shapebox user login` with redirected `--password-stdin` and
   confirm the project with `shapebox user projects`. Keep that user's
   local state directory private.

Changing your password signs you out. Use **Sign in** with your email and
new password. If you still see **Create workspace**, open `/login` directly.
For a forgotten password, follow [local account recovery](../local-account-recovery.md).
The first-administrator token is single-use.

A local deployment can optionally use `max_auth_age_seconds` by itself for
[step-up](#step-up-for-sensitive-actions-max_auth_age_seconds). This asks
for a fresh sign-in. Claim checks and password refusal require `oidc`.
See [standalone test evidence](../reports/s11-local-administrator-2026-12-14.md)
for the scope of local verification.
