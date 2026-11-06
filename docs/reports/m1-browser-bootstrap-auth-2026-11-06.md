# Browser bootstrap and local authentication — 6 November 2026

Current branch: `feat/m1-browser-bootstrap-auth`. Staged implementation has been copied into the shared checkout and x/crypto v0.58.0 pinned. Formatting, dependency tidy and the first combined integrated validation passed on Go 1.27.3/PostgreSQL 16.15. Actual TLS Chrome browser checks also passed; final-source review passed on `f5724e4437f500843fc16039c0ea764fe4959bfa` and PR #10 merged as `1a98829`; no deployment or full M1 acceptance is claimed.

The increment adds strict local configuration and secret-file handling, a protected-file bootstrap CLI, migration3 for administrator/project membership and sessions, password authentication, and a runnable HTTP/browser control-plane foundation. The browser supports setup, login/logout and project listing; it does not provision machines or expose runtime lifecycle controls. [Intended setup workflow](../control-plane-local-setup.md).

Bootstrap issuance makes the owner-only token file durable before issuing its hash in PostgreSQL. Same-token retries retain original expiry. A local explicit renewal accepts only the same expired unconsumed token before any administrator exists. Redemption consumes bootstrap and creates the administrator/project atomically. Passwords use bounded Argon2id; sessions are opaque with hashed storage, 12-hour lifetime and ten-per-user cap.

TLS mode uses a host-only Secure/HttpOnly/SameSite cookie; HTTP is confined to explicit literal-loopback development mode with a separate cookie. Mutations check exact configured Origin and session-derived HMAC CSRF. Authenticated session retrieval reconstructs the CSRF value without raw CSRF database storage. Project reads and scoped operation reads require current membership; legacy arbitrary project strings are not authorization.

## Observed integrated validation

Root ran these commands against the isolated Go 1.27.3/PostgreSQL 16.15 environment after gofmt/tidy; all passed:

```sh
go test -p 2 ./...
go test -p 2 -race -tags integration -count=1 ./...
go vet -tags integration ./...
```

The combined race run recorded auth 6.126 seconds, HTTP API 2.202 seconds, operations 4.610 seconds and migrations 2.942 seconds. The formatted tested source was fetched back to the checkout. Dependency tidy pinned x/crypto v0.58.0, x/sys v0.49.0, x/sync v0.24.0 and x/text v0.43.0. Exact reviewed revision: `f5724e4437f500843fc16039c0ea764fe4959bfa`; [PR #10](https://github.com/ccycv/agents-cloud/pull/10) merged as `1a98829`.

## Final review gate

Actual browser execution passed as recorded below; final-source review and PR disposition are complete as recorded above. Required cases include bootstrap races/replay/expiry/renewal, protected-file identity and permissions, invalid configuration, password/session bounds, session expiry/revocation, Origin/CSRF/cookie checks, project-scope denial and migration replay/upgrade behavior.

The actual process/browser verification below complements the API tests. The evidence excludes DSNs, passwords, bootstrap/session tokens and TLS private keys. Parent applications were not changed.

OIDC, password recovery, API keys, node enrollment, project administration and machine lifecycle UI remain future work. The original M0 dedicated-host and Android full-VM/checkpoint/100-cycle gates remain open. No production deployment or complete M1 acceptance follows from this local foundation.

## Actual TLS browser and restart verification

The [sanitized browser receipt](evidence/m1-auth/browser-verification.json) records a passing Chrome flow against the actual isolated control-plane service over HTTPS through a local SSH tunnel. Root completed the setup form to create an administrator/project, reloaded the authenticated session, logged out and logged back in with the password. The session cookie had Secure, HttpOnly and SameSite=Lax attributes with host-only scope.

The service was actually restarted from PID 143592 to 143766; the existing browser session then received HTTP 200 from session retrieval and the project remained visible. A 390×844 mobile viewport had no horizontal overflow. Root visually reviewed the sanitized [setup](evidence/m1-auth/setup.png), [desktop project list](evidence/m1-auth/projects-desktop.png) and [mobile project list](evidence/m1-auth/projects-mobile.png); their hashes and tested source hashes are in the receipt.

The self-signed test certificate was accepted only in the isolated browser context, not installed as a system trust exception. Root closed the browser and SSH tunnel, stopped the temporary service, dropped the owned test schema and removed temporary credentials. This is a completed disposable verification run, not an ongoing service deployment.

During browser verification, a favicon response fix received a targeted HTTP race check (1.301 seconds) and vet, both passing. The updated binary was used for the recorded process restart; the receipt binds the final formatted source. Setup and first-login screenshots preceded this response-only fix; their UI source was unchanged. Final exact-source review passed and PR #10 merged. This completes the local-auth/browser slice's observed flow; OIDC, password recovery, API keys, enrollment and broader M1 acceptance remain open.
