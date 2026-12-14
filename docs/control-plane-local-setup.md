# Local control-plane setup and bootstrap

This guide describes the staged M1 browser authentication slice. Integrated Go/real-PostgreSQL unit, race and vet checks have passed; actual TLS Chrome setup/login/reload/logout/project-list and service-restart verification also passed; final review passed and PR #10 merged; commands below are the intended workflow, not a claim of completed deployment. This historical report covers bootstrap/authentication only. Current product source also includes machine lifecycle, terminal, desktop and files. Use the [persistent Linux workflow](runbooks/linux-user-workflow.md) for the combined installation, operator onboarding and ordinary-user path; complete fresh-install acceptance remains pending.

## Build and local files

Build with the repository's pinned Go 1.27.3 toolchain and reviewed dependencies:

```sh
GOTOOLCHAIN=local go build -o ./bin/control-plane ./cmd/control-plane
GOTOOLCHAIN=local go build -o ./bin/shapebox ./cmd/shapebox
```

Use an explicitly selected disposable development PostgreSQL database for qualification. With a single database role, startup and bootstrap each apply embedded checksum-verified migrations. With [separate database roles](operator/audit.md#database-role-split), run `shapebox db migrate --config FILE` as the migration account before both. The database role must have the required permissions in the intended trusted schema. Do not point a test deployment at another application's database.

Create a private configuration directory owned by the effective user that will run both commands. Store the PostgreSQL connection string in a separate regular file with mode 0600, using an existing protected secret-delivery mechanism. Do not place it in JSON, command arguments, repository files or logs. The reader rejects symlinks, foreign ownership, group/other access and oversized/empty secrets. TLS private keys have the same ownership/access requirements.

Example development JSON, saved as `/ABSOLUTE/PRIVATE/control-plane.json`:

```json
{
  "listen": "127.0.0.1:8080",
  "external_origin": "http://127.0.0.1:8080",
  "database_url_file": "/ABSOLUTE/PRIVATE/database-url",
  "dev_loopback": true
}
```

Replace absolute placeholders with actual private paths. The loader rejects unknown fields and trailing JSON. Development HTTP requires explicit `dev_loopback=true` and literal loopback IP addresses in both listener and external origin; `localhost`, wildcard listeners and TLS files are rejected in this mode. Use the exact configured origin in the browser. An SSH tunnel may expose the isolated lab listener locally while preserving the same origin/port; it must not widen the remote listener.

For TLS mode, use `dev_loopback=false`, an HTTPS external origin and absolute `tls_cert_file`/`tls_key_file` paths. For example:

```json
{
  "listen": "127.0.0.1:8443",
  "external_origin": "https://control.example.test:8443",
  "database_url_file": "/ABSOLUTE/PRIVATE/database-url",
  "tls_cert_file": "/ABSOLUTE/PRIVATE/server.crt",
  "tls_key_file": "/ABSOLUTE/PRIVATE/server.key",
  "dev_loopback": false
}
```

The certificate must be appropriate for the configured name and trusted by the browser. The process serves TLS directly and does not silently downgrade if certificate loading fails. The external origin contains only scheme/host/optional port, no path, credentials, query or fragment. Forwarded headers are not a substitute for this explicit origin. This example is not authorization to publish or deploy a public service.

## Bootstrap and browser use

Issue the initial administrator bootstrap locally:

```sh
./bin/shapebox bootstrap \
  --config /ABSOLUTE/PRIVATE/control-plane.json \
  --token-file /ABSOLUTE/PRIVATE/bootstrap-token \
  --ttl 15m
./bin/control-plane --config /ABSOLUTE/PRIVATE/control-plane.json
```

The token file is created exclusively with owner-only permissions and made durable before its hash is issued in PostgreSQL. The command does not print the raw token. A repeated command using the same existing token is idempotent and preserves its original expiry; it does not silently extend the window. Mismatched/consumed tokens fail closed. If database issuance fails or its outcome is ambiguous, retain the file and retry the same identity rather than deleting it to generate a new token.

Open `/setup` on the configured dashboard origin, retrieve the token locally from the protected file and enter it into the setup form with administrator email, a password and an initial project name. Do not place the token in a URL, chat, screenshot or log. Redemption atomically consumes bootstrap and creates the initial administrator/project. A concurrent or later replay must fail. Passwords are Argon2id-hashed; the staged validation requires 12–1024 UTF-8 bytes and rejects NUL characters. Password processing has bounded parameters and concurrency.

If the bootstrap expires before any administrator exists, a local operator can explicitly renew the **same existing protected token**:

```sh
./bin/shapebox bootstrap \
  --config /ABSOLUTE/PRIVATE/control-plane.json \
  --token-file /ABSOLUTE/PRIVATE/bootstrap-token \
  --ttl 15m --renew-expired
```

Renewal requires the same hash, expired but unconsumed bootstrap and no existing administrator. It is not password recovery or an admin reset. The TTL range is one minute to one hour. Once setup succeeds, store/remove the now-consumed local file according to the operator's local secret-retention practice; this slice does not implement a broader credential recovery workflow.

## Sessions and authorization

Sessions are opaque random credentials, with hashes stored in PostgreSQL, a 12-hour lifetime and a maximum of ten sessions per user. Expired sessions are pruned; reaching the cap follows the implemented bounded eviction policy. TLS mode uses a host-only Secure/HttpOnly/SameSite cookie; explicit loopback development uses a separate cookie name and is not a production configuration.

The authenticated `GET /v1/session` returns a deterministic CSRF value derived from the raw session using HMAC-SHA256 with the fixed `agents-cloud/csrf/v1` domain separator. The response is not cached; no raw CSRF value is stored in the database. Mutations require the configured exact Origin and expected CSRF value; bootstrap/login have their own strict Origin boundary. Logout revokes the database session. Project reads and scoped operation reads check current membership, not a caller-supplied project string alone.

Login, bootstrap, password change and OIDC start are throttled per client address (IPv6 by /64), per submitted account identifier and by a global ceiling; node enrollment and certificate-recovery redeem use separate per-address and global buckets. Every throttle refusal is `429 {"error":"try_later"}` with `Retry-After`, identical for existing and unknown accounts. Long-lived browser streams (operation events, terminal, desktop, file stream, preview) cap one user and one project per pool; refusals are `429` with the pool's error code and `"scope"` (`global`, `project`, `user` or `session`). The optional `"stream_shares": {"user_percent": 25, "project_percent": 50}` setting changes the shares (defaults shown; `1 <= user_percent <= project_percent <= 100`). See [threat model](security/threat-model.md) B1/B2.

The original project-list qualification was limited to the authentication foundation. OIDC, password recovery, enrollment and machine lifecycle subsequently gained separate bounded evidence. General account/project-management and API-key capabilities retain their own open gates. The original M0 dedicated-host and Android checkpoint/cycle gates also remain open.

## Validation and remaining gates

Run focused unit/config/file tests plus real PostgreSQL integration/race/vet checks on the integrated source. Qualify the actual process and browser: protected-file/bootstrap issuance, one-use redemption, reload/login/logout, session cap/expiry/revocation, cross-project denial, Origin/CSRF negatives, TLS/dev-mode constraints and restart persistence. Record exact source revision and sanitized results. A skipped database test or compiled binary does not establish these outcomes.

The isolated TLS browser flow subsequently passed, including setup, login/logout, reload, session persistence across an actual service restart and a 390×844 layout check. [Hash-bound sanitized evidence and cleanup](reports/m1-browser-bootstrap-auth-2026-11-06.md). The temporary service/schema/credentials/tunnel were removed after testing; these instructions do not imply a running deployment. Final-source review passed for PR #10; broader feature gates remain separate.
