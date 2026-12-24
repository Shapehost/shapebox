# Preview domain, DNS and certificate qualification (SEC-08)

**Deployment-specific configuration.** Each operator chooses their own dashboard and optional preview base. Standalone installations can use local accounts with previews disabled. No hosted account, shared login provider, DNS delegation or preview domain is needed for that configuration.

| Dashboard | Preview base | Policy result |
|---|---|---|
| `https://console.example.com` | Disabled | No preview listener |
| `https://console.example.com` | `https://box.example.com` | Refused because both belong to the same browser site |
| `https://console.example.com` | `https://box.example.net` | Separate sites. The operator must still complete the public deployment checklist. |

Use a dedicated registrable domain for tenant content. A wildcard certificate alone cannot isolate browser cookies. Keep public previews disabled until the [operator checklist](#operator-and-human-decisions) and [SEC-08](../security/findings-register.md#sec-08) evidence are complete. A domain choice or trust decision for one deployment never applies to another.

The preview gateway serves tenant-controlled web content. Its origin is the
cookie boundary between that content and the dashboard, and between the
previews of different tenants. For shared previews, use `--preview` with a
`preview` configuration block. For [one reviewed customer assignment](../design/customer-preview-domains.md#single-assignment-startup-on-22-december-2026)
on Unix, omit both shared inputs and supply `--customer-preview-review`
and `--customer-preview-sha256` together, each exactly once with a nonempty
value. For dashboard-only operation, omit all three flags and the block.

Before reading the database secret, the control plane checks the pinned
customer review. `ReviewedSite` must match the browser site computed for
the preview base using the compiled Public Suffix List. `Generation` must
exceed the retained withdrawal floor (`MinimumInvalidThrough`). A mismatch
or a withdrawn generation stops startup.

Customer admission requires live approval even when the previous check
succeeded. A brief outage can refuse a handshake. The independent
background check resets its failure count on success. Three consecutive
misses close the publication and its connections while the dashboard
continues serving. Follow the [early retirement checks](alerts.md#shapeboxpreviewcertificateexpiring)
before restarting. Never fall back to shared mode to bypass a refusal.

## Check two proposed origins offline

Run this before buying a domain or changing DNS. Supply the two HTTPS
origins without a path, wildcard or trailing slash.

```sh
shapebox diagnostics preview-origins --dashboard https://console.example.com --base https://box.example.net
```

The command uses the gateway's origin policy and the Public Suffix List
compiled into this build. It reads no configuration and makes no network
requests. Exit 1 explains whether the address format, a public suffix, nested
hosts or a shared browser site caused the refusal. If the dashboard and
previews share a site, keep the dashboard address and use a separate
registered domain for previews, or leave previews disabled. Exit 0
means the dashboard and preview sites are separate. Read the second
sentence to see whether preview hosts share a browser site with each
other. Follow the [deployment checklist](#operator-and-human-decisions)
for ownership, browser support, DNS and TLS. Skip this check when previews
are disabled.

For a customer assignment, keep the existing product origin and add
`--customer` to check the same registration rules as control-plane startup.
Supply `--shared` with the operator's shared preview origin if one exists.
Omit it only when there is no shared preview base. The command reads
neither value from configuration.

```sh
shapebox diagnostics preview-origins --customer --dashboard https://example.com --base https://preview.example.net --shared https://shared.example.org
```

The customer base must be a subdomain. Its registration, the dashboard
registration and any shared preview registration must be distinct.
Two browser sites under a private suffix can still share one registration.
The diagnostic checks only the supplied origins. It cannot validate the
pinned review or confirm live approval. Domain control, exclusive use,
DNS and TLS still require independent review.

## What the source enforces

The dashboard uses the HTTPS origin returned when the route is admitted.
Its hostname must match `preview.expected_host`. A custom gateway port
belongs to that origin and is independent of the guest application port.
On refresh the route must still identify the same host, user and discovery
target. The dashboard enables **Open preview** only when the ticket names
that exact origin and its `/_agents/bootstrap` URL. A mismatch clears the
form and leaves it disabled.

| Concern | Rule in source | Where | Tests |
|---|---|---|---|
| Hostname format and entropy | A route host is one label under the preview base: the first 128 bits of SHA-256 over `["agents-cloud-preview-origin-v1", project, machine, request key]`, as 32 lowercase hex characters. It is derived and stable, not secret: authorization comes from the bootstrap ticket and the preview cookie, never from knowing the name. The project and machine IDs are random 128-bit IDs, so another project cannot derive a colliding host | `internal/previeworigin/policy.go` (`RouteHost`, `IsRouteHost`) | `TestSeparateRegistrableOriginsAndCanonicalHosts`, `TestSEC08IsRouteHost` |
| Separate site | The dashboard and preview base must have different registrable domains, and neither host may be equal to or under the other. Shared mode accepts a private suffix as the base. Both modes refuse ICANN suffixes. Customer mode also requires a subdomain under a registration separate from the dashboard and any shared preview base | `internal/previeworigin/policy.go` (`New`, `previewSite`), `internal/previeworigin/customer_registration.go`, `internal/config/preview.go` | `TestSEC08PublicSuffixBaseAndNesting`, `TestCustomerRegistration`, `TestPreviewConfigurationExplicitIsolatedAndLegacyOmitted` |
| Lifecycle: create, rebind, release, reuse | A route row binds the host to one project, machine, incarnation and request key. `preview_routes.expected_host` is `UNIQUE` and no source deletes, truncates or rewrites a route's host, project or machine. A revoked or expired route keeps its row until session record retention prunes it ([BRW-05](../session-record-retention.md)); the database removes a route row only with a tombstone that holds its host in `session_record_tombstones.preview_host` (`UNIQUE`) and refuses any later insert of that host. So a host can never be issued again, to the same or another tenant. Replaying a request key with another host or port is a conflict | `migrations/0031_preview_authority.sql`, `migrations/0088_session_record_retention.sql`; `internal/machines/preview.go` (`CreatePreview`, `RevokePreview`) | `TestSEC08PreviewHostnamesAreNeverReleased` (source guard), `TestSEC08RevokedPreviewHostIsNeverReissued` and `TestPrunedPreviewHostIsNeverReissued` (PostgreSQL), `TestPreviewAuthorityBootstrapAttachmentsAndRevocation` |
| Unknown hosts | The listener has exactly one handler, the gateway. A host that is not exactly one route host (bare base, dashboard, nested or uppercase label, trailing dot, wrong port, IP literal, absolute-form request, plaintext) gets a fixed `421 invalid preview host` before any request limit, database lookup, slot or node contact. A well-formed host with no route reaches only the host-bound ticket or cookie lookup and is refused | `internal/previewgateway/gateway.go` (`ServeHTTP`) | `TestSEC08UnknownHostsGetFixedRefusalWithoutBackend`, `TestIngressRejectsBeforeAttachment` |
| SNI and Host | The TLS handshake offers the certificate only when the server name is exactly one route host. A missing server name (also an IP connection), the bare base, the dashboard and any other name fail the handshake, including a resumed TLS 1.3 handshake (`VerifyConnection`). Each request's `Host` must then equal the server name, otherwise `421` | `internal/previewgateway/gateway.go` (`TLSConfig`, `ServeHTTP`); `cmd/control-plane/main.go` | `TestSEC08TLSConfigRefusesNonRouteServerNames`, `TestSEC08ResumedHandshakeStillNeedsRouteServerName`, `TestSEC08ServerNameMustNameTheRouteHost`, `FuzzSEC08RouteHostNormalization` |
| Cookies | The gateway cookie is `__Host-shapebox-preview`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`, so it is host-only and no other route host can set or read it. A guest `Set-Cookie` with any non-empty `Domain` attribute, in any spelling a browser reads (names and values trimmed, names in any case, any position; [SEC-77](../security/findings-register.md#sec-77)), or a gateway-reserved name (`__host-shapebox*`, `shapebox*` and the pre-rename `__host-agents-*`, `agents-cloud*`, any case) fails the response. A guest's informational (1xx) answers, such as `103 Early Hints`, are dropped, because the proxy would forward their headers unfiltered ([SEC-78](../security/findings-register.md#sec-78)). Cookies with a reserved name are stripped before the request reaches the guest | `internal/previewgateway/gateway.go` (`bootstrap`, `sanitizeResponse`, `stripRequest`) | `TestBootstrapStrictCookieLandingNoURLSecret`, `TestHeadersAndHostileCookiePolicy`, `TestSEC08GuestCookiesStayHostOnly`, `TestPlatformCookiesGuestCannotSet`, `TestPlatformCredentialsNotForwarded`, `TestBrokerBackedHTTPAndWebSocket` |
| Origin and CORS | Only same-origin (`Sec-Fetch-Site` `same-origin` or `none`, or an exact `Origin`) requests reach the guest. `same-site` requests from another route host are refused, so one tenant's preview cannot make credentialed requests to another. WebSocket upgrades need the exact `Origin`. The bootstrap accepts only a POST from the dashboard origin | `internal/previewgateway/gateway.go` (`ServeHTTP`, `bootstrap`) | `TestIngressRejectsBeforeAttachment` |
| HSTS | Every answer carries host-only `Strict-Transport-Security: max-age=31536000`; the guest cannot widen it. It and the gateway's other security headers (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`) appear exactly once on every answer, proxied or not; a guest value never survives ([BRW-82](../security/findings-register.md#brw-82)) | `internal/previewgateway/gateway.go` (`security`, `securityHeader`, `dropSecurityHeaders`, `scrubTrailers`) | `TestSEC08HostOnlyHSTS`, `TestBRW82SecurityHeadersOncePerAnswer` |
| Certificate and key | The key is read as a protected secret (regular file, mode `0600` or tighter, owned by the service user, no symlink). The certificate must list the exact `*.<base>` wildcard and must not cover the dashboard host or any name in the dashboard's registrable domain. The preview key and certificate files must differ from the dashboard's and from the node CA and execution-signing keys, and the preview certificate's public key must not be the dashboard's | `cmd/control-plane/main.go` (`loadPreviewTLS`, `previewKeySeparate`); `internal/previeworigin/policy.go` (`CheckCertificateNames`); `internal/config/preview.go` | `TestPreviewTLSRequiresRouteWildcardAndProtectedKey`, `TestSEC08CertificateNamesStayOutOfDashboardSite`, `TestSEC08PreviewKeyIsNotTheDashboardKey` |

The unknown-host answer is `421 Misdirected Request`, not `404`. Browsers reuse
an HTTP/2 connection for any host the wildcard certificate covers, so a request
for route host B can arrive on a connection opened for route host A. `421` is
the status that makes the browser retry on a fresh connection with the right
server name. A `404` would show the user an error instead.

## Upgrade impact

The preview gateway is opt-in and has no qualified deployment, so these changes
affect only test and lab installations that set `--preview`:

- **TLS clients must send SNI with a route host.** Handshakes without SNI,
  including connections by IP address and TLS health checks without a server
  name, now fail. Browsers always send SNI for DNS names. A TCP (layer 4) load
  balancer is unaffected. A proxy that terminates TLS and re-encrypts must
  send the requested route host as its server name.
- **A preview certificate that also covers the dashboard host or any name in
  the dashboard's registrable domain is refused at startup**, as are preview
  key or certificate files that are the dashboard's own and a preview
  certificate with the dashboard's public key. Issue a certificate
  for `*.<preview base>` only, with its own key.
- **A preview base on the Public Suffix List is now accepted.** It used to be
  refused at startup. No configuration that was accepted before is refused by
  this change.
- Responses now carry host-only HSTS.

There is no new configuration field. Each change refuses only something unsafe
or adds a header, so it has no opt-out.

## Operator and human decisions

Public deployment remains unqualified. Each operator owns the following decisions. Record each decision, who made it and when
in the [implementation tracker](../implementation-tracker.md) (D-04) and in the
SEC-08 row.

1. **Preview domain (D-04).** Choose a registrable domain used for nothing but
   previews, not a subdomain of the dashboard's domain. Register it for a long
   term with auto-renew and a registrar lock. If the domain lapses, whoever
   re-registers it controls every preview hostname.
2. **Public Suffix List.** Decide whether to register the preview base in the
   private section of the [Public Suffix List](https://publicsuffix.org/). Until
   then all route hosts share one site, which has these consequences:
   - A tenant's script can set cookies with `Domain=<base>` from the browser.
     The gateway cannot stop this, and those cookies are sent to every other
     tenant's preview (cookie tossing or fixation against the guest
     application). The gateway's own `__Host-` cookie cannot be set or read
     this way.
   - Browsers cap the number of cookies per site (about 180), so one tenant
     can evict another preview's cookies, including the gateway session
     cookie, which forces a new bootstrap.
   - Browser features that are scoped by site rather than by origin, such as
     some storage partitioning and `SameSite` decisions, treat all previews as
     one site.

   After registration, PSL changes take time to reach browsers. The control
   plane compiles its list from `golang.org/x/net/publicsuffix`, so the gateway
   only treats the base as a suffix once that module is updated to a version
   that includes the entry (`Policy.BaseIsPublicSuffix`).
3. **DNS.** Publish one wildcard record, `*.<base>`, as A or AAAA records
   pointing at the gateway's own addresses. Do not publish other records under
   the base:
   - no `CNAME` to third-party or cloud services whose names can be released
     and claimed by someone else (the usual subdomain takeover);
   - no delegated sub-zones;
   - no record for a retired gateway address that can be reassigned.

   Decide who holds the DNS provider credentials, and whether to use DNSSEC.
   Monitor the zone for unexpected records.
4. **CAA.** Decide whether to publish `CAA` records on the base, with
   `issuewild` and `issue` restricted to the chosen certificate authority and
   `iodef` set to a monitored contact. Monitor Certificate Transparency logs
   for certificates issued under the base.
5. **Certificate issuance.** A wildcard certificate needs DNS validation (for
   ACME, DNS-01). Decide which system holds the DNS API credential and how
   narrowly it is scoped. The preview key must stay on the control-plane host
   in a protected file. Do not reuse the dashboard's key or certificate.
6. **Rotation.** Customer renewal requires a fresh review and restart.
   In shared mode the gateway re-reads its certificate and key files every
   minute and serves a changed pair once it passes every startup check; no
   restart is needed ([SEC-74](../security/findings-register.md#sec-74),
   [reload](alerts.md#shapeboxpreviewcertificatereloadfailing)). Replace
   each file atomically: write a temporary file in the same directory and
   rename it over the configured path. The key stays a protected regular
   file, not a symlink, so a certbot `live/` path (a symlink) is refused;
   copy it from a deploy hook (`install -m 0600`). A pair that fails a check
   is refused and the old one stays served. `ShapeboxPreviewCertificateExpiring` warns at 21
   days left and `ShapeboxPreviewCertificateExpiryCritical` at 7 days
   ([expiry](alerts.md#shapeboxpreviewcertificateexpiring)). Decide the
   renewal interval, which system writes the files, and who receives the
   alerts.
7. **HSTS preload.** The gateway sends host-only HSTS. Decide whether to
   preload the base with `includeSubDomains`. This only matters if something
   other than the gateway ever serves under the base.
8. **Backup restore.** A control plane restored from an older backup loses the
   route rows created after that backup. Their hosts are derived from the same
   project, machine and request key, so they can only be issued again to the
   same project. Decide whether this is acceptable or whether restored
   installations need a new preview base.

## Local renewal check

Run `go test -race -count=3 ./cmd/control-plane -run '^TestPreviewTrustedRenewal$'`
to check the [listener and client trust fixture](../../cmd/control-plane/previewcert_trust_test.go).
It serves two generated route names over loopback TLS 1.3. Clients verify
both names and the three-certificate chain against a temporary private root.
An empty trust store must fail. A mismatched renewal key must leave the
old chain in service. A matching replacement must serve the new leaf and
intermediate to both routes without restarting. The fixture then
[rotates the issuing chain](../reports/s21-preview-root-rotation-2026-12-14.md).
Clients trusting both roots verify fresh connections before and after the
switch. Clients trusting only the retired root must reject the new chain.
No system trust settings, public DNS records or operator keys are involved.

## Qualification evidence still required

- An installed control plane with a real public wildcard record and a
  certificate issued by the chosen CA. Check that a browser bootstrap works,
  and that a non-route name, an IP address and the bare base all fail the TLS
  handshake.
- Open two tenants' previews in one browser. For customer mode use
  separate assignments on separate installations. Check that cookies stay separate
  before and after PSL registration, and that cookie tossing and eviction
  behave as described above.
- A DNS zone audit showing no dangling records under the base.
- A renewal drill under the chosen rotation procedure. Record the served
  leaf serial and expiry before and after renewal. Compare the expiry with
  `shapebox_preview_certificate_not_after_timestamp_seconds`. For customer
  mode verify the fresh review digest and dashboard availability after
  restart. The [loopback rehearsal](../design/customer-preview-domains.md#customer-renewal-rehearsal-on-22-december-2026)
  also exercises a change of private issuer.

## Check an installation's configuration offline

For an existing control-plane JSON file, validate the configuration locally
before restarting the service.

```sh
shapebox diagnostics --offline --config "$CONTROL_PLANE_CONFIG"
```

Choose distinct local TCP ports for `listen`, `preview.listen` and optional
`metrics.listen`, even on different bind addresses. Configuration validation
treats `08443` and `8443` as the same port. Both public HTTPS origins may still
use port 443 on separate sites.

This offline JSON check covers shared mode. The dashboard uses
`external_origin`. The shared gateway uses
`preview.base_origin`. Both this command and control-plane startup explain
a shared browser site, nested hosts, an unsupported suffix or an invalid
origin format without printing either address in the error. A sibling
subdomain or different port on the same registered domain still shares
the dashboard's browser site. Keep your dashboard address and use a
separate registered domain you control for previews.

If the installation only needs the dashboard, omit the entire `preview`
configuration block and all preview startup flags. The loader validates
a supplied block even when the flag is absent. Removing a block from a
deployment with active previews requires planning for service interruption.
The offline check does not establish DNS ownership, wildcard certificate
coverage or reachability.

## Reproduce the HTTP/2 route retry on loopback

From the repository root, run `go test -count=1 -run '^TestSEC08HTTP2RouteRetry$' ./internal/previewgateway`.
The test trusts a temporary wildcard certificate and connects only to a
loopback listener. It opens route A over TLS 1.3, then sends route B's
HTTP/2 authority over the same connection. The gateway must return the
fixed 421 response without setting a cookie or calling the ticket store.
An explicit retry with B's server name on a fresh connection must succeed.
One shared Go cookie jar must then hold the matching session for each
route and send neither session to the preview base or dashboard.

This checks the gateway with a fake ticket store. The installed browser
drill still needs to establish browser retry and cookie behavior, DNS
routing and public certificate trust.

## Compare the preview DNS export offline

Use the [DNS review tool](../../scripts/lab/preview-dns-review/main.go)
after choosing separate sites. A successful comparison cannot establish
who controls a domain, whether an address is still assigned to the gateway,
or whether public resolvers and browsers see the expected configuration.

Prepare two private files. Each contains one compact JSON object in the
field order shown, with one final LF. These examples use documentation
addresses. Obtain the expected origins and addresses independently from
the approved deployment and verify every address against current allocation
records. Keep the dashboard and preview certificate keys separate.

For shared mode, use this format for `expected.json`.

```json
{"dashboard":"https://console.example.com","base":"https://preview.example.net","addresses":["192.0.2.1"]}
```

For customer mode, include the independently reviewed shared origin in
`expected.json` as the final field. Use `"shared":""` only if no shared
preview base exists. The comparison applies the [customer registration
rules](#check-two-proposed-origins-offline) to these pinned origins.

```json
{"dashboard":"https://example.com","base":"https://preview.example.net","addresses":["192.0.2.1"],"shared":"https://shared.example.org"}
```

Export all pages of the provider zone. Include every record below the
preview base, including unexpected names, delegations and aliases. Use
absolute lowercase DNS names without a trailing dot, uppercase types and
canonical address text. If any record cannot be represented, stop.
Review the apex, parent delegation, CAA and DNSSEC separately. Preserve
the original export privately for that review.

The wildcard-only comparison rejects both customer ownership and ACME
DNS-01 challenge TXT records. For customer verification, keep
`_shapebox-preview.<base>` in place until the authoritative check succeeds
and the proof receipt is committed. Wait for the authorized owner to
remove that challenge once it is no longer needed. Handle ACME cleanup
separately through the certificate issuance or renewal process.

After cleanup, export every page again and review the new inventory and
digest. Never filter challenge records out of an export to make the
comparison pass. If the customer proof expires, obtain a new generation
and fresh proof before activation.

```json
{"records":[{"name":"*.preview.example.net","type":"A","value":"192.0.2.1"}]}
```

Verify the SHA-256 of each file against the corresponding independent
review, including its LF. The combined size limit is 1 MiB.

For a customer assignment, require a receipt with scope
`offline_customer_preview_dns_comparison`. A missing `shared` field or
a mismatch between the mode and the pinned format causes refusal.

```sh
cat expected.json inventory.json | go run ./scripts/lab/preview-dns-review --customer "$EXPECTED_SHA256" "$INVENTORY_SHA256"
```

For shared mode, the scope is `offline_preview_dns_comparison`.

```sh
cat expected.json inventory.json | go run ./scripts/lab/preview-dns-review "$EXPECTED_SHA256" "$INVENTORY_SHA256"
```

The check requires exactly one wildcard A or AAAA record per expected
address. Order may vary. A mismatch exits nonzero. The receipt contains
both pins, address counts, the compiled suffix decision and
`admission=false`. Complete the [operator checks](#operator-and-human-decisions)
and collect independent public DNS, TLS and browser evidence before L17
can pass.

## Testing one customer domain with an existing product

An operator can keep the existing product origin, for example
`https://example.com`, when testing origin separation. No new public
dashboard hostname is required for that check. The product owns its UI.
The [server integration](../plans/completion/integrations.md) needs its
own authorization and compatibility tests. An origin check does not
qualify an iframe, a path prefix or delegated access.

For a single test customer with a dedicated site, [check the customer origins offline](#check-two-proposed-origins-offline) and set the candidate
base to `https://preview.example.net`. The current gateway has one
base per installation. Restrict this test deployment to that customer.
The [route API](../../internal/httpapi/preview.go) takes a key and port.
Shapebox generates a 32-character hexadecimal label under the base.
Configure DNS and TLS for `*.preview.example.net` only after verifying
the gateway destination and completing the operator checks above.
A customer-chosen alias cannot replace the generated hostname.

Do not send other customers through this customer's domain. Supporting
different bases on one installation requires verified control of each
domain, an authorized project binding, certificate selection for that
binding and checks at route creation, browser bootstrap and request time.
Test cross-project refusal, loss of DNS control, certificate renewal and
revocation of old sessions before changing a binding. Retired hosts
must never be reassigned.
