# Threat model (draft)

> **Status: DRAFT — requires human security review.** This document was written
> to advance tracker task M7-03. It does not close M7-03, does not certify the
> platform for mutually untrusted tenants, and must not be cited as a completed
> security review. Every "mitigated" statement below is a claim about code and
> tests at the time of writing, not an independent assurance result.

Scope: the control plane (`cmd/control-plane`, `internal/httpapi`, `internal/auth`,
`internal/machines`, `internal/enrollment`), the node agent and root helper
(`cmd/node-agent`, `internal/localhelper`, `internal/hostruntime`), the guest agent
(`cmd/guest-agent`, `internal/guestprotocol`), relays/gateways (`internal/*relay`,
`internal/previewgateway`) and the snapshot object store (`internal/snapshotstore`,
`internal/snapshotpublication`). Plan context: implementation plan §§7, 12, 13, 14
and Milestone 7.

## 1. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Tenant guest state (disks, RAM checkpoints, snapshots, publications) | Node data directories, object store | Confidentiality/integrity of tenant data; RAM checkpoints hold application secrets (plan §14) |
| Browser sessions and CSRF secrets | `auth_sessions` (hashed), browser cookie `__Host-agents-cloud` | Full project authority of a user |
| Project membership and platform-admin flag | `project_memberships`, `auth_users.platform_admin` | Every authorization decision |
| Node identities (mTLS client certs) and node CA key | `node_certificates`, control-plane CA key file | Node impersonation, issuance of new node identities |
| Execution-grant signing key (Ed25519) | Control-plane `ExecutionSigningKeyFile`; public key in helper `RuntimeTrust` | Authorizes root-helper actions (start/stop/delete/exec/file/PTY/desktop/preview/checkpoint) |
| Short-lived access tickets (terminal, desktop, file stream, preview bootstrap) | Database (hashed), browser memory | Stream attachment to a guest |
| Object-store credentials | Protected operator config / systemd credentials on the node worker | Read/write of all published snapshots |
| Host integrity (root helper, jailer, Firecracker, nftables) | Each node | A host compromise breaks every tenant on that host (plan §14 trust statement) |
| Availability of control plane, nodes, login | All | Denial of service against all tenants |

## 2. Actors

| Actor | Capabilities assumed | Trust |
|---|---|---|
| Anonymous Internet client | Reaches the control-plane HTTPS listener and the preview domain | Untrusted |
| Malicious browser origin | Causes a victim's browser to send cross-site requests/WebSockets with the victim's cookies | Untrusted |
| Authenticated user of another project | Valid session; owner of its own project | Untrusted with respect to other projects |
| Viewer | Read role in the project | Read-only; must not mutate |
| Operator | Write role (`operator`) in the project | Trusted for lifecycle within the project only |
| Project owner/admin | Write role in the project | Trusted within the project; not a platform admin |
| Platform admin | `platform_admin` user | Trusted for cluster administration; **does not bypass project membership** (`internal/auth/README.md`, `internal/machines/store.go` `member`) |
| Compromised node | Valid mTLS client identity for one node, root on that host | Trusted only for its own assignments; must not affect other nodes' work or the browser plane |
| Hostile guest root | Root inside a microVM, arbitrary kernel/userland, can craft vsock and network traffic | Untrusted; must be contained to its VM and its allowed egress |
| Object-store attacker | Read/write access to the bucket or the path to it, without control-plane keys | Untrusted |
| Host operator / cluster administrator | Root on hosts, access to keys and storage | Trusted (plan §14: not confidential computing) |

## 3. Trust boundaries and data flows

```text
Browser ──HTTPS(cookie+CSRF+exact Origin)──▶ Control plane (httpapi) ──SQL──▶ PostgreSQL
   │                                             ▲  │
   │ WebSocket attach (Origin+cookie+ticket)      │  └─ signs execution grants (Ed25519)
   │                                             │
   └─▶ Preview domain (separate registrable domain, previewgateway, preview cookie)
                                                 │
Node agent ──mTLS client cert (node CA)──────────┘   (commands, observations, relays)
   │
   └─Unix socket (SO_PEERCRED uid) + signed grant─▶ Root helper ──▶ jailer ──▶ Firecracker
                                                                          │
                                       host ◀──vsock (guest untrusted)───▶ Guest agent
                                       host ◀──TAP/netns + nftables─────▶ Guest network
Node worker ──TLS + credentials──▶ Object store (immutable objects, manifest last)
```

| ID | Boundary | Authenticator | Primary code |
|---|---|---|---|
| B1 | Browser → control plane HTTP API | Session cookie, CSRF (HMAC of session secret), exact Origin, `Sec-Fetch-Site`, JSON content type | `internal/httpapi/server.go` (`ServeHTTP`), `internal/auth/auth.go` |
| B2 | Browser → control plane WebSocket/SSE | Exact Origin + cookie + per-resource authorization + one-shot ticket | `internal/httpapi/{terminal,desktop,file_stream,operation_events}.go` |
| B3 | Control plane ↔ node | mTLS client certificate verified against node CA and current DB identity | `internal/httpapi/nodes.go` (`machineRequest`), `internal/enrollment`, `internal/nodepki` |
| B4 | Node agent → root helper | Unix socket peer UID (`SO_PEERCRED`), root-owned socket path, signed execution grant bound to command hash/node/generation/operation; generic grants ≤ 90 s, checkpoint execution grants ≤ 30 s, checkpoint preparation grants 5–10 min (`internal/executiongrant/checkpoint.go`) | `internal/localhelper/peer_linux.go`, `internal/executiongrant/grant.go`, `internal/localhelper/runtime.go` (`RuntimeTrust`) |
| B5 | Root helper → jailer/Firecracker | Per-VM UID/GID, chroot, seccomp, cgroups v2, network namespace | `internal/hostruntime` (`cgroup*.go`, `network_*`), `internal/vmm/firecracker` |
| B6 | Host ↔ guest (vsock) | None from the guest: guest is untrusted; host CID 2 only; bounded framing | `internal/guestprotocol/README.md`, `internal/hostruntime` |
| B7 | Guest → network | nftables table per VM (ingress guard, egress allowlist, anti-spoof, IPv6 drop) | `internal/hostruntime/network_policy.go`, `network_linux.go`, `network_pool_linux.go` |
| B8 | Browser → preview domain | Separate registrable domain, deterministic route host, one-shot bootstrap ticket, `__Host-` preview cookie, per-request grant | `internal/previeworigin/policy.go`, `internal/previewgateway/gateway.go` |
| B9 | Node worker → object store | Credentials outside helper/DB; immutable put-if-absent with SHA-256; manifest last and read back | `internal/snapshotstore/s3.go`, `internal/snapshotpublication`, `docs/bounded-snapshot-publication-plan.md` |
| B10 | Android guest ADB (inside the guest) | None for ADB itself: ADB is confined to guest loopback; browsers reach Android only through bounded actions, the viewer and APK file streaming | `internal/androidruntime/exposure.go`, `internal/machines/android.go` (`refuseRawAndroid`), `docs/android-limitations-and-fork.md` |
| B11 | Scraper → opt-in metrics listener | None (plain HTTP, no authentication, by design); loopback by default | `internal/metrics/http.go` (`ValidateListen`), `docs/observability.md` |

## 4. Threats per boundary (STRIDE) and existing mitigations

Legend: **M** mitigated in code with a test reference; **P** partially mitigated or
tested only in a narrow form; **U** unmitigated or untested (also listed in §5).

### B1 Browser → HTTP API

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | Forged or stolen session token | M | 256-bit tokens, only hashes stored, 12 h absolute expiry, revocation, disabled users fail (`internal/auth/README.md`). Matrix: no cookie and a forged token on all 111 non-public routes → 401 (the three browser attach sockets answer 403 `*_denied` for a forged token) |
| S | Node certificate used as browser identity | M | Browser routes require the cookie; matrix sends a verified node client cert with exact Origin to every browser route → 401 |
| T | CSRF / login CSRF | M | Mutations require exact `Origin`, reject `Sec-Fetch-Site: cross-site`, require `application/json`, then `X-CSRF-Token` = HMAC(session) (`server.go` mutation gate and CSRF compare). Matrix: missing/wrong/foreign/raw-token CSRF, missing Origin, 5 hostile Origins, cross-site metadata and `text/plain` on every mutation (including `/v1/login`, `/v1/bootstrap`) |
| T | Cross-project mutation (IDOR) | M | Store methods recheck membership in SQL (`internal/machines/store.go` `member`, `admin`). Matrix: foreign owner and non-member platform admin refused on all 87 project routes; DB digest unchanged across all refusal phases |
| T | Viewer mutation | M | `member(..., write=true)` requires owner/admin/operator. Matrix: viewer refused with 403 on 61 of 64 project mutations; the other 3 refuse at structural input validation before authorization, byte-identically to the owner (see §5 item 12) |
| T | Platform admin bypassing membership | M | Matrix: admin with no membership in project A refused on every project route; 20 recovery/transition routes additionally require admin **and** write membership and refuse a non-admin owner |
| I | Existence oracle across projects | M | Matrix compares (real project/ids) vs (random ids) and (own project + foreign machine id) vs (own project + random id); answers are byte-identical for every route and both actors |
| I | Error leakage | P | Generic error codes; however some store paths map a missing row to `503 temporarily_unavailable` (consistent, but see finding F1) |
| D | Login/password/redeem throttling | M (source + local tests) | **F5 fixed (M7-03 principal-limits slice).** The single process-global bucket is replaced by keyed buckets (`internal/httpapi/throttle.go`): per client address (IPv4 address, IPv6 /64; burst 10, 1/s), per account identifier (normalized trim + lower-case e-mail, or user id for password change; burst 6, 1 per 10 s) and a global ceiling (burst 60, 10/s) for `/v1/login`, `/v1/bootstrap`, `/v1/account/password` and OIDC start. Node certificate/enrollment redeem has its own per-address bucket and its own global ceiling (burst 20, 2/s), so browser login floods no longer starve enrollment. A refused address never spends the global ceiling. The account bucket is charged before any database lookup and refuses existing and unknown accounts with the same 429 body; unknown accounts still spend one Argon2 derivation in `auth.Login`. Each keyed map is bounded to 4,096 entries: fully refilled buckets are dropped first, then the least recently charged; account buckets are created only after the address and global buckets admitted the request, so evicting a drained account bucket takes longer than its refill (`TestLoginThrottleEvictionNeverRefillsEarly`). Tests: `TestLoginThrottleIsolatesClientAddresses`, `TestLoginThrottleAccountBucketsNormalizeAndIsolate`, `TestLoginThrottleGlobalCeiling`, `TestClientKeyGroupsIPv6Subscribers`, `TestLoginThrottleMapsStayBounded` (native); `TestLoginThrottleKeyedWithoutAccountEnumeration` (PostgreSQL: a flooding address no longer starves another client, identical status/body sequences for an existing and an unknown account, case variants share the bucket, a targeted account does not lock out others). **Changed in the M7-03 request-limits slice:** an attempt refused only by the exhausted global ceiling is admitted from a separate reserve (burst 10, 1/s) when the submitted account and the client address completed a successful login within 30 days (pair digests only, bounded to 16,384); unknown accounts and unrecognized addresses get the ordinary 429 (`TestLoginReserveAdmitsRecognizedPairsOnly`, native; load harness phase 3, PostgreSQL). Client addresses come from the trusted-proxy resolution (B1 request-flood row). Residual: a distributed client set still exhausts the global ceiling for every unrecognized client (first login from a new address, new device, address change); a recognized pair can be drained by an attacker who knows the identifier **and** shares the victim's address or /64, and such an attacker, while the ceiling is exhausted, can learn whether that account signed in from that address in the last 30 days (reserve admission vs 429); Argon2 concurrency cap of 2 still fails busy. Response-time equality is argued from code, not measured |
| D | Body/stream exhaustion | P | Bodies capped (16 KiB `decode`, 64 KiB exec/file, 256 KiB checkpoint cleanup, 1 MiB transition decode; preview gateway 8 MiB), 15 s request deadline, SSE 32 global / 2 per session, relay slot channels; browser stream pools now also cap one user and one project (see §5 item 3). `TestEveryRequestBodyReadIsBounded` (native source guard) fails if any handler in `internal/httpapi` or `internal/previewgateway` reads a request body before `http.MaxBytesReader` or with a limit above 8 MiB; `TestOversizedBodiesNeverReadPastBound` (PostgreSQL) sends an endless 64 MiB body to every browser mutation and node POST route and proves 209 readers stop within their bound, refuse with 400/413 and leave every table unchanged. SSE slots are now taken only after authentication (F6). General request rates: see the request-flood row |
| D | General request flood (per address, per user, distributed) | M (source + local tests) | **Added in the M7-03 request-limits slice** (`internal/httpapi/request_limits.go`, `internal/ratelimit`). Every browser request except `GET /healthz`/`GET /readyz` is charged before route work and database access. A request whose single session cookie authenticated within the last 10 min on this process (digest hint set, 16,384 entries) is charged per user (burst 120, 40/s), per address (240, 80/s) and to an authenticated global ceiling (2,000, 1,000/s); every other request per address (60, 20/s) and to an anonymous global ceiling (400, 200/s), except login/bootstrap/OIDC start/OIDC callback, whose global ceiling is the login throttle's (the callback is charged to it before its flow lookup). After authentication an anonymous request charges its user once and the hint is learned: no extra database access. Hints only classify; failed authentication and logout forget them, and a password change (which revokes every session of the user) forgets every hint of that user (`TestForgetUserDropsEveryHintOfTheUser`). Refusal: `429 {"error":"rate_limited","scope":...}` + `Retry-After`. Keyed sets are bounded (16,384 addresses/users, 4,096 nodes); a bucket is dropped only when full, new keys share an overflow bucket while a set is full, so eviction never refunds a drained key (`TestKeyedEvictionNeverRefundsDrainedKey`, `TestKeyedOwnBucketsMatchUnboundedReference`). Configurable as `request_limits`, validated, cannot be disabled ([operator reference](../operator/request-limits.md)). Client address: direct TCP peer by default, and any forwarding header is refused with 400; with `trusted_proxies` (≤ 64 canonical CIDRs, no /0) only an allowlisted peer may send `X-Forwarded-For`, read right to left to the first untrusted hop (`TestForwardingDefaultIsDirectPeerAndRefusesHeaders`, `TestForwardingTrustedProxyUsesRightmostUntrustedHop`, `TestLoginThrottleKeysForwardedClient`). Tests: `TestBrowserLimitsRefuseTypedBeforeDatabase` (no database access for refused requests, counting connector), `TestRecognizedSessionsSurviveAnonymousFlood`, `TestAdmitPrincipalChargesAnonymousOnceAndLearns`, `TestRequestLimitClassificationMatchesAuthzMatrix` (native; `isMachineRoute` is also the dispatcher condition for `machineRequest`, so classification and routing cannot drift, and it includes the node reboot routes of PR #381); `TestRequestLimitsLoadFairnessAndBoundedMemory`, `TestLogoutForgetsSessionHint` (PostgreSQL; [local measurements](../reports/m7-03-request-limits-2026-11-18.md)). Residual: a session not recognized on this process (first request after restart, evicted hint) competes with an anonymous flood, and so do the login page and static assets (served `no-store`), so a browser that has not already loaded the dashboard cannot reach the login form during such a flood; a session revoked outside this process (another process, `UnbindOIDC`, user disable, expiry) stays recognized for up to 10 min, during which its cookie can drain that user's bucket on routes that never authenticate; a key flood above the set size makes new addresses share one overflow bucket until a sweep; limits are per process; defaults are untuned; the preview gateway has no request-rate limit |
| E | New route added without authorization | M | `TestAuthzMatrixCoversEveryDispatcherRoute` parses the dispatcher sources and fails on any `/v1/` literal, compared path segment or `HasSuffix` literal not represented in the matrix |

### B2 Browser WebSocket / SSE

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | Cross-site WebSocket hijacking | M | Attach requires exact Origin, rejects cross-site fetch metadata, then cookie + resource authorization before upgrade, then a one-shot ticket (`terminal.go`, `desktop.go`, `file_stream.go`). Matrix covers missing/hostile Origin and cross-site for all three attach routes |
| T | Viewer obtaining control | P | Desktop mode enforced at the store (`internal/machines/desktop.go` `member(..., mode == control)`); terminal tickets require `mode == control`. A viewer may intentionally create **view** desktops; not exercised in the matrix |
| I | Ticket leakage via URL/logs | M | Tickets are sent in the first WebSocket frame, not the URL; query strings rejected globally |
| S/E | Ticket replay, cross-project reuse, cross-kind reuse, use after revocation | M | Tickets are single use, stored as domain-separated hashes and bound to the issuing user, auth session and resource. Existing per-feature tests cover concurrent single use and wrong-session refusal. `internal/machines/ticket_adversarial_integration_test.go` adds, for terminal, desktop and file-transfer tickets: a writer of **both** projects replays a project A ticket under five URL scopes mixing project B project/machine/resource ids (all refused, ticket still redeemable exactly once afterwards); each kind's token presented as each other kind (refused without consumption); and redemption after session revocation or membership removal by both the revoked and a fresh session of the same user (refused). Preview bootstrap tickets were added to all three cross-project/kind/revocation tests in the M7-03 principal-limits slice: a project A ticket presented on the hosts that mixed project/machine/route identifiers would map to (including project B's real route host) is refused without consumption and then redeems exactly once on its own host; terminal, desktop, file and preview tokens are mutually refused; and session revocation or membership removal of the issuing user refuses redemption. No defect was found |
| D | Stream pool exhaustion by unauthenticated clients | M | **F6 fixed**: the operation-event SSE handler took a global slot before authenticating the cookie, so forged-cookie requests held slots for the duration of their authentication query and legitimate subscribers received 429. Slots are now acquired after the first authorized read and released by `defer` on every exit: terminal batch, authorization loss on a later poll, the 60 s lifetime, a failed write (5 s write deadline) and client disconnect (request context). Each unauthenticated request still costs one authentication query (5 s timeout), as on every authenticated route; this is bounded by the database pool, not by the stream pool. `TestOperationSSEUnauthenticatedRequestsNeverHoldStreamSlots` holds 40 forged requests inside authentication and asserts zero slots held (failed with 32 held before the fix). Terminal, desktop and file-stream browser pools already authenticate first; node relay pools require a CA-verified client certificate before taking a slot (see §5 item 14). **F7 fixed**: the preview gateway (`internal/previewgateway`) took one of its 32 slots before reading the preview cookie or bootstrap ticket, the same pattern as F6 on the preview origin; the slot is now taken only after `AttachPreview` authenticated the preview session (`TestGatewayUnauthenticatedRequestsNeverHoldSlots`) |
| D | One tenant occupying a shared stream pool | M (source + local tests) | Every long-lived browser pool is a `streamlimit.Pool` with a global capacity and per-user and per-project shares, configurable as `stream_shares` (`user_percent`, `project_percent`; default 25 % / 50 %, validated `1 ≤ user ≤ project ≤ 100`): operation-event SSE 32 (8 per user, 16 per project, plus 2 per auth session), terminal 64 (16/32), desktop 8 (2/4), file stream 8 (2/4), preview gateway 32 (8/16). Slots are taken after the cookie and the resource are authorized, keyed by the authenticated user and the authorized project (the preview gateway uses the stored route's project and user), refused with `429 {"error":<pool code>,"scope":"global"\|"project"\|"user"\|"session"}` and `Retry-After`, and released by an idempotent deferred function on every exit path. Preview management requests (16) are short and are authorized inside the store after the slot, so they apply only the global and per-user bounds: keying by the unverified path project would let any user drain a foreign project's share. Tests: `TestPoolRefusesEachBoundWithTypedScopeAndReleases`, `TestPoolConcurrentAcquireNeverExceedsBounds`, `TestOperationStreamLimitsAndRelease`, `TestGatewayPerPrincipalSharesRefuseTyped` (native); `TestOperationSSEPerUserAndProjectShares` (PostgreSQL). Node relay control/data pools additionally cap one node at `request_limits.node_relay_percent` (default 50 %) of each pool, keyed by the CA-verified certificate identity before the database check, refused with `429 {"error":<pool code>,"scope":"node"\|"global"}` (`TestNodeRelaySharesRefuseTypedAndRelease`, `TestNodeRelayRefusalThroughHandlerIsTyped`) |
| E | Stream survives permission loss | P | File-stream attachments reauthorize every 5 s (`file_stream.go` `fileStreamAttached`); desktop/terminal/preview revalidation was not reviewed in this slice; `internal/auth/README.md` states operation-event reads are statement-time snapshots without long-lived stream revocation |

### B3 Control plane ↔ node (mTLS)

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | Browser credentials accepted on node routes | M | `machineRequest` rejects any `Origin` or `Cookie` header before identity checks; node sockets reject cookies/Origin and require verified chains. Matrix: 136 node route literals × 5 credential mixes |
| S | Stolen node certificate | P | One-hour certs, ≤ 24 h validity span, DER fingerprint + serial matched to DB, revocation immediate, five-minute rotation overlap (`internal/enrollment/README.md`). Relay endpoints additionally refuse permanently refused certificates (revoked node, retired certificate, ended overlap) from a 10 s process-local snapshot before taking a slot (§5 item 14). No hardware binding |
| T | Compromised node acting on another node's work | P | Store methods bind leaf certificate → node ID and operation assignment. **Not exercised by this matrix**; covered only per feature in existing integration tests |
| R | Repudiation of node actions | P | Immutable receipts for rotation, operations journal; no tamper-evident audit log |
| D | Node flood | P (source + local tests) | **Changed in the M7-03 request-limits slice:** node mTLS API routes and relay sockets presented with a CA-verified client certificate are charged to one bucket per node identity (`spiffe://agents-cloud/nodes/<id>` URI SAN; default burst 200, 50/s; 4,096 nodes) after CA chain verification (relay sockets: also after the revocation-snapshot check) and before any database work or relay slot, and relay pools cap one node's share (B2). The same paths without a verified chain are charged as anonymous browser requests; redeem keeps its own throttle (`TestNodeRoutesLimitedPerNodeIdentity`, `TestRequestLimitClassificationMatchesAuthzMatrix`). Residual: the per-node default has not been measured against a busy real node agent; no global node ceiling (bounded by the number of enrolled nodes); per process |
| E | Enrollment token replay | M | Single-use hashed tickets, CSR binding, database-time expiry (`internal/enrollment`) |

### B4 Node agent → root helper

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | Unprivileged local process talks to the helper | M | Root-owned socket path, `SO_PEERCRED` exact UID check including root callers (`internal/localhelper/peer_linux.go`, `docs/local-helper-boundary.md`) |
| T | Compromised node agent requests unauthorized root actions | M | Each mutating helper call needs an Ed25519 grant bound to scope, command SHA-256, node, node generation and operation; generic grants ≤ 90 s (`internal/executiongrant/grant.go`), checkpoint preparation grants that authorize root-helper work up to 5–10 min (`internal/executiongrant/checkpoint.go`), verified against `RuntimeTrust.PublicKey`; root journals enforce one-shot execution |
| T | Path traversal / symlink into host resources | P | Root-owned, symlink-free ancestors for config; descriptor-relative snapshot access (`docs/bounded-snapshot-publication-plan.md`). Host-side helper paths are built from 32-hex identifiers; no dedicated adversarial suite exists for the ~545 host `filepath.Join` sites |
| T | Path attacks on guest file transfer (guest-side engine, shared name gate) | M | `guestfile.ValidName` is the single name gate for the guest contract, file-stream contract, CLI/browser client and store: `TestValidNameRejectsTraversalAndAmbiguousNames` (traversal, separators, NUL/control, dot-leading, Unicode look-alikes, over-length) and `FuzzValidNameIsOneDirectChild`. Linux engine tests (`internal/guestfilestream/engine_adversarial_linux_test.go`) plant a symlinked workspace or journal, a dangling symlink, symlink, hard link, directory or FIFO at the put target, and directories/internal links at get sources: no read through a link, no publish, no write outside the root, planted objects unchanged (`openat2` `RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV`, `RENAME_NOREPLACE`, `Nlink == 1`) |
| E | Signer key compromise or rotation | U | Helper trusts exactly one public key; there is no key-ID list, overlap window or revocation path. Rotation is untested and requires coordinated reconfiguration of every helper |

### B5 Helper → jailer/Firecracker

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| E | VMM escape amplified by host privileges | P | Jailer, per-VM UID/GID, seccomp mode 2, cgroup limits and netns are recorded as runtime evidence (`hostruntime.Evidence`). Verification runs in lab qualification, not continuously in production |
| D | Guest exhausts host CPU/memory/disk/pids | P | cgroup `memory.max`, `cpu.max`, `pids.max`; node memory policy (`docs/node-memory-policy.md`). Disk/IO bandwidth and inode exhaustion untested under adversarial load |

### B6 Host ↔ guest vsock (guest untrusted)

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | Guest claims identity/authority | M | Guest identity claims are never authoritative; host/gateway owns authorization (`internal/guestprotocol/README.md`) |
| T/D | Malformed or oversized guest responses | P | Length-prefixed frames ≤ 64 KiB, unknown fields rejected, bounded output (16 KiB exec), connection limits. Host-side parsers are not fuzzed |
| I | Guest reads other tenants via vsock | M (design) | Host CID 2 only; per-VM vsock device. Not adversarially tested |

### B7 Guest network

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | IPv4/MAC spoofing | M (rules + kernel), P (lab) | `ingress_guard` drops non-allocated source IP/MAC; lab smoke counts `ip_spoof_drops`/`mac_spoof_drops` (`internal/hostruntime/network_linux.go`). Rule level: `internal/hostruntime/network_policy_adversarial_test.go` parses the generated tables for the smoke profile and all 32 pool slots and evaluates them with a fail-closed interpreter (unknown syntax fails the test): every forged source (other tenants, gateway, host transit, public, `0.0.0.0`) and forged MAC is refused, and the counted prerouting guard refuses them on its own. Kernel: `TestPoolPolicyKernelHostileGuest` loads the real tables into private namespaces and shows spoofed-IP and spoofed-MAC TCP is dropped and counted |
| I | Access to host, metadata, RFC1918, other VMs | M (rules + kernel), P (lab) | `denied4` set, `input_guard` host drop, egress allowlist (DNS to 1.1.1.1, TCP 80/443). Rule level for all 33 profiles with every slot's host table loaded at once: own gateway, host transit addresses, every other tenant's guest/gateway/host address, routed metadata (169.254.169.254, 100.100.100.200), loopback, RFC1918, multicast, broadcast, other resolvers, non-web ports, UDP 443 and ICMP are refused; intended DNS/HTTP/HTTPS is admitted; unsolicited inbound and inter-tenant packets (even claiming `established`) are refused. Kernel test proves the same end to end for two tenants with a routed metadata stand-in. No mutation suite is committed. In an independent review spot check (hand-written mutants of `network_policy.go`/`network_pool.go`, not committed), 15 of 17 mutants failed the rule-level tests, for example removing `10.0.0.0/8`, `169.254.0.0/16` or `100.64.0.0/10` from `denied4`, accepting spoofed MACs or IPv4 sources, accepting any DNS, adding port 22, or accepting new inbound connections. Two survived because another layer still refuses the traffic: removing `224.0.0.0/4` from `denied4` (the egress allowlist admits only TCP 80/443 and DNS to 1.1.1.1), and removing the pool's generic MAC-spoof rule while keeping its IPv4 one (all IPv6 is dropped). These tests therefore do not show that each `denied4` element is needed on its own. Lab smoke checks private/metadata/gateway/port denial |
| I/E | **Hostile-guest IPv6** | M (rules + kernel), P (lab) | All IPv6 from the TAP is dropped at prerouting (`network_policy.go`) and `disable_ipv6` is set host-side. Rule level for every profile/slot: guest IPv6 to link-local, all-nodes/all-routers/MLDv2/solicited-node multicast (NDP, RS/rogue RA, MLD), interface-local multicast, loopback, IPv6 metadata (`fd00:ec2::254`), global, IPv4-mapped, NAT64 and 6to4 destinations, from unspecified/link-local/global sources, TCP/UDP/ICMPv6, with correct and forged MACs, is refused; the host table independently refuses IPv6 from the guest veth; and **each layer** (counted prerouting drop, input guard, forward guard, egress allowlist) refuses IPv6 on its own. Kernel test: guest IPv6 to a global address, to the VM namespace link-local address and to `ff02::2` gets no answer and increments `ipv6_drops`. A real Firecracker guest image on a lab host (dual-stack kernel, RA acceptance) is still not exercised |
| D | Egress abuse, connection floods, bandwidth | M (rules + kernel), P (lab) | Per-guest limits in the VM-namespace table ([guest network limits](../operator/guest-network-limits.md)): egress byte and packet policers at prerouting −300 (after defragmentation, before conntrack), a new-flow rate policer and a `ct count` concurrent-flow cap before the egress allowlist, and an ingress byte policer before the reply accept. The values come from the runtime profile shape (defaults 50/100 Mbit/s, 20 000 pps, 100 new flows/s, 1 024 flows; bounded, cannot be disabled). They are journaled in the allocation intent, bound by the namespace policy digest and removed with the table. Rule level (`network_limits_adversarial_test.go`), for the smoke profile and all 32 slots with default and tight limits: traffic at each limit is admitted and traffic over it is refused on every allowed path; flow limits apply to new flows only; every limiter matches only the TAP (no family, address, MAC, protocol or port qualifier), so spoofed sources, extra flows, other protocols and IPv6 hit the same limiter; host tables carry no shared limiter. Kernel (`TestPoolPolicyKernelGuestLimits`), two tenants with tight limits: the hostile tenant is held to exactly `max_connections`, its new-flow rate and multi-flow egress/ingress throughput are bounded, fragmented UDP and minimum-size packet floods are policed, and spoofing the other tenant's address is dropped before any limiter, while the other tenant keeps its own allowance. Not exercised: a real Firecracker guest (virtio-net TSO) on a lab host, many guests per host, tuned defaults. ARP from the guest is not policed by these rules (the `inet` family does not see ARP). Ingress policing bounds what reaches the guest, not uplink load from outside |

### B8 Preview domain

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S | Preview content reads dashboard cookies | M (design) | Separate registrable domain; preview cookie is `__Host-`; dashboard CSP `form-action` only extended to `*.preview` base when enabled |
| T | Route confusion / host injection | M | Route host = SHA-256(project, machine, key) label; user-supplied hostnames rejected (`previeworigin.RouteHost`, `docs/private-preview-implementation.md`) |
| I | Public DNS / wildcard certificate exposure | U | Public DNS and certificate deployment are explicitly unqualified (`docs/private-preview-implementation.md` step 5); subdomain takeover and wildcard certificate scope are not reviewed |

### B9 Object store

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| T | Object substitution/corruption | P | Content SHA-256 per object (`ChecksumSHA256`), put-if-absent, manifest last with read-back (`snapshotstore/s3.go`, `snapshotpublication/engine.go` `Verify`/`verifyObject`). An attacker with bucket write access and knowledge of the format is not modelled beyond digest checks; off-host acceptance is still open |
| I | Bucket reader obtains tenant data | U | No client-side encryption of published snapshots is implemented (plan §14 requires snapshot encryption at rest or an explicit trust statement) |
| T | Cross-project object reuse | P | Keys derive from project scope; cross-project dedup avoided. Not adversarially tested |
| D | Deletion/rollback by bucket writer | U | Detection only at restore time; no versioning/object-lock requirement documented |


### B10 Android ADB surface (source and local-test evidence only)

Source and local-test evidence from PR #324 (M6-05/M6-03). Nothing here has run on a managed Android node; see `docs/android-limitations-and-fork.md`.

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| E/I | ADB reachable from outside the guest | P | The profile publishes exactly one port, container `5555/tcp` on guest `127.0.0.1:5555`; the guest ADB server listens on `127.0.0.1:5037`. Startup and readiness refuse any other binding, `PublishAllPorts`, non-bridge networking, and `ss` listeners on 5555/5037 that are not exactly `127.0.0.1` (wildcard, `[::]`, `[::1]`, mapped and scoped addresses included). Startup also requires the existing iptables/ip6tables `INPUT` and IPv4 `DOCKER-USER` drops before any container work; readiness does not re-check iptables. Tests: `TestPublicationAllowsOnlyLoopbackADB`, `TestADBListenersRequireExactLoopback`, `TestStartRequiresADBFirewallBeforeContainerWork` (`internal/androidruntime`), `TestAndroidADBExposureRefusesNonLoopback` (`internal/guestprotocol`, Linux). Not verified on a managed node (live `docker inspect`/`ss`, external IPv4/IPv6 reachability) |
| E | Raw ADB/root through generic guest routes at the control role | P | No route forwards ADB (`TestADBReferencesAreGuestSideOnly` source scan). Generic exec, guest files, PTY terminals and HTTP previews are refused for Android runtimes with `ErrRawAndroidAccess` → 403 `raw_android_access_not_offered` (`TestRawAndroidAccessRefusalIsDistinct`; PostgreSQL tests show no durable row). Since the M7-03 principal-limits slice the check also runs on every live terminal and preview operation: terminal discovery, ticket issuance, ticket redemption (attach), dispatch, authorization and renewal (`terminalLoadAuthorized` without `allowClosed`), and preview read, discovery, bootstrap ticket issuance and redemption, attach, attachment check and renewal (`previewLoad` with `fresh`). Sessions created before the gate existed therefore cannot obtain or redeem a ticket or keep a live attachment; they can still be read, closed (terminal) and revoked (preview). `TestAndroidGateRefusesPreexistingRawSessionsAtIssuanceAndAttach` (PostgreSQL) builds pre-gate terminals, tickets, a live terminal attachment, a ready preview, a bootstrap ticket, a preview browser session and attachment with the gate disabled, then shows every live step returns `ErrRawAndroidAccess` and no ticket is consumed (the test fails when the live checks are removed). Not exercised on a managed node |
| E | Future raw-ADB capability | U (decision) | Not offered. Decision recorded: any future raw ADB must be a separate, private, session-scoped capability requiring a role stronger than control, never the generic routes |

### B11 Metrics listener (opt-in, source and local-test evidence only)

Source and local-test evidence from PR #322 (M7-04).

| STRIDE | Threat | Status | Mitigation / evidence |
|---|---|---|---|
| S/I | Unauthenticated scrape of `/metrics` | P (by design) | Disabled unless configured. Plain HTTP with **no authentication, by design**; serves only `GET`/`HEAD /metrics` (no pprof, debug endpoints or cookies; no session state read). The control-plane listener must be a literal loopback IP unless `allow_non_loopback` is set explicitly; the node-agent listener is loopback only with no override (`ValidateListen`, `TestValidateListen`, `TestMetricsConfigurationOptionalLoopbackAndDistinct`, `TestNodeMetricsListenerServesLoopback`). Any local process on the host, and any network peer when `allow_non_loopback` is set, can read aggregate operation, node and capacity values |
| I | Secrets or tenant identifiers in metrics | P | Labels come from fixed enumerations; no IDs, paths, DSNs or payloads. Secret-exclusion tests use sentinel values in secret/path config fields, the DSN, payloads and identifiers (PR #322). Not independently reviewed |
| D | Scrape flood reaches PostgreSQL | M | Database values come from a 30 s read-only background snapshot; scrapes never query PostgreSQL. Listener timeouts and an 8 KiB header limit bound requests. No scrape rate limit |

## 5. Unmitigated or untested threats (explicit list)

1. **Hostile-guest IPv6 on real hosts**: rule-level and container-kernel tests now cover RA/NDP/MLD, link-local, multicast, metadata and global IPv6 for the smoke and pool profiles. Still open: a real Firecracker guest on a lab host, future dual-stack images (which would require new allow rules and new tests), and host-originated IPv6 into the TAP.
2. **Hostile-guest IPv4 completeness**: ARP (not visible to the `inet` family) poisoning of the gateway inside the /30, fragmented/malformed packets, DNS tunnelling via the allowed resolver, and TCP 80/443 egress to arbitrary Internet hosts (data exfiltration and abuse) are accepted or untested. Spoofing, metadata, host and inter-tenant denial are now tested at rule and container-kernel level, not on a lab host.
3. **Resource exhaustion**: still open: guest bandwidth/connection limits are enforced in source and in the container kernel test but have no lab-host evidence and untuned defaults (B7 row; [guest network limits](../operator/guest-network-limits.md)); disk/IO/inode exhaustion untested; no lab-host or production-shaped load test; request-limit defaults untuned; the preview gateway has no request-rate limit; limits are per control-plane process. Changed in the M7-03 request-limits slice (source and local tests only): general request limits per address, per user and per node with global ceilings for browser API, asset and stream routes, bounded keyed sets that never refund a drained key, typed 429 + `Retry-After`, trusted-proxy `X-Forwarded-For` resolution (default: direct TCP peer, forwarding headers refused), per-node relay shares, a recognized-client login reserve, and a local load/abuse harness (B1 request-flood row; [local measurements](../reports/m7-03-request-limits-2026-11-18.md)). Residual of that slice: unrecognized clients (first login from an address, first request after a restart) can still be refused during a distributed flood. Changed in the M7-03 principal-limits slice (source and local tests only): login/bootstrap/password/OIDC-start throttling is keyed per client address and per account under a global ceiling, with node redeem on its own buckets (F5 fixed; a distributed client set can still exhaust the global ceiling); SSE, terminal, desktop, file-stream and preview-gateway browser pools cap one user and one project (default 25 % / 50 %, configurable); the preview gateway no longer holds slots for unauthenticated requests (F7). Request bodies are proven bounded per route, and unauthenticated requests do not hold SSE slots (F6).
4. **Execution-signer key rotation and compromise**: single trusted public key per helper, no overlap or revocation; rotation procedure absent and untested. Node CA key rotation likewise undocumented.
5. **Preview public DNS**: wildcard DNS, certificate issuance, subdomain takeover and preview-domain cookie scoping are unqualified.
6. **Snapshot confidentiality at rest**: no encryption of published snapshot objects; RAM checkpoints are as sensitive as disks.
7. **Compromised node lateral movement**: cross-node authorization of node routes (node A completing node B's operation) is not enumerated by a matrix test analogous to this one.
8. **Stream revocation latency**: SSE reads are statement-time snapshots; terminal/desktop/file/preview revalidation intervals bound but do not eliminate post-revocation access.
9. **Replay of signed grants inside their lifetime** (≤ 90 s generic, up to 5–10 min for checkpoint preparation scopes) relies on helper journals; no adversarial replay test across helper restarts is part of this slice.
10. **Host-side parser fuzzing** for vsock frames, relay frames and helper JSON is absent.
11. **Audit**: no tamper-evident audit log for permission changes, exec/session creation or snapshot access (plan §14).
12. **Routes validated before authorization**: `checkpoint-transition-prepare`, `checkpoint-transition-ambiguous`, `checkpoint-ordinary-resume-recover` and `POST /v1/checkpoint-transition-policies` reject the matrix body at structural validation, so their role checks are exercised only by the refusal of a non-admin owner and by existing feature tests, not by a fully valid body from a viewer/foreign actor.
13. **Matrix guard limits**: the guard catches new path literals and segments; a new method on an existing path, or a route assembled from existing segments in a new combination, is not detected automatically.
14. **Node relay slot occupancy** (changed, source and local tests): desktop/file-stream/preview node control and data pools (16–64 slots) are still taken after TLS chain verification and before the database identity check, but a certificate in the process-local refusal snapshot (`enrollment.RefusedCertificateFingerprints`: unexpired certificates of revoked nodes, retired certificates and certificates whose rotation overlap ended; all terminal states) is now refused with 401 before any slot or database work, on all six node relay endpoints and the terminal relay (`TestRevokedNodeCertificateRefusedBeforeRelaySlots`, `TestNodeRevocationSnapshotRefreshSemantics`, native; `TestRefusedNodeCertificatesListsOnlyTerminalRefusals`, PostgreSQL). Remaining window, by design: the snapshot refreshes every 10 s (and immediately after `POST /v1/nodes/{id}/revoke` on the same process), fails open on a load error or a snapshot above 65,536 entries (keeping previous entries, which cannot become valid again), so a certificate revoked within the last refresh interval, or on another control-plane process, can still hold a slot for the 4 s validation bound per attempt. Reversible refusals (node state other than `Validating`) are deliberately not cached. Changed in the M7-03 request-limits slice: a valid certificate can now hold at most its node's share of each relay pool (default 50 %) and is charged to its node request bucket before any slot.
15. ~~**Preview bootstrap tickets** were not added to the cross-project ticket suite.~~ Closed in the M7-03 principal-limits slice (source and local tests): preview bootstrap tickets are part of all three cross-project/kind/revocation tests; no defect found.
16. **Android raw access** (changed): the gate now also runs at ticket issuance, attach and every live terminal/preview operation, so pre-gate sessions cannot reattach (source and local tests). Still open: ADB loopback confinement and the gate have no managed-node evidence (B10).
17. **Metrics listeners are unauthenticated**: safe only while bound to loopback; `allow_non_loopback` relies on a protected scrape network. Authenticated or TLS scraping is not implemented (B11).

## 6. Findings from the authorization matrix (this change)

`internal/httpapi/authz_matrix_test.go` (guard, native) and
`internal/httpapi/authz_matrix_integration_test.go` (real PostgreSQL) cover 116
browser routes (5 public, 4 session, 87 project, 20 platform-admin) and 136 node
route literals; one run issues about 3,000 requests.

- **No authorization bypass was found.** Every refusal phase left all tables byte-identical (whole-schema digest).
- **F1 (low, robustness):** 51 actor/route pairs where an actor uses its *own* project with a machine or resource id from another project (or an unknown id) answer `503 temporarily_unavailable` instead of `403`. The same occurs for an owner reading an unknown checkpoint or resume-disposal id. Answers are identical for real and random ids (no existence oracle), but 503 signals a retryable server fault, can mask real outages and invites retry loops. Recommended fix: map `sql.ErrNoRows` to `ErrUnauthorized` in the affected store paths (start, suspend/resume, checkpoint and cold-recovery family, transition family, snapshot/publication restore/cancel, `GetCheckpoint`, `GetCheckpointResumeDisposal`).
- **F2 (info):** many store methods validate input syntax before checking membership, so a non-member learns whether a body is well formed. Answers do not depend on role or existence.
- **F3 (info):** browser attach routes answer `403 *_denied` for an invalid session (not 401); intended collapse of authentication and resource failures.
- **F4 (design):** 20 checkpoint recovery/transition routes require platform admin **and** write membership; a project owner who is not a platform admin cannot use them.
- **F5 (DoS, fixed in the M7-03 principal-limits slice):** the login/redeem token bucket was process-global. It is now keyed per client address and per account under a global ceiling, with node redeem separated (B1 throttling row).
- **F6 (DoS, fixed in the M7-03 adversarial slice):** `GET /v1/projects/{project}/operations/{op}/events` acquired one of the 32 global stream slots before authenticating the cookie. Forged-cookie requests could hold every slot while their authentication query ran and legitimate subscribers received `429 too_many_streams`. The handler now authorizes the first read before taking a slot; regression test in §7.
- **F7 (DoS, found and fixed in the M7-03 principal-limits slice):** the preview gateway took one of its 32 global slots before reading the preview cookie or bootstrap ticket, so requests with forged preview cookies held slots for the duration of their database lookup and could refuse legitimate preview traffic (`503 preview busy`). The slot is now taken after `AttachPreview` authenticated the preview session, keyed by the stored route's user and project; refusals are typed 429s and release the just-created attachment.

- **F8 (DoS, found and fixed in the M7-03 request-limits slice):** one node certificate could hold every slot of a node relay control or data pool (desktop, file stream, preview: 16–64 slots), and those refusals were untyped (`429 {"error":code}` without scope or `Retry-After`, unlike browser pools). Pools now cap one node at `node_relay_percent` (default 50 %) and refuse with `{"error":code,"scope":"node"|"global"}` and `Retry-After`. The file-stream relay still answers with the `desktop_*_capacity` codes it always used, kept for node-agent compatibility.

## 7. Adversarial coverage added for M7-03 (source and local tests only)

| Threat | Test | Platform / how to run |
|---|---|---|
| Ticket replay across projects, kinds, revocation and membership loss | `TestTicketCrossProjectScopeNeverConsumes`, `TestTicketKindsAreDomainSeparated`, `TestTicketRefusedAfterRevocationAndMembershipLoss` (`internal/machines`) | `-tags integration`, disposable PostgreSQL |
| Unauthenticated SSE slot occupancy (F6, fixed) | `TestOperationSSEUnauthenticatedRequestsNeverHoldStreamSlots` (`internal/httpapi`) | `-tags integration`, disposable PostgreSQL |
| Unbounded request bodies | `TestEveryRequestBodyReadIsBounded` (native); `TestOversizedBodiesNeverReadPastBound` (`-tags integration`) | any platform / PostgreSQL |
| Guest file name traversal | `TestValidNameRejectsTraversalAndAmbiguousNames`, `FuzzValidNameIsOneDirectChild` (`internal/guestfile`) | any platform |
| Guest file symlink/hardlink/special-file attacks | `internal/guestfilestream/engine_adversarial_linux_test.go` | Linux (ran as root in a disposable container) |
| Hostile-guest IPv4/IPv6 rules, anti-spoofing, metadata/host denial, inter-tenant isolation | `internal/hostruntime/network_policy_adversarial_test.go` (smoke + 32 pool slots, fail-closed interpreter, per-layer checks) | any platform |
| Kernel enforcement of the generated pool policy | `TestPoolPolicyKernelHostileGuest` (`internal/hostruntime`) | Linux, root, `nft`/`ip`, `AGENTS_CLOUD_NFT_KERNEL_TEST=1`; re-executes in private mount+network namespaces; run only in a disposable privileged container |

### Added by the M7-03 principal-limits slice (source and local tests only)

| Threat | Test | Platform / how to run |
|---|---|---|
| One user/project occupying a stream pool; typed refusal and release | `TestPoolRefusesEachBoundWithTypedScopeAndReleases`, `TestPoolConcurrentAcquireNeverExceedsBounds` (`internal/streamlimit`); `TestOperationStreamLimitsAndRelease` (`internal/httpapi`); `TestGatewayPerPrincipalSharesRefuseTyped` (`internal/previewgateway`); `TestStreamSharesDefaultAndValidated` (`internal/config`) | any platform |
| SSE per-user and per-project shares end to end | `TestOperationSSEPerUserAndProjectShares` (`internal/httpapi`) | `-tags integration`, disposable PostgreSQL |
| Preview gateway slots held by unauthenticated requests (F7, fixed) | `TestGatewayUnauthenticatedRequestsNeverHoldSlots` (`internal/previewgateway`) | any platform |
| Login lockout by one address or one account; account enumeration through throttling | `TestLoginThrottle*`, `TestClientKeyGroupsIPv6Subscribers` (`internal/httpapi`, native); `TestLoginThrottleKeyedWithoutAccountEnumeration` (`-tags integration`) | any platform / PostgreSQL |
| Preview bootstrap ticket replay across projects, kinds, revocation and membership loss | `TestTicketCrossProjectScopeNeverConsumes`, `TestTicketKindsAreDomainSeparated`, `TestTicketRefusedAfterRevocationAndMembershipLoss` (`internal/machines`, new `preview` kind) | `-tags integration`, disposable PostgreSQL |
| Pre-gate Android terminal/preview sessions reattaching | `TestAndroidGateRefusesPreexistingRawSessionsAtIssuanceAndAttach` (`internal/machines`) | `-tags integration`, disposable PostgreSQL |
| Revoked but unexpired node certificate taking relay slots | `TestRevokedNodeCertificateRefusedBeforeRelaySlots`, `TestNodeRevocationSnapshotRefreshSemantics` (`internal/httpapi`); `TestRefusedNodeCertificatesListsOnlyTerminalRefusals` (`internal/machines`, `-tags integration`) | any platform / PostgreSQL |

### Added by the M7-03 request-limits slice (source and local tests only)

| Threat | Test | Platform / how to run |
|---|---|---|
| Keyed buckets refunding a drained key through eviction; unbounded memory | `TestKeyedEvictionNeverRefundsDrainedKey`, `TestKeyedOwnBucketsMatchUnboundedReference`, `TestKeyedStaysBoundedUnderKeyFlood` (`internal/ratelimit`) | any platform |
| Per-address/per-user/global request floods; database access before the limit check; recognized sessions under an anonymous flood | `TestBrowserLimitsRefuseTypedBeforeDatabase`, `TestRecognizedSessionsSurviveAnonymousFlood`, `TestAdmitPrincipalChargesAnonymousOnceAndLearns` (`internal/httpapi`) | any platform |
| Spoofed forwarding headers; reverse-proxy client resolution | `TestForwardingDefaultIsDirectPeerAndRefusesHeaders`, `TestForwardingTrustedProxyUsesRightmostUntrustedHop`, `TestLoginThrottleKeysForwardedClient` (`internal/httpapi`); `TestTrustedProxiesAreExplicitCanonicalPrefixes` (`internal/config`) | any platform |
| Node request floods and one node occupying relay pools; node/browser route misclassification | `TestNodeRoutesLimitedPerNodeIdentity`, `TestNodeRelaySharesRefuseTypedAndRelease`, `TestNodeRelayRefusalThroughHandlerIsTyped`, `TestRequestLimitClassificationMatchesAuthzMatrix` (`internal/httpapi`) | any platform |
| Distributed exhaustion of the global login ceiling | `TestLoginReserveAdmitsRecognizedPairsOnly` (`internal/httpapi`) | any platform |
| Fairness and bounded memory under a distributed attacker set on login, API and stream routes | `TestRequestLimitsLoadFairnessAndBoundedMemory`, `TestLogoutForgetsSessionHint` (`internal/httpapi`) | `-tags integration`, disposable PostgreSQL ([results](../reports/m7-03-request-limits-2026-11-18.md)) |
| Configuration of limits | `TestRequestLimitsDefaultOverrideAndValidate` (`internal/config`) | any platform |

Existing integration suites run with a test-only override (`request_limits_hook_integration_test.go`) that raises every limit and sets the node relay share to 100 %, because they drive thousands of requests from one loopback address and one node certificate; request-limit tests install explicit limiters.

Related source/local-test evidence from other slices (not added by M7-03, not re-run here): Android ADB loopback confinement and raw-access refusal (B10, PR #324); metrics listener loopback validation (B11, PR #322).

Pre-existing coverage that already addressed M7-03 items (not repeated here): WebSocket frame limits for desktop/preview relays (`TestBinaryStreamRejectsTextAndOversizedMessages`), terminal/desktop/file/preview single-use and revocation tests, the authorization matrix (§6).

These tests verify source behavior and container-kernel rule enforcement. They are not lab-host or production evidence, and they do not close M7-03.

## 8. Review checklist for the human reviewer

- Confirm the actor list and trust assumptions (especially "platform admin is trusted but scoped by membership").
- Decide whether F1 should be fixed before beta and whether 503 is acceptable anywhere for authorization-adjacent lookups.
- Prioritise §5 items 1–6 as M7-03 exit criteria; items 1, 3 and 4 need lab hosts and are outside this source-only slice.
- Verify that the matrix guard is kept in CI-equivalent local validation for every dispatcher change.
- Confirm the default stream shares (25 % per user, 50 % per project) and login bucket sizes for the expected tenant mix; desktop and file-stream pools allow only 2 concurrent streams per user by default.
- Confirm the request-limit defaults (`docs/operator/request-limits.md`), in particular the 50 % node relay share for single-node installations, and the decision to refuse forwarding headers from untrusted peers instead of ignoring them.
