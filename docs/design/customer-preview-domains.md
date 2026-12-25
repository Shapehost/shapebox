# Customer-owned preview domains

**One reviewed assignment is opt-in on Unix.** A self-hosted operator can keep the
existing product UI at its current origin. A customer supplies a subdomain
of a dedicated site for that project's previews. The operator runs the
gateway. The guest application still runs on the customer's machine.
Serving its responses through the gateway gives its scripts a browser
origin, so site isolation matters even for a short test.

## Current limits

The shared [configuration](../../internal/config/preview.go) supports one preview
base for the installation. For a single-customer trial, restrict that
installation to the test customer. An existing product origin such as
`https://example.com` and a base such as `https://preview.example.net`
can satisfy the [origin policy](../../internal/previeworigin/policy.go).
The [route API](../../internal/httpapi/preview.go) accepts a request key
and guest port. Shapebox derives one 32-character hexadecimal label from
the project, machine and key. The operator needs DNS and TLS for
`*.preview.example.net`. An arbitrary DNS alias does not change the
stored host. A second customer cannot independently choose a second
base on this installation today.

The [HTTP handler](../../internal/httpapi/server.go) enforces an exact
host, disallows framing and adds one wildcard to the dashboard's form
destinations when previews are enabled. A successful origin diagnostic
does not qualify a product UI, a path mount or a delegated login.
Standalone operation with previews disabled must continue to work
without customer domains, an external account or a product adapter.

## Proposed binding and lifecycle

1. **Request.** An authorized project administrator requests one canonical
   HTTPS base. Record installation, project, binding ID, monotonically
   increasing generation, base, requesting actor and state. Reserve the
   base and its dedicated registrable site transactionally. Reject overlap
   with the product, dashboard, another project's site or an ancestor or
   descendant binding. A different port does not create another site.
   A private suffix listing can isolate route cookies but does not prove
   ownership or exclusive use of the registered domain.
2. **Prove control.** The operator issues a fresh expiring DNS TXT challenge
   scoped to the installation, project, exact base and generation. Verify
   the authoritative result, consume it once and record the time and
   evidence digest. A wildcard pointing at the gateway proves neither
   control nor project membership. Review the complete zone and any
   delegations for conflicting records and unrelated services. Confirm
   exclusive use with the domain owner. Keep verification and ACME
   challenges distinct. Do not collect customer registrar credentials.
3. **Activate.** The operator checks wildcard DNS against independently
   approved gateway addresses, verifies public resolution, CAA, certificate
   coverage and renewal, and completes the [domain checklist](../runbooks/preview-domain.md#operator-and-human-decisions).
   Give each binding separate certificate material. Publish an active
   generation only after every gateway can serve it. Record the deadline
   for fresh control evidence. A pending, stale or ambiguous binding cannot
   authorize traffic. Recheck after delegation, address or suffix changes.
4. **Create.** The shared handler calculates a host before calling
   `Wake`. The project path is still untrusted at that point. Authorize
   access before looking up a customer binding, and treat unknown and
   inaccessible projects alike. Resolve the binding before waking the
   machine. Recheck under the same transaction that creates the route.
   Bind the generation and exact derived host to the request
   digest, discovery and route. An exact replay returns the original
   result only while authorized. Reject reuse with a changed binding,
   host or port. Preserve [host uniqueness and tombstones](../../internal/machines/preview.go).
   Never fall back to another customer's base or a shared default.
5. **Serve.** Select the certificate by the exact active route namespace
   and check SNI on full and resumed TLS connections. Preserve the
   [gateway's](../../internal/previewgateway/gateway.go) exact SNI and
   HTTP authority comparison, including HTTP/2 retries. Confirm the
   active generation, project, route, current principal and machine
   incarnation on ticket issue, redemption and attachment. Revalidate
   active streams during traffic and while idle under the
   [interactive transport contract](interactive-client-transport.md).
6. **Withdraw.** On revocation, expired proof, unexpected delegation,
   ownership loss or invalid TLS, stop admission and invalidate outstanding
   tickets and sessions. Close live HTTP and WebSocket traffic. Remove the
   binding from every gateway and verify retirement before releasing a
   target address. Coordinate removal of dangling DNS with the customer.
   Preserve retired host claims across retention, backup and restore.
   Re-enrollment requires a fresh proof and generation. Never transfer
   historical routes, cookies or tickets to the new binding.

Audit the actor, project, generation, decision, reason and time for each
transition. Exclude ticket values, cookies, private keys, DNS credentials
and guest content. A verification outage cannot extend a proof deadline.

## Existing product UI

Use the existing application origin and an explicit, reviewed
[server-client grant](server-client-trust.md). A domain claim grants no
machine access. The product authenticates its own user and maps that
person to the correct project. Shapebox retains the final authorization
decision. Keep delegated preview access disabled until the separate
[X08 transport review](../plans/completion/integrations.md#x08) covers
the selected flow. Never forward a dashboard cookie or server credential
to a guest.

For a proposed direct browser handoff, serve an authenticated, non-cacheable
launch page at the product origin with a form destination restricted to
the one returned HTTPS origin. Check it against the route and generation.
Require a separate preview grant and a browser-only ticket audience.
Reject both operation-read grants and server relay tickets here.
Use a one-use, short-lived ticket and POST to `/_agents/bootstrap` with
the exact approved Origin. Keep tickets out of URLs and logs. Preserve
host-only cookies and the existing response filters. Do not broaden the
global dashboard policy to every customer domain. This handoff needs
explicit authorization and tests separate from the existing dashboard
bootstrap and any future server relay.

## Acceptance matrix

| Exercise | Required result and evidence |
|---|---|
| Standalone install, upgrade and rollback with the feature off | No customer DNS dependency or additional listener. Existing CLI and browser tests pass with previews disabled and with the original single base. |
| Two independent customers and two projects | Each route uses its own verified site. Race duplicate claims and concurrent rebinds. Only one generation wins. Missing or foreign bindings cause no guest wake, route creation or discovery. |
| Change proof, DNS or certificate during activation | Reject stale, reused and wrong-project proofs, shared sites, conflicting records, missing addresses and certificates covering another site. Record authoritative and public answers, verification deadlines and gateway decisions. |
| Product UI and standalone dashboard | Exercise each supported mode independently. Deny a foreign Origin, mismatched form destination, stale generation and replay. Capture redacted browser results showing no cross-site credential transfer. |
| Live gateway | Test both tenants with real wildcard TLS, renewal, resumed TLS, HTTP/2 coalescing, redirects, cookies and WebSockets. A mismatched authority returns 421 before relay. Verify browser suffix behavior independently of Go. |
| Revoke while active and idle | Record last accepted traffic, closure, released slots and refusal of old tickets, sessions and hosts on every replica. Repeat during a database outage and after restart. |
| Retire, prune and restore | Demonstrate that host tombstones survive pruning. Fence restored state until reconciled with current revocations, ownership and generation. An older backup must not resurrect access. |
| Mixed versions and downgrade | Keep activation off until all readers enforce bindings. Withdraw customer routes, drain traffic and reconcile every replica before downgrade. Block downgrade if the older service could serve retired routes or lose host reservations. |

Supply versioned evidence for [L17](../plans/completion/delegation.md#l17)
and independent [X13 compatibility review](../plans/completion/integrations.md#x13).
An offline policy test covers selection only. Public qualification still
requires an approved endpoint, exposure window and installed browser run.

## Offline control comparison on 16 December

The [private comparison](../../internal/previeworigin/customer_control.go)
at `cfc21c30a` issues a random challenge for the installation, project,
binding, generation, exact base origin and validity window. The TXT owner
is `_shapebox-preview` under that base. A caller supplies the current
binding, time and a direct authoritative observation. A matching answer
must contain exactly one value and fall within the window. Copies of the
same challenge share one successful verification in memory.

The origin package passed three race-enabled runs, including simultaneous
attempts, expiry, a changed port, changed project and an earlier TXT value.
No DNS request or record change occurred. Authoritative collection, trusted
time, durable consumption across restarts and replicas, and live binding
revocation remain open. The receipt cannot activate a domain.

## Offline certificate name comparison

The [name check](../../internal/previeworigin/customer_certificate.go)
requires one parsed leaf certificate for every reviewed project and
rejects an empty set or extra projects. Each leaf must list the exact
lowercase wildcard for its project's base hostname, without a port.
It must also cover a probe host directly under that base. A certificate
listing only the probe cannot cover all generated route names.

The only other permitted DNS names are the base itself and names matching
the project's route format. The comparison rejects IP addresses, names
on the dashboard site and names outside the reviewed namespace, including
another customer's wildcard. Matching the route format does not establish
that a route exists.

This check cannot activate a binding. The operator still needs evidence
of separate keys, key pair matching, certificate validity and public trust,
renewal and the certificate each gateway actually serves.

The [offline set comparison](../../internal/previeworigin/customer_certificate_set.go)
parses DER leaves for the dashboard and every project at one explicit time.
It verifies the dashboard hostname and rejects dashboard names that
cover a customer registration or any name beneath it. This includes
siblings under a private suffix. It applies the customer name rules and
rejects a repeated public key even across certificates with different
serial numbers. The dashboard certificate may name unrelated hosts.
It cannot name a customer registration, a name beneath it or a parent
wildcard that covers the registration. This comparison includes siblings
under private suffixes. The review time must be at or after each certificate's
`NotBefore` and strictly before its `NotAfter`. Repeat the comparison
on renewal. A passing snapshot cannot establish validity throughout
an exposure window, chain trust, revocation status or key possession.

## PostgreSQL proof consumption on 16 December

The [integration fixture](../../internal/previeworigin/customer_control_store_integration_test.go)
seeds one pending row per installation and project in a disposable schema.
The [test consumer](../../internal/previeworigin/customer_control_pg_integration_test.go)
locks that row for the exact binding, generation and origin. It checks the
database clock after the wait and again at update. A digest covers the
scope, issuance time, deadline and TXT value. Changing the generation in
both the row and the caller without issuing a new challenge fails.

Two independent sessions waited on the same row. Only one returned a
receipt after commit. A fresh connection refused replay and read back
the original evidence digest and times. A separate wait past the deadline
left the challenge pending. The deadline check covers the update. It does
not guarantee delivery of a receipt before expiry.

This schema and consumer exist only in the integration tests. The
in-memory verifier supplies a comparison result independently. A live
deployment must use a single authority. Production issuance, authorized
binding changes, DNS observation, database recovery and revocation across
gateways remain open. No route can use the fixture to activate a domain.

## Pending reservations on 16 December

The [internal store](../../internal/machines/preview_customer_reservation.go)
uses schema 106 for new reservations. No public handler calls it.
The installation fingerprint, product origin and optional operator preview
base must come from trusted configuration. The project owner or administrator
needs a live session. An operator who can open an existing route cannot
reserve a registration.

Keep this operation internal. It creates a permanent claim before TXT
proof. For a bounded pilot, the store requires an independent static
operator assignment. Under the project and registration locks it checks
the installation fingerprint, dashboard and optional shared origins,
project, dedicated registration, exact customer origin including port,
next generation, review revision and expiry. A caller that copies project request fields
into the assignment defeats this protection. Open self-service would
need ownership proof before the exclusive claim.

The [registration comparison](../../internal/previeworigin/customer_registration.go)
uses the label above the ICANN suffix, even when private suffix rules
give two children different browser sites. It rejects an unknown suffix,
the registration itself as a customer base, and collisions with the
dashboard or operator preview registration. In a transaction the store
serializes changes per project and potential overlaps per top-level
domain. It rejects a changed installation, stale generation and a retained
ancestor or descendant, ignoring ports. Historical registration boundaries
that overlap a new key require reconciliation. A sibling under a site's
existing project can receive a new generation.

The site claim, generation and audit event commit together. The final
audit update checks both the session and assignment deadlines. Superseded names stay in the
history. A reservation alone cannot authorize a guest wake, route, DNS
edit or TLS change. The [original proof fixture](#postgresql-proof-consumption-on-16-december)
still uses an isolated schema. The internal implementation below now
uses the current reservation.

## Reservation proof transactions on 16 December

The [control plane store](../../internal/machines/preview_customer_proof.go)
uses the same project lock as a rebind. It checks an active platform
administrator and session on both issuance and verification, reads the
latest reservation and recomputes the registration from the configured
origins. A different installation, stale generation or changed registration
cannot use the old proof. The store matches the supplied assignment to
the locked reservation. Issuance refuses a challenge that would outlast
the assignment. The caller supplies the challenge lifetime and
must obtain an independent authoritative observation outside the transaction.

Each binding has at most one challenge and one receipt. Issuance returns the
TXT value only after the commitment and audit event commit. Loss of that
response or expiry requires a new generation. A receipt must reference
the exact opening and closing times on the challenge. The observation
must be at or after issuance and no later than verification. Verification
must precede expiry. The last database clock check at the audit update
requires the session, assignment and challenge to remain valid. It cannot
guarantee delivery before expiry.

The transaction accepts a supplied observation. The direct reader below
remains internal. The reader uses the same assignment value before and
after the lookup and limits the wait to the remaining authorization time.
The local review check below detects replacement during that call.

[Schema 106](../operator/upgrade.md#customer-preview-assignments-0106)
stores a SHA-256 commitment with the reservation. It includes the random
binding ID, all assignment fields, the nonzero 32-byte revision of the
operator review and the exact expiry instant. The store compares the
commitment under the project lock before issuing a challenge, starting
a lookup or accepting a receipt. A different configuration revision or
a one-nanosecond deadline change requires a new generation. Legacy
claims without a commitment still reserve their names.

This check cannot establish that the caller has supplied the current
revision. A stale caller could still present the original assignment.
Before exposure, connect the store and each gateway to the operator's
current decision. Keep restored installations fenced pending independent
reconciliation and a new generation.

## Withdrawing proof authority

The [internal store](../../internal/machines/preview_customer_withdraw.go)
accepts a withdrawal from an active platform administrator with a live
session for the exact installation, project, binding and current generation.
It needs no DNS answer or unexpired assignment. The withdrawal and
[audit event](../operator/audit.md) commit together under the same project
lock used by reservations and proof checks. A duplicate or stale request
returns a conflict.

A committed withdrawal prevents issuance, lookup authorization and
verification. A lookup already authorized can finish. If withdrawal
commits before verification takes the project lock, the answer cannot
produce a receipt. If verification wins, its receipt remains in history
alongside the withdrawal. Neither outcome releases the registration.
A new generation needs a fresh assignment and proof.

The [legacy claim test](../../internal/machines/preview_customer_legacy_integration_test.go)
withdraws a reservation with no assignment commitment. The owner of
both projects cannot move the name to the other project. The original
project can reserve its next generation and receive a new challenge.
The previous challenge, unassigned reservation and withdrawal stay in
history. Neither generation has a verified receipt at that point.

There is no public handler or activation path. Detecting operator changes,
submitting withdrawals, invalidating tickets and closing live streams on
all gateways remain separate requirements.

## Direct TXT observation on 16 December

The [reader](../../internal/previeworigin/customer_txt.go) asks each
operator-selected server for the same TXT owner over TCP port 53.
It accepts one to eight distinct public addresses and gives the entire
lookup five seconds at most. Each response must fit in 4096 bytes,
match the question and request ID, set the authoritative answer flag
and contain one direct TXT record. The reader joins the strings in that
record and requires the same value from every server. It refuses aliases,
truncation, redirects, extra records and trailing bytes. Even ordinary
authority or glue records cause refusal. Confirm the provider's response
format before using this path.

The [store](../../internal/machines/preview_customer_observe.go) takes a
reviewed installation, project, binding, origin and address set. It checks
the administrator session, current reservation and pending challenge
before the lookup. It releases the database locks, checks the remaining
time with the database clock and contacts only the configured addresses.
It timestamps the complete response, then repeats the authorization and
generation checks in the transaction that consumes the proof. A failed
lookup returns no TXT data or server diagnostics.

The caller must independently verify the complete authority set and its
continued approval. The authoritative answer flag does not authenticate
delegation or validate DNSSEC. The tests used in-memory connections and
an injected reader. Live provider responses, independent delegation
review, coordination across gateway replicas, public wildcard TLS
and gateway activation still require separate evidence.

### Local operator review during DNS observation

A single operator-managed source publishes the binding, assignment and
a copy of the authoritative address list together. Each publication
has a new identity, even after withdrawal and reinstallation with the
same values. The reader checks that identity before preflight, before
the lookup and after it. The resolver receives its own address copy
and holds neither a review lock nor a database lock.

After inserting the proof, the verifier checks the original publication
again and holds a shared lock through the audit and commit. Withdrawal
that wins before this check rolls the transaction back. If verification
wins, local replacement waits for the transaction to finish. The
verification transaction uses a five-second context. Database expiry
checks still apply, and an in-flight commit can take longer to return.
This ordering applies only to callers sharing one review source.
It does not distribute operator decisions or activate routes.

## Certificate coverage for a planned window

The [offline check](../../internal/previeworigin/customer_certificate_window.go)
takes leaf-first DER chains for the existing dashboard and every customer,
plus a dedicated trust pool built from reviewed anchors. For each host,
one server-authentication path must cover the whole planned interval,
including the root. The root may be omitted from the supplied chain.
Unrelated certificates, reordered issuers and two paths that each cover
only part of the window fail the check.

For TLS 1.3, a leaf with a Key Usage extension must permit digital
signatures. The server authentication extended usage alone cannot
establish this. Dashboard DNS names must stay outside every customer
registration, including sites separated by a private suffix.

The customer wildcard and separate public key checks still apply.
A snapshot cannot prove key possession, revocation status, renewal or
which chain a live gateway serves.

## Customer TLS handshakes

The [internal TLS selector](../../internal/previeworigin/customer_tls.go)
loads a complete reviewed set of certificate and key pairs. It requires a
matching private key for each project and checks every chain against the
reviewed time window and trust anchors. Renewal publishes the entire set
in one operation. An invalid pair leaves the previous set in place. A
slower concurrent reviewer cannot overwrite a newer publication.

The listener requires TLS 1.3, disables session tickets and has no default
certificate. It uses the exact server name to choose a project certificate.
The name must have a single generated route label under the configured
base. The selector checks the project, exact origin and generation through
a supplied callback at selection, certificate retrieval and server
verification. It checks the time and snapshot revision again after the
callback. A handshake rejected late may already have sent its certificate.

The [fixture](../../internal/previeworigin/customer_tls_test.go) uses an
in-memory authority callback. The selector is separate from the installed
single-base listener. Before enabling it, bind the callback to the current
installation, reservation, proof, operator decision and withdrawal records.
A valid server name alone cannot authorize a request. Enforce HTTP authority
and project checks on every request and close existing connections when a
binding is withdrawn. Live HTTP/2 behavior, browser trust and rotation across
gateways still need evidence.

## Checking restored preview history

At `292788c32`, the [internal comparison](../../internal/machines/preview_customer_current.go)
requires a fresh operator response between two database checks. It releases
the project lock and connection before requesting a signature. A withdrawal
committed during the callback prevents acceptance at the second check.
Use a bounded callback that honors cancellation. A late reply fails even
when its signature verifies.

The [operator](../../internal/machines/preview_customer_approval.go)
receives a random challenge. It must obtain the reviewed binding, proof
receipt and highest invalidated generation from independent storage.
The [signed response](../../internal/machines/preview_customer_authority.go)
covers the challenge, installation, project, assignment commitment,
binding ID, receipt digest, generation and highest invalidated generation.
The signer refuses an invalidated generation and checks that the original
operator publication remains current after signing. The verifier checks
a separately pinned public key and rejects a response that lowers its
own independently retained minimum.

Before a restore, fence customer traffic on all replicas. For each
installation and project, independently account for every reservation
and withdrawal through the last generation that might have been served.
Invalidate all generations through that point. Keep previews off when
that point is unknown or the restored history has gaps. Reconcile retained
claims and withdrawals, then require a new assignment, a higher generation
and a new proof. A successful comparison alone cannot lift the fence.

The [restore test](../../internal/machines/preview_customer_authority_integration_test.go)
seeded two migrated PostgreSQL schemas with the same original proof.
After a withdrawal in one schema, the stale copy still matched the old
receipt. The independent generation check refused it. Replaying the
withdrawal and creating a new generation and proof allowed a fresh
comparison. This models divergence after backup. It does not exercise
a physical restore, independent durable signer storage, key distribution
or coordinated recovery of deployed gateways.

### Fenced logical restore on 24 December

`TestCustomerApprovalArchiveRestore` ran the same comparison across two
independent PostgreSQL 16.16 clusters. The operator approved the original
proof before backup. The source then withdrew the binding. The fixture
kept the invalidated generation outside the archive and restored the
backup into a fresh database with fencing enabled.

The restore revoked the copied administrator session. That session could
no longer withdraw the binding, even though the restored proof still
matched and had time left. A local generation check refused the proof
before contacting the operator. With that local check set back to its
earlier value, the operator independently refused a fresh challenge for
the withdrawn generation.

A fresh administrator session replayed the withdrawal. A new binding,
higher generation and new TXT proof allowed a fresh signed comparison.
A valid signature accompanied by a delivery error still failed. The
fixture used simulated DNS and kept the operator state in memory.
Deployed signer durability, public routing and physical recovery remain
outside this test.

The [route restore test](../../internal/machines/preview_customer_route_restore_integration_test.go)
issued and replayed a pending route on schema 108. It backed up the
database before and after withdrawal and restored each archive with
session fencing. Both copies retained the same route and unexpired proof.
Only the earlier database still matched the proof. In that copy an
independent generation floor blocked replay. In the later copy the
withdrawal record blocked replay with the local floor unset.

Both copies rejected the original operator session. With a fresh
session, both returned a conflict without contacting the signer or
changing the route. This exercises route issuance and replay only.
It grants no authority to resume traffic after recovery.

The [access restore test](../../internal/machines/preview_customer_route_restore_integration_test.go)
completed discovery, exchanged one ticket for a browser session and
left a second ticket unused. The fenced restore revoked the dashboard
and browser sessions. The unused ticket remained unspent and within
its 30-second lifetime. The binding proof still matched.

Neither the original login nor a new login for the same operator could
read, revoke or issue a ticket on the copied route. The full route row
remained unchanged after each management refusal. Neither ticket could
open a session.
The copied browser token could not attach. All attempts returned empty
results before operator lookup or capacity admission. These are store
calls with synthetic discovery data. Browser and gateway recovery still
need deployed evidence.

## Checking proof history during a handshake

The [integration fixture](../../internal/previeworigin/customer_tls_contract_integration.go)
connects a private test CA and an in-memory TLS client to the
[proof check](../../internal/machines/preview_customer_current.go).
Each database comparison takes a shared project lock without waiting for a writer.
It then reads the latest generation under a fresh statement snapshot.
The installation, project, registration, origin, assignment commitment,
binding ID and pinned receipt must match. A withdrawal disqualifies the
binding even though the receipt remains in history.

The check limits the entire exchange to two seconds and refuses a clock
reading before verification. In this rehearsal the original challenge
expiry also bounds proof use. The final database round trip counts
against the remaining lifetime. This conservative limit does not set
the production revalidation interval.

A successful check covers that instant only. The test supplies trusted
assignment data and a simulated DNS answer. It does not configure a
production listener, consult a live operator authority, admit a route or
terminate an existing stream.

## Checking each request on an open connection

The internal [connection check](../../internal/previeworigin/customer_request.go)
pins the gateway publication before the TLS handshake. The caller owns
the socket and must close it on refusal. For each request, the caller
supplies the exact HTTP authority and a separately authorized project,
machine, route key and generation. The generated hostname must match
both the TLS server name and the authority with the configured port.
The check rejects a change of publication even if it happens during
the handshake or the current binding check. Clients then need a new
connection.

The fixture uses real TLS over in-memory connections and calls the check
directly. The installed gateway still needs to supply the route record,
enforce session authorization and drain withdrawn streams. This check
alone cannot interrupt a request already in progress.

## Monitoring a dedicated connection while idle

The internal [monitor](../../internal/previeworigin/customer_idle.go)
takes one dedicated TLS connection, the admitted route and an independent
attachment check. The caller supplies the earliest proof, session or
attachment deadline. The monitor caps that lifetime at the certificate
review window and respects parent cancellation. Renewal cannot extend this
connection. Every half second it checks the attachment and the route.
A separate timer cancels the attachment and closes the underlying transport
if a check takes half a second. Closing the transport avoids waiting for
a TLS close alert while a write is blocked. The monitor still needs bounded
callbacks to finish joining.

The [traffic check](../../internal/previeworigin/customer_idle.go) passes
one context to attachment authorization and the database proof lookup.
Its deadline is the earlier of the connection deadline and 500 ms after
the check starts. Cancelling the parent interrupts either lookup. Even
a positive answer after cancellation fails the check. Finishing a successful
check releases its timer and leaves the attachment alive. Publication,
handshake and subsequent HTTP requests each supply their own context.
A request never reuses the completed handshake context.

The internal [batch helpers](../../internal/previeworigin/customer_batch.go)
read up to 32 KiB of guest output or admitted client input. Before writing
to TLS or the guest, they check both attachment authorization and the
current binding within a shared 500 ms budget. Refusal clears the pending
bytes, cancels the attachment and closes the transport. The caller must
handle HTTP framing and admission, keep the idle monitor running and
arrange for cancellation to interrupt blocked guest reads and writes.

The [dedicated stream](../../internal/previeworigin/customer_duplex.go)
runs both directions on one connection after a successful initial check.
The idle monitor stays active during reads and writes. If either direction
ends, the stream cancels the attachment before closing either transport
and waits for both workers to finish. The guest connection must support
concurrent use and interrupt blocked I/O on close. The stream accepts
only an already admitted connection dedicated to one route. HTTP framing,
WebSocket negotiation and relay acknowledgement remain with the gateway.

The installed gateway must provide the deadline, recheck before each
traffic batch, discard pending bytes on refusal and release only the
matching attachment after the node acknowledges closure. The dedicated
connection fixture does not establish HTTP/2 multiplexing behavior or
gateway coordination.

## Independent withdrawal during a stream

The [PostgreSQL stream test](../../internal/machines/preview_customer_stream_integration_test.go)
creates a customer-bound route, completes discovery, consumes a customer
ticket and attaches the resulting browser session. It derives the TLS
hostname from the project, machine and request key. The earliest
assignment, proof, session or attachment expiry bounds the stream.

After a request and response, one case revokes the route while the
customer proof stays valid. The other withdraws the reservation and
checks that the proof fails independently. Both require the attachment
check to refuse within its deadline, cancellation of the attachment
and EOF at both ends. The fixture then releases the exact
attachment and checks that no live row remains.

The fixture supplies DNS evidence, operator signatures, a test CA and
a guest pipe. PostgreSQL holds the route binding. The fixture supplies
the operator assignment and expected generation. Production still
needs gateway integration, node closure acknowledgement and
a browser test on an installed deployment.

## Durable route identity

[Schema 108](../operator/upgrade.md#customer-preview-route-bindings-0108)
ties a route to one immutable reservation in its own project. Resolve
the installation and generation through that reservation ID. A later
claim for the same origin cannot inherit the route. An unbound route
must stay unbound. Retention still reserves the hostname after pruning.

The shared preview path refuses a bound route even when its request
digest matches a shared replay. It also refuses live reads and ticket
issuance. The original owner can still revoke the route after withdrawal.
The [isolation test](../../internal/machines/preview_customer_route_integration_test.go)
seeds a ready route directly in SQL.

## Issuing a pending customer route

The [internal issuer](../../internal/machines/preview_customer_issue.go)
checks the user, session, project and machine before consulting the proof.
It releases its database connection before requesting a fresh operator
signature. It derives the host from the reviewed origin, project, machine
and request key. It never accepts a caller-selected hostname.

The write transaction repeats access checks and takes the project lock.
It reads the exact receipt, latest generation and withdrawal status again.
The route and discovery deadlines cannot exceed the proof deadline.
The request digest covers the machine, port, host, assignment commitment
and receipt. The discovery challenge binds that digest to the random
route ID. The shared request digest remains unchanged.

[Replay checks](../../internal/machines/preview_customer_issue_integration_test.go)
require fresh approval, the same binding and digest, a live route, current
runtime and matching discovery challenge. A [withdrawal during approval](../../internal/machines/preview_customer_issue_race_integration_test.go)
prevents insertion even when the operator returns a valid signature.

Before commit, the issuer compares the database clock with the earliest
session, route and proof deadline. Pending routes must also have time
left for discovery. If that time runs out during commit, the row can
persist but the caller receives a conflict, an empty route and no replay
flag. Retrying the same key cannot revive expired discovery. A ready
route can still replay while its other approvals remain valid.

## Customer discovery and node results

The [internal discovery path](../../internal/machines/preview_customer_discovery.go)
authenticates the route owner or reporting node before requesting a fresh
operator signature. It releases the database connection during that request.
The write transaction checks the original reservation, host, digest,
challenge and current runtime again. Completion also locks the enrolled
identity and compares the reported boot ID with the runtime observation.

The grant ends at the earliest of 30 seconds, session expiry, route expiry
and discovery expiry. Both writes check the database clock again before
commit. If the remaining time runs out during commit, the caller gets no
grant or result even though the row may have committed.

[Regression tests](../../internal/machines/preview_customer_discovery_race_integration_test.go)
cover withdrawal during approval and expiry inside each write. The
[discovery fixture](../../internal/machines/preview_customer_discovery_integration_test.go)
checks exact replay and isolation from shared routes.

## Customer browser bootstrap

The [ticket path](../../internal/machines/preview_customer_ticket.go)
requires a ready route and a fresh operator decision for both issuance
and redemption. Issuance authenticates the original principal. Redemption
checks the bootstrap token and exact host without a dashboard cookie.
Both release the database connection during approval and repeat their
checks under the route lock. Discovery may have finished long before
the browser opens. The route and dashboard session must still be live.

A ticket lasts at most 30 seconds and a browser session at most ten
minutes. Both end by the earlier route or principal deadline. The route
allows two outstanding tickets and 64 retained sessions. A failed
capacity check leaves the ticket available. The [concurrent exchange](../../internal/machines/preview_customer_ticket_parallel_integration_test.go)
obtains two valid approvals for one ticket and commits exactly one
session. [Withdrawal during approval](../../internal/machines/preview_customer_ticket_race_integration_test.go)
leaves the route, tickets and sessions unchanged.

## Customer attachment leases

The [internal store](../../internal/machines/preview_customer_attachment.go)
checks the exact host and browser session before asking for fresh operator
approval. Check, renewal and signing also require a live attachment for
that session and the stored runtime and target. The store repeats the
database checks after approval. It bounds the open audit transaction by
the lease and withholds grants that expire during commit.

[Withdrawal during approval](../../internal/machines/preview_customer_attachment_race_integration_test.go)
prevents admission, checking, renewal and signing. The original browser
can still release its exact attachment. The [grant checks](../../internal/machines/preview_customer_attachment_integration_test.go)
verify open and renewal signatures and reject an old lease after renewal.

## Customer authorization before wake

The [internal wake path](../../internal/machines/preview_customer_wake.go)
checks project membership and machine ownership before resolving the
customer assignment. It repeats those checks before asking for a signed
operator decision. Neither lookup holds a database connection. A missing
assignment refuses the request without trying a shared origin.

The wake transaction takes the idle lock and checks the binding under a
shared project lock. Only a running machine can reuse a live route for
the same request. A new request must pass the key and host retention
checks. An idle resume uses the earlier of session and proof expiry
for the final audit write. If the [audit write waits](../../internal/machines/preview_customer_wake_audit_integration_test.go)
past that limit, an earlier proof deadline returns a conflict. An
earlier or equal session deadline returns an authorization error.
Both refusals roll back the resume and its audit event.
A retry while resuming returns the existing
operation. Wake creates no route and grants no traffic.

[Admission tests](../../internal/machines/preview_customer_wake_integration_test.go)
cover access checks, replay and coalescing. The [withdrawal tests](../../internal/machines/preview_customer_wake_race_integration_test.go)
leave the checkpoint suspended after membership loss or withdrawal
during approval.

## One assignment from wake to creation

The internal start operation resolves the assignment once per request.
A machine still resuming returns only its wake status and checkpoint
information. A running machine proceeds to route creation with the same
assignment, reservation and receipt. The issuer requires a second fresh
signature even for replay. The returned origin comes from the same
policy that derived the route host.

The [start test](../../internal/machines/preview_customer_start_integration_test.go)
checks distinct challenges and withdraws the binding during the second
approval. The operation returns no result and inserts no new route.
The duplex fixture also starts through this path.

## Customer HTTP management and bootstrap

The [HTTP management handler](../../internal/httpapi/preview.go) can use
one [customer binding](../../internal/machines/preview_customer_management.go)
for creation, discovery, reads, ticket issuance and revocation. The
binding must use the handler's store and match its dashboard and preview
origins. The [gateway](../../internal/previewgateway/gateway.go) also
checks both origins, including ports. Neither path retries a failed
customer operation on the shared origin.

Before serving requests, `EnableCustomerPreviewRelay` checks the HTTPS
dashboard origin and the binding against the handler's store and both
origins. It copies the policy and permits the customer wildcard with
the configured port as a form destination on the existing dashboard.
A failed first setup leaves form submissions restricted to the dashboard.
A second setup cannot replace the original relay or its capacity pool,
including a switch between shared and customer routing.

When the relay stops, the dashboard drops the preview form destination
and the management and socket endpoints return 404. The handler checks
again after decoding a request body so a slow upload cannot start a
management operation after shutdown.

The [record loader](../../internal/machines/preview_customer_record.go)
checks one bounded version 1 record against a separately supplied SHA-256
digest. The caller supplies the installation, project, binding, generation,
customer origin, dashboard and shared origin independently. The loader
recomputes the registration and requires the exact JSON encoding, including
the receipt and assignment expiry. A fresh signed operator decision sits
between two database reads. A restored database alone cannot reinstate
a withdrawn generation. Later requests still require their own checks.

On 17 December only the integration fixture supplied these inputs.
The 22 December command rehearsal used a signed operator fixture. An operator needs a live
assignment source and independent approval service before enabling
customer routing. Multiple customer sites also need coordinated TLS
selection, dashboard form destinations and shared capacity limits.

The [HTTP test](../../internal/httpapi/preview_integration_test.go) uses
an authenticated dashboard session, PostgreSQL and a simulated relay
peer with an enrolled certificate. It checks creation, discovery,
replay and a fresh read. Two concurrent gateway requests redeem one
ticket. Exactly one receives the host-only browser cookie. After
withdrawal the handler refuses fresh work and the gateway refuses the
outstanding ticket. The owner can still release the attachment and
revoke the route. An unsent attachment can still be discarded on its
original host.

The test supplies DNS evidence, operator signatures and TLS metadata.
It does not establish public DNS, certificate trust, a browser form
submission or a live guest connection.

### Cancellation and cleanup

[Bootstrap](../../internal/previewgateway/bootstrap_cancel_test.go)
checks request and gateway cancellation before calling the store.
Gateway shutdown cancels outstanding redemption work. A late store
reply or cancellation while updating the limiter must leave no cookie
in the response. The gateway drops the new session hint if the final
check fails. Redemption may already have committed, so the caller
must obtain a new ticket if the first one was consumed.

After withdrawal the [attachment test](../../internal/machines/preview_customer_attachment_integration_test.go)
checks that another project or binding cannot release the first or discard the second
attachment. With approval lookup unavailable, the original binding can
discard an unsent open and release the other attachment. The released
row remains for accounting.

## Linux review before DNS verification

The [private verifier](../../internal/machines/preview_customer_dns_config_linux.go)
takes the approved scope, dashboard and shared origin, minimum withdrawal
generation and SHA-256 pin independently of the review file. The file
contains version 1, the assignment, binding ID, invalidated generation
and one to eight distinct authoritative IP addresses in compact Go JSON.
The operator must verify the delegation and complete address set. No
signing seed or customer-supplied resolver belongs in this file.

After reservation, the private Linux issuer loads the pinned review
before starting the challenge transaction. It checks the platform
administrator and locked binding, then rechecks the review after inserting
the challenge and before committing its audit event. Failure rolls back
the insert and returns no TXT value. A lost response after a successful
commit requires a new generation.

Issuance and verification each take a shared file lock through their
own audit transaction.
Writers must hold the exclusive lock when changing or withdrawing the
review. The reader rechecks the file identity and assignment expiry
during verification. Replacing the file during lookup invalidates that
observation even if its bytes are unchanged. Only a fresh review can
retry the outstanding challenge. The [database fixture](../../internal/machines/preview_customer_dns_config_integration_linux_test.go)
supplies a synthetic TXT answer. An authenticated provisioning entry
point, independent custody and a live delegation check remain open.

## Private assignment record handoff

The project owner reserves the customer origin. A separate platform
administrator issues the TXT challenge and verifies the observation.
The [verification transaction](../../internal/machines/preview_customer_proof.go)
must use the locked assignment, its binding ID and the verified proof digest
to prepare the canonical [assignment record](../../internal/machines/preview_customer_record.go).
Release the private bytes, their SHA-256 pin and the proof expiry only
after the proof and its audit event commit together. A failed commit
must return none of those outputs.

The [two-account fixture](../../internal/machines/preview_customer_http_integration.go)
must feed the returned record and pin directly to the private loader and
use the separate proof expiry for operator review. The
[TLS scenario](../../internal/httpapi/preview_customer_tls_integration_test.go)
checks that the owner cannot issue the challenge and follows the same
binding through administrator verification and withdrawal. The DNS
answer and operator are simulated. The fixture grants no public routing
authority.

On 25 December 2026, a disposable PostgreSQL 16 run with the Go race
detector passed `TestCustomerPreviewHandshake`, `TestCustomerPreviewFile`,
`TestCustomerPreviewRecord`, `TestCustomerPreviewProof` and
`TestObserveCustomerProof`. Withdrawal during a rejected audit commit
returned an empty result and left neither proof nor verification event.
The local run skipped the opt-in Chromium scenario. The
[hosted browser job](https://github.com/Shapehost/shapebox/actions/runs/51778642376/job/160072628545)
at `dc0552927` passed both fresh and replayed previews, native event
stream replay and dashboard replay. Two other jobs on that revision
rejected direct audit assertions in the integration helper. Moving
those assertions into the TLS test preserved the ordered actor and
session checks. All three audit guards and the handshake then passed
locally under the race detector.

## Private assignment reload on 17 December 2026

The [Unix reader](../../internal/machines/preview_customer_file.go)
requires an operator-selected absolute path and an independent digest.
The immediate directory must be owned by the process user with mode
0700. The assignment must be a regular file owned by the same user
with mode 0600, one link and at most 16 KiB. The reader keeps both
descriptors open across the database reads and fresh operator approval.
Replacing either object during approval invalidates this load even if
the assignment bytes are identical. A later load makes a new challenge.

The operator still has to protect higher directories and supply the
expected scope, policy, authority and withdrawal floor independently.
The descriptors close on return. Later requests still require live
checks. The installed gateway does not yet select this reader.

## Local operator approval on 17 December 2026

The [Unix client](../../internal/machines/preview_customer_operator.go)
loads one assignment from a private file. The installer must independently
supply the expected scope, dashboard and shared origin, record digest,
absolute socket path, Ed25519 public key and minimum invalidated generation.
Use a dedicated socket for each assignment. Protect the socket and its
parent directories from other users. The signature authenticates the
decision. The protocol provides no client authentication or encryption.

For each check the client opens a Unix stream, writes the ASCII prefix
`shapebox/customer-preview-query/v1`, one zero byte and a fresh 32-byte
nonce, then closes the write half. The operator returns the exact
[approval message](../../internal/machines/preview_customer_authority.go)
for that nonce followed by its 64-byte Ed25519 signature and EOF.
The operator independently selects the current assignment and withdrawal
floor. No request field chooses a decision. Cancellation, extra bytes,
missing EOF, an invalid signature or a floor below the configured minimum
blocks approval. The exchange shares the two-second budget of the
database checks around it.

The Unix HTTP fixture uses a temporary socket and a simulated signer.
It exercises the file loader, dashboard and gateway together. Deployment
still requires an independently maintained operator, protected installation
inputs, certificate selection and fresh authorization during TLS handling.
At this stage the control-plane command supported only the shared listener.

A supervisor can sample [PublicationCurrent](../../internal/machines/preview_customer_current.go)
on a loaded assignment without opening a browser session. It checks the
stored proof before and after a fresh operator challenge. Cancellation
or withdrawal before the first check prevents an operator call. A
successful sample grants no authority for a later handshake or request.

## Customer TLS approval on 17 December 2026

A [loaded assignment](../../internal/machines/preview_customer_tls.go)
can now supply a TLS configuration for one customer base. The dashboard
and preview origins must match exactly, including ports. The operator
supplies the reviewed browser site, an independent assertion of dedicated
use of the registration, the dashboard chain, wildcard certificate and
key, trust anchors and time window. The window cannot extend past the
assignment expiry.

The [selector](../../internal/previeworigin/customer_listener.go)
checks current control before reviewing the site and again before
publishing the validated certificate. Each new handshake uses its own
context for checks at ClientHello selection, certificate retrieval and
connection verification. Each check requires a fresh signed decision
between database reads. There is no default certificate and session
tickets are disabled. A route-shaped server name selects a certificate.
It grants no access to the application.

The [integration test](../../internal/httpapi/preview_customer_tls_integration_test.go)
uses a temporary CA, an in-memory stream and a disposable database.
Two handshakes used the reviewed wildcard after setup ended. An invalid
route label failed even though the wildcard covered it. Withdrawal
blocked the next handshake on the existing configuration and prevented
a new publication. This does not drain an established connection.
Listener installation, certificate renewal, admission limits before
external lookups and public browser tests remain separate work.

## Gateway handshake limits on 17 December 2026

The [customer gateway](../../internal/previewgateway/customer_handshake.go)
uses its own policy and assignment to construct the TLS configuration.
Before a route-shaped ClientHello invokes an external check, the gateway
charges the direct peer and then the anonymous global rate. The peer key
groups IPv4 addresses across ports and IPv6 addresses by /64. Handshakes
use separate buckets from HTTP requests. All certificate publications
on the same gateway share those handshake buckets and a limit of 32
concurrent approved or pending handshakes. A full pool refuses work
without waiting. The handshake context releases its slot on completion
or failure. The server still needs deadlines for reading the ClientHello
and finishing TLS.

Gateway shutdown can occur after configuration selection while the
handshake context is still live. The gateway checks its lifetime before
and after certificate lookup and connection verification. A shutdown
during either operator check invalidates the callback result.

The [loopback test](../../internal/httpapi/preview_customer_connection_integration_test.go)
kept one verified TLS 1.3 connection open for four HTTP/1.1 requests.
A different Host returned 421. The correct Host redeemed the same
ticket and received one secure host-only cookie. Replay returned 403.
After withdrawal a second outstanding ticket returned 403 on the
existing connection. None of the refusals set a cookie. This checks
bootstrap authorization on an open connection. It does not demonstrate
termination of an active guest stream.

## Chromium form submission on 17 December 2026

The [browser test](../../internal/httpapi/preview_customer_browser_integration_test.go)
runs the HTTPS dashboard and customer gateway on separate loopback ports.
Chromium maps the dashboard and preview names to those addresses.
For a fresh route the name is unknown at launch, so the resolver maps
the fixture preview suffix to loopback. The browser allows requests
only to the dashboard and the exact admitted preview origin. The test
pins both temporary public keys by their SHA-256 SPKI hashes.
The test requires Node, Playwright, Chromium and a disposable
`shapebox_test` database on a literal loopback address. Set
`SHAPEBOX_TEST_DATABASE_URL` to that database before running the test.

```sh
SHAPEBOX_CUSTOMER_BROWSER=1 go test -tags integration -count=1 -v \
  -run '^TestCustomerPreviewBrowser$' ./internal/httpapi
```

The [driver](../../internal/httpapi/testdata/customer_preview.mjs) supplies
a fixture session, selects the project and clicks Web preview on the
matching machine row. It enters port 8080. The fresh case leaves the
dashboard to generate a request key. It requires a new admission and
checks the host against the stored key, project and machine. The replay
case supplies the existing key and requires a replay response. In both
cases the dashboard handles CSRF and form submission. The test compares
the submitted key with the only stored route for the project and machine.
Replay must keep the original route ID. Both cases require one discovery,
one consumed ticket and one released attachment before further requests.

In the replay case Chromium first submits the ticket from an intercepted
fixture page on the dashboard hostname at port 9443. The gateway must
return 403 without a redirect or cookie. The recorder compares SHA-256
digests of both raw POST bodies to verify that the approved origin can
still redeem the identical ticket. The fresh case skips this extra POST.

In both cases the dashboard opens the ticket in a new tab. The gateway
sees a cross-site POST with the dashboard Origin and no cookies. Its
response sets one secure, HTTP-only, host-only Strict cookie. The next
request carries that exact cookie and no Referer. The new tab has no
opener and cannot read the cookie. The dashboard clears the ticket and
form destination and disables the open button. Dismiss hides the panel.

The guest page is a fixture. The test bypasses interactive login,
simulates DNS proof and operator approval, and uses
temporary certificate pins. It cannot establish public trust or show
what an installed guest serves.

## Customer relay in Chromium on 17 December 2026

The browser's GET passes through the customer gateway. A
[simulated node](../../internal/httpapi/preview_customer_relay_integration_test.go)
uses the HTTP control and data WebSocket endpoints. It checks the open
against discovery, pairs the nonce and attachment with the request
digest and checks the acknowledgement before copying bytes. A loopback
HTTP server receives one GET with the preview Host and forwarded HTTPS
scheme. It rejects cookies, Authorization and Referer. The node waits
for both copy directions to finish before acknowledging the matching
close. PostgreSQL shows the browser attachment released before the test
withdraws the binding.

In the fresh case the same Chromium tab navigates again with its
original cookie. The fixture pauses the request before authorization,
waits for the first attachment to be released and withdraws the binding.
The gateway returns 409 with no redirect or new cookie. The route and
browser session remain live, the node stays connected and the guest
receives only the first request.

In the replay case, after withdrawal, a request with the cookie Chromium sent
returns 409 without a new cookie or another open. The test checks this
before revoking the route. Both node sockets
use TLS 1.3. The loopback server requires a client certificate and
trusts only the test leaf registered in PostgreSQL. The node client
trusts the temporary server certificate. The test checks the verified
peer on each socket and confirms a client without a certificate fails
during the handshake, before HTTP. This covers the test identities
and loopback transport. Installed enrollment, the host helper and a VM remain unverified.

## Withdrawal during an active response on 17 December 2026

[Two cases](../../internal/httpapi/preview_integration_test.go) isolate
the decisions that can end an active customer preview. One withdraws
the SQL binding while the operator still approves it. The other
withdraws the simulated operator's approval and verifies the SQL proof
is still current.

A [TLS client](../../internal/httpapi/preview_customer_connection_integration_test.go)
receives a prefix over the customer gateway and waits 750 ms with a
read pending. The guest holds the response open. Before withdrawal the
test requires more than four seconds on the attachment lease. It then
requires a truncated response within four seconds, with no further
bytes. A successful response, a timeout or fixture cancellation fails
the check. The guest sees its peer disconnect, the node joins both copy
directions and acknowledges close, and the same attachment is released
while the route, session and lease are still current. Reusing the cookie
returns 409 without another open.

This uses a loopback HTTP/1.1 client, a simulated node and guest, and
the real control and data WebSockets. The four seconds bound the test.
They do not define a production latency guarantee.

## Customer publication lifetime on 22 December 2026

[PrepareCustomerPreview](../../internal/httpapi/preview_publication.go)
takes a loaded assignment, a dedicated socket and certificate material
before the dashboard starts serving. It clears the supplied private key
bytes on return. A failed TLS review closes the socket and leaves the
dashboard unconfigured. The customer gateway and relay share one broker,
store, policy and deadline. The caller runs Serve separately from the
dashboard and closes the publication if startup stops before Serve.

While idle, the publication checks the same assignment, generation,
receipt and fresh operator approval on a one-second ticker. Checks run
serially with a two-second timeout per attempt. Three consecutive misses
retire the listener, idle connections and relay until a reviewed restart.
A successful check resets the count. This tolerates brief project lock
contention but also retires a publication after sustained database or
operator outages. Admission still requires its own live checks. Retirement
removes the served certificate metric and keeps the reviewed cutoff visible.

The [loopback test](../../internal/httpapi/preview_publication_integration_test.go)
used a temporary CA, PostgreSQL and a simulated operator. Each case first
completed an HTTP exchange over a reusable TLS connection. At expiry,
SQL withdrawal or loss of operator approval, the idle connection closed and the dashboard still served its page without
the customer form destination. Relay cancellation prevents new management
and node requests. A stopped binding cannot switch to shared previews.

## Single-assignment startup on 22 December 2026

The [control plane](../../cmd/control-plane/main.go) now accepts
`--customer-preview-review` and `--customer-preview-sha256` together.
Omit both for the existing behavior. Explicit empty values fail startup. Customer mode requires Unix, enrolled
node TLS and execution signing. Omit the shared preview configuration
block and `--preview`. Historical recovery and development loopback
cannot use this mode. Delegated access remains disabled.

The installer must independently supply the exact SHA-256 digest in
lowercase hex. Keep the review file private, owned by the service user,
at an absolute path in a protected directory. The maximum is 16 KiB.
Use the exact compact Go JSON encoding of
[customerReview](../../cmd/control-plane/customer_preview.go), in field
order with no trailing newline. Only `DashboardRootDER` is optional. The
[loader test](../../cmd/control-plane/customer_preview_test.go) shows
the encoding with synthetic data.

- Set `Version` to 1 and `Dashboard` to the configured external origin.
  `Shared` is the independently known shared origin for exclusion checks.
  Use an empty string only if there is none.
- `Preview` holds `listen`, `base_origin`, `tls_cert_file` and
  `tls_key_file`. Use a separate port, wildcard chain and protected key.
  The command supplies the actual dashboard chain for comparison.
- `Installation` is a 32-byte identifier in lowercase hex. `Project` and
  `Binding` are 32 lowercase hex characters each. Use the approved
  positive `Generation`. Keep `Assignment` in an owned 0700 directory
  with file mode 0600. Pin its bytes in `AssignmentSHA256`.
- Supply an absolute protected Unix `OperatorSocket`, the Ed25519
  public `OperatorKey` in lowercase hex and the retained
  `MinimumInvalidThrough` withdrawal floor. Startup requires
  `0 <= MinimumInvalidThrough < Generation <= 9007199254740991`.
  Never lower the retained floor to allow startup. Keep the signing key
  with the independent operator. Never reconstruct these inputs from SQL.
- `ReviewedSite` must exactly match the browser site computed from the
  preview base using the compiled Public Suffix List. For example, for
  `https://apps.tenant.github.io` the site is `tenant.github.io` and the
  registration is `github.io`. Set `Dedicated` to true only after reviewing
  exclusive use of the registration.
- `RootDER` is the base64 encoding of the customer CA certificate in DER
  form. If both chains use that anchor, omit `DashboardRootDER` to preserve
  the original review bytes. For a separate dashboard CA, put its base64
  DER certificate in `DashboardRootDER` immediately after `RootDER` and
  review the new digest. Each chain must verify against its own anchor
  for the entire window. The verifier never combines the two trust pools. Use
  RFC 3339 UTC timestamps for `Start` and `End`. The current time must
  be inside the window and the assignment must cover its end.

A startup refusal stops startup. After serving starts, publication expiry
or listener failure ends the customer relay while the dashboard keeps
running. Listener failure is reported on standard error. A new review
requires a restart. No shared certificate reload runs for this listener.

At `82b396732` the command tests and thirteen focused tests passed with
the race detector. The loopback test delayed a management POST until
after expiry and verified a 404. The command parser, Unix operator and
TLS publication were exercised separately. The next rehearsal combined those components.

## Command rehearsal on 22 December 2026

At `d93197cb1` the [command test](../../cmd/control-plane/customer_command_integration_test.go)
started the control-plane entry point in a child test process twice.
It used a disposable PostgreSQL 16 database, temporary CA, separate
dashboard and wildcard keys, a signed Unix operator fixture and loopback
sockets. Each run verified the dashboard form destination and metrics
endpoint, then completed an HTTP exchange over TLS 1.3. The reserved
path returned 405 and left the connection open.

SIGTERM closed the first connection before expiry. The second publication
expired while the process continued serving metrics and the dashboard.
The dashboard dropped the customer form destination. Both children exited
cleanly. The command, flag and review tests and thirteen related tests
passed under the race detector. No public DNS, public certificate,
independent operator deployment or installed guest was exercised.

At `5dd1ce5f3` the command rehearsal used a common root for SIGTERM
and independent issuers for expiry. A bounded idle read confirmed the
connection was still open before SIGTERM. A fresh TCP connection failed
after expiry. The [certificate tests](../../internal/previeworigin/customer_certificate_window_test.go)
rejected swapped roots, a dashboard anchor expiring within the review
window and a leaf key reused across issuers. All certificates and
operator responses were local fixtures.

At `b14aa27c6` the command test scraped the control-plane metrics before
and after expiry. It verified that the served leaf expiry disappeared,
the approved cutoff remained and normal expiry left the failure flag at
zero. The unexpected failure case used a simulated status in the unit
test. The [operator procedure](../runbooks/alerts.md#shapeboxpreviewcertificateexpiring)
distinguishes publication expiry from certificate renewal.

At `ab598f677` the [command fixture](../../cmd/control-plane/customer_command_integration_test.go)
closed the underlying loopback socket after a verified TLS handshake.
The publication still had time remaining and its parent context was live.
The serving function reported failure, closed the accepted connection
and removed the preview form destination. The dashboard returned HTTP
200. The metrics registry retained the reviewed cutoff, reported listener
failure and stopped reporting a served certificate. This failure case
ran in the test process. Separate child processes exercised normal expiry
and SIGTERM. All three paths passed with PostgreSQL 16.16 and the race
detector.

At `01cc33ec6` both child processes sent a different valid route label
in the HTTP/1.1 Host header over an existing TLS connection. The gateway
returned 421 without setting a cookie. The matching host then received
405 on the same connection at the reserved path. The three command,
review and flag tests passed under the race detector with PostgreSQL
16.16. This exercise covers loopback HTTP/1.1 only.

## Customer renewal rehearsal on 22 December 2026

At `2414388b5` the [command test](../../cmd/control-plane/customer_command_integration_test.go)
restarted the same assignment on the same loopback address with a new
wildcard key, issuer and later leaf expiry. The loader rejected the
replacement review under the earlier digest. A client trusting only the
previous preview root received an unknown-authority error. The dashboard
still used that root. With the new preview root the client verified the
replacement serial and expiry. On both runs the expiry gauge matched the
served leaf. The command, flag and review tests passed with PostgreSQL
16.16 and the race detector.

Both issuers were private fixtures. Public trust, deployed DNS, installed
renewal and independent approval remain open.

## Customer route commit deadlines on 22 December 2026

At `633697eb9` the [route writer](../../internal/machines/preview.go)
checks the remaining session, route and proof lifetime against the database
clock before committing an insert or replay. Pending routes also require
time left for discovery. The writer accounts for commit latency and
withholds the route and replay flag on expiry. A conflict can therefore
leave a committed row. Retrying the same key cannot revive expired
discovery. A ready route can still replay after discovery ends while its
other checks pass.

A [deferred PostgreSQL trigger](../../internal/machines/preview_customer_issue_integration_test.go)
delayed commit until after discovery expired. Before the fix both insert
and replay returned the route. Both now return a conflict with an empty
result. The [ready route control](../../internal/machines/preview_customer_discovery_integration_test.go)
passed. Twenty distinct tests passed under the race detector on
PostgreSQL 16.16, including shared previews, customer tickets and
attachments. The delayed commit case passed twice.

At `8b7606428` both [management reads](../../internal/machines/preview_customer_management.go)
use the same deadline check before and after operator approval. Previously
a caller who knew the route ID could retrieve the expired pending route
after insert and replay had returned conflicts. The regression test now
requires a conflict and an empty result for that read. The owner can
still revoke the route. A ready route remains readable after the discovery
deadline. Fourteen focused race tests passed on the combined revision,
including the customer and shared HTTP management paths. These checks
used PostgreSQL 16.16 and local fixtures.

## Listener cancellation during an active response on 24 December

The [stream test](../../internal/httpapi/preview_customer_connection_integration_test.go)
also cancels just the listener lifetime during a pending read. New dials
must receive connection refusal. The client can observe truncation before
the gateway finishes its close exchange, so the test waits for the handler
to return before inspecting the guest disconnect, matching node close and
release of the original attachment. A dashboard read must still succeed
through both approval checks. In the separate SQL withdrawal case a fresh
signed challenge confirms that the operator still approves the same
assignment and receipt.

## Operator response on a protected Unix socket

The [responder](../../internal/machines/preview_customer_operator_reply.go)
handles one accepted connection for a single reviewed assignment. The
request supplies a nonce and ends with a write half-close. The operator
supplies the assignment, proof receipt, expiry, withdrawal floor and
verification key. The responder checks the signed decision against them
before it writes any bytes. Withdrawal or replacement during signing
prevents the reply. The publication read lock covers only the final
bounded response. The earlier of the proof expiry, caller deadline and
two-second limit bounds the exchange.

The integration fixture supplies the listener and signer. A deployment
still needs independent operator custody, socket permissions, current
DNS evidence and a qualified gateway. The responder exposes no public
listener.

## Linux operator and dashboard request binding

The [one-shot operator](../operator/customer-preview-operator.md) can
answer a service manager's accepted Unix stream. The operator and
control plane must use different non-root Linux accounts. The signer
holds the shared file lock through the response. A withdrawal needs
exclusive custody and an independently retained generation floor.
Installation, current proof and recovery of that floor remain operator
responsibilities.

Before requesting a ticket, the dashboard recomputes the first DNS
label from the project, machine and pending request key. It checks
that the request is still current after computing the digest. The
admission service remains responsible for the authorized base domain.
A delayed form cleanup cannot erase a refreshed ticket.

## Linux DNS file checks on 25 December 2026

At `41a3599f5` the [hosted restore job](https://github.com/Shapehost/shapebox/actions/runs/51779530993/job/160075497515)
passed the DNS configuration, refusal and database handoff tests. An
identical replacement during the simulated lookup left no proof or
verification audit event. A fresh review consumed the outstanding
challenge and returned a decodable record with the challenge expiry.
The subsequent lock refactor shares one regular-file reader between
DNS review and operator approval. The earlier job predates that change.
