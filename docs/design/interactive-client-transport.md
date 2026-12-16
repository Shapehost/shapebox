# Interactive client transport

[X08](../plans/completion/integrations.md#x08) reviews the current browser
gateways and proposes boundaries for a future application relay. **Keep the
relay disabled.** [X02](delegated-sessions.md) proposes reading one operation.
That approval grants no interactive access. Each protocol and mode below
needs a separate security decision, explicit consent and installed evidence.

## What the dashboard can do today

| Transport | Entry and authority | Live limits |
|---|---|---|
| [Terminal](../../internal/httpapi/terminal.go) | Request control for one PTY session. Use `shapebox-terminal-v1` and send the ticket in the first JSON message. Input and resize use the authorized attachment. There is no viewer mode. | [Tickets and attachment leases](../../internal/machines/terminal_ticket.go) last up to 60 seconds. One controller per terminal, with up to four live terminal sessions per machine and per login session. |
| [Desktop](../../internal/httpapi/desktop.go) | Choose view or control at discovery. Use `shapebox-desktop-v1` and a first JSON ticket message. The signed mode persists through the RFB session. A viewer cannot request control. | [Tickets and leases](../../internal/machines/desktop_ticket.go) last up to 30 seconds. One live attachment per machine across all sessions and modes. Even a second viewer must wait. |
| [Private preview](../../internal/previewgateway) | Bootstrap by HTTPS form POST from the dashboard to the exact isolated route host. A successful exchange sets a Secure, HttpOnly, SameSite=Strict host-only cookie. The dashboard cookie stays at the dashboard. | [Bootstrap tickets](../../internal/machines/preview_session.go) last up to 30 seconds. The browser session lasts up to ten minutes. Up to four live attachments share a machine across routes. A single viewer can use multiple connections. |

Parent session and resource expiry can shorten these windows. Terminal and
desktop require an authenticated dashboard session, protected ticket issuance
and an exact dashboard Origin at upgrade. Present the one-use ticket within
five seconds. Never send it in the URL or subprotocol. Preview binds its
bootstrap to the stored principal and route host. Its browser cookie cannot
serve as another bootstrap ticket. The three protocols have distinct
redemption paths. A valid ticket sent to the wrong one must leave the
original usable.

## Proposed relay handshake

1. **Approve one action.** The application authenticates its own browser.
   Its server uses the separate [X01 listener](server-client-trust.md).
   Display the linked person, registered client, project, machine, protocol,
   session or route, mode and deadline for fresh dashboard approval. Never
   grant a generic machine tunnel. Project membership, current credentials
   and capacity remain necessary at every admission.
2. **Issue server-side.** After a separately scoped exchange, require client
   mTLS and the corresponding grant to request a single-use ticket. Bind
   installation epoch, audience, client and key generation, grant, local
   user and approving login, application session, project, machine, current
   assignment and generation, guest and agent epochs, protocol version and
   mode. Add the terminal session, desktop session and desktop epoch, or
   preview route, host and approved port as appropriate. Reject stale or
   incomplete discovery. Use a random 256-bit secret with a domain-specific
   stored hash. Expire at the earlier of 30 seconds from issue and any parent
   deadline. Use database time and reject equality.
3. **Redeem once.** The same registered server presents its certificate and
   ticket on a separate authenticated attach request. Require the exact
   protocol, target and mode. Serialize validation, slot reservation,
   consumption and audit before sending data. Refuse duplicate or mixed
   credentials. A lost response requires reconciliation and a new ticket.
   The ticket cannot issue a credential, extend the parent grant or open
   another channel.
4. **Protect each side.** Keep server credentials in server memory. On the
   browser leg check the single configured application Origin, authenticated
   application session, CSRF on mutations and the negotiated protocol. Reject
   missing, duplicate and foreign origins. Do not impersonate the dashboard,
   forward browser cookies to the core or use the node listener. Maintain
   the existing shared limits and charge the client its own bounded share.
   Apply bounded queues and deadlines to each direction. Stop a stalled
   stream without starving another project.
5. **Authorize continuously.** Recheck before each action or data batch
   and at least once per second while idle. Enforce the earliest parent or
   lease deadline locally. On revocation, expired authority, unavailable
   checks or a changed incarnation, stop both directions, discard unsent
   data and release only the matching attachment. Already delivered bytes
   cannot be recalled. Audit both actors, scoped IDs, decisions and close
   reasons. Exclude credentials, terminal text, pixels and preview content.

Keep terminal frames limited to the existing PTY operations and sequence
checks. A disconnect can leave a shell alive. Reconcile its session before
reattaching and never automatically replay input. For desktop, enforce view
restrictions at the RFB boundary even if the UI hides controls. A transfer
requires the former attachment to end and the recipient to obtain separate
authority and a new attachment. Never upgrade a live viewer in place. A late
release or renewal from the old controller must leave the successor intact.

Keep guest preview content on an isolated registrable domain with an exact
host and TLS identity. A future relay must retain route-bound HTTP and
WebSocket ingress checks, independent cookies, and header and redirect
filtering. Forbid arbitrary upstream URLs, raw TCP and host overrides. If
these conditions cannot be met, leave preview on the existing gateway.

## Preview attachment checks

The [shared gateway](../../internal/previewgateway/attachment.go) checks the
current session, route and attachment before each write to the guest and
after each guest read, in batches of at most 32 KiB. It clears refused
guest bytes before returning an error. A write that already sent a prefix
returns the number of bytes sent and fails the remaining batch. The 64 MiB
budget still covers both directions together.

Idle checks run every 500 ms. Each traffic or idle check has a 500 ms
deadline. A timeout cancels the request even if the store has yet to
return. A separate timer enforces the last lease acknowledged by the
node, even when the relay sets a later socket write deadline. A renewal
must finish before that lease expires. Cleanup joins outstanding work.
The [renewal test](../../internal/previewgateway/renewal_test.go) uses a
simulated clock and relay. With the original lease ending at 12 seconds,
an acknowledgement at 11 seconds keeps traffic open until the new
16-second deadline. One at 13 seconds cannot reopen the attachment.

Each check adds a database
transaction. Measure latency and database load under the planned workload
before using these results for capacity estimates.

After a successful open, the [relay](../../internal/previewrelay/broker.go)
requires a close acknowledgement from the same node connection for that
attachment. A draining owner can still answer. A replacement cannot.
A terminal close consumes the owner record even when the relay is busy.
Local capacity returns on cleanup, but a missing acknowledgement leaves
the database lease charged until expiry.

The checks cover the guest connection. They cannot recall bytes already
passed to HTTP buffering or a network write. Customer domain proof and
certificate checks still need integration with the installed gateway.

## Disconnects and acceptance

Preserve the [browser close contract](../operator/stream-close-reasons.md).
Before upgrade, treat inaccessible and unknown resources alike. A browser
may observe only 1006. After upgrade, honor documented code and reason
pairs. Stop on unauthorized or revoked access (4401, 4403), generation
change (4412), session end (4000) or an uncertain session (4422). Discard
expired or used tickets (4410, 4411). Busy (4409) can leave a ticket
unconsumed. Bound reconnect attempts and request fresh authority. Preview
refusals use HTTP before upgrade. Guest WebSocket close codes carry no
platform authority.

The [store tests](../../internal/machines/interactive_client_transport_integration_test.go)
exercise all six cross-protocol substitutions and a controller replaced by
a viewer. [Revocation tests](../../internal/httpapi/password_authority_integration_test.go)
cover password changes and administrator recovery. [Gateway tests](../../internal/httpapi/stream_close_integration_test.go)
check typed closure. They exercise existing interfaces with synthetic
runtime evidence.

Before claiming support, exercise two clients and projects on real guests.
Observe terminal input, resize, reconnect and shell exit in the guest.
Verify desktop keyboard, touch, pointer release on disconnect, denied viewer
input and delayed controller messages after transfer. Verify preview host
isolation, HTTP and WebSocket traffic, hostile redirects and cookie leakage
with real TLS. Race ticket redemption and revoke an active session during
traffic and while idle. Record grant expiry, last accepted guest input,
stream closure and slot recovery across replicas. Repeat with the relay off
and confirm existing browser, CLI and recovery paths still work.
