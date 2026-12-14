# Node enrollment and inventory setup

This slice provides an administrator-issued ticket, agent-owned key/CSR, pinned-CA certificate enrollment, mTLS heartbeat inventory and revocation. It does not install a node, alter storage/networking or make it schedulable. [Observed isolated process test](reports/m1-node-enrollment-2026-11-06.md).

Build the reviewed Go 1.27.3 module:

```sh
GOTOOLCHAIN=local go build -o bin/control-plane ./cmd/control-plane
GOTOOLCHAIN=local go build -o bin/shapebox ./cmd/shapebox
GOTOOLCHAIN=local go build -o bin/node-agent ./cmd/node-agent
```

Create a separate issuer in a new private directory:

```sh
./bin/shapebox node-ca-init --directory /ABSOLUTE/PRIVATE/node-issuer
```

The command creates `ca.pem` and `ca-key.pem` with protected permissions and refuses an existing directory. Keep the private key on the control plane; distribute only the public CA through a trusted channel. Inspect incomplete creation failures rather than silently replacing an identity.

Add `node_ca_cert_file` and `node_ca_key_file` absolute paths to the existing control-plane JSON. Enrollment requires TLS and both issuer paths; explicit development HTTP mode cannot enable it. The browser/server TLS trust chain and node client-certificate issuer are distinct trust inputs. Preserve the existing protected database/TLS-key handling described in [local setup](control-plane-local-setup.md).

The protected-output operator command `shapebox user enrollment-ticket --pool POOL --request NAME --output /ABSOLUTE/PRIVATE-TICKETS/node.ticket` now exposes issuance through the normal authenticated API; include the connection and state flags described in the [persistent Linux workflow](runbooks/linux-user-workflow.md). It writes the raw ticket only to an exclusive mode-0600 file and prints safe metadata.

An authenticated platform administrator issues a ticket with `POST /v1/node-enrollments`, exact configured Origin and session CSRF header. The JSON body is `{"pool":"lab","key":"unique-operation-key","ttl_seconds":600}`. Only the first successful response contains the raw ticket; store it directly in an owner-only agent ticket file without logging it. Replay returns metadata only. If the first issuance response is lost, replay the issuance request to identify the ticket. [Cancel the unredeemed ticket](operator/nodes.md#cancelling-a-ticket) before issuing a replacement with a new request key. TTL is one minute to one hour.

Agent configuration uses absolute protected paths:

```json
{
  "server_url": "https://control.example.test:8443",
  "server_ca_file": "/ABSOLUTE/PRIVATE/server-ca.pem",
  "node_ca_file": "/ABSOLUTE/PRIVATE/node-ca.pem",
  "ticket_file": "/ABSOLUTE/PRIVATE/enrollment-ticket",
  "state_directory": "/ABSOLUTE/PRIVATE/node-state"
}
```

Provision the public trust files through a trusted path before enrollment. `server_ca_file` authenticates the server TLS endpoint; `node_ca_file` validates the returned node identity. Do not retrieve a CA from an untrusted connection and treat it as an authenticated pin. The state directory contains the agent's private identity and sequence journal; retain it for restart and never copy it between nodes.

```sh
./bin/node-agent enroll --config /ABSOLUTE/PRIVATE/node.json
./bin/node-agent heartbeat --config /ABSOLUTE/PRIVATE/node.json
# Or run the bounded heartbeat loop until interrupted:
./bin/node-agent run --config /ABSOLUTE/PRIVATE/node.json
```

The agent creates its own key/CSR, verifies pinned trust, and persists identity/sequence. Same-CSR redemption retry returns the exact issued certificate and node while active/unexpired; another CSR conflicts. Ticket expiry does not erase an already-consumed matching receipt, but certificate expiry/revocation disables replay. The issuer assigns the node identity instead of trusting requested CSR SANs.

If ticket redemption succeeded but the reply or local save failed, preserve
the state directory and original bootstrap input. Check local storage before
restarting the agent with the same configuration. A failed file sync leaves
the original CSR in place. A failed directory sync can leave the issued
identity visible after rename. The agent checks the saved identity on
restart or retries with the original CSR if still unenrolled. Reconcile
a refusal with the administrator before changing tickets or identity.
See the [local recovery cases](reports/s12-enrollment-local-save-2026-12-14.md).

Administrators read `GET /v1/nodes` and revoke with `POST /v1/nodes/{id}/revoke` under the same Origin/CSRF boundary. Heartbeats require mTLS and current database certificate identity; revocation rejects subsequent updates. Capabilities are bounded untrusted observations and cannot self-promote Ready. `GET /v1/nodes` without a query returns at most 1,000 records and is unavailable above that; `GET /v1/nodes?limit=N&after=ID` pages any inventory size ([operator nodes](operator/nodes.md#inventory)). An unredeemed ticket can be cancelled with `POST /v1/node-enrollments/{id}/cancel` ([cancelling a ticket](operator/nodes.md#cancelling-a-ticket)).

Certificates last one hour; rotation is available in the subsequent increment described below. Do not use this as an unattended production enrollment installation. Installer, smoke-qualified Ready, broader recovery and node-command execution remain next work; no change to existing applications or infrastructure is authorized by these examples.

## Certificate rotation

Use `node-agent rotate --config /ABSOLUTE/PRIVATE/node.json` for an immediate rotation. The continuous `run` mode rotates within 15 minutes of expiry and retries transport failures, HTTP 429 and server errors with a backoff capped at 30 seconds. It persists a pending key/CSR before requesting rotation, installs the returned certificate durably and acknowledges with that new identity. Old identity overlap is at most five minutes and never beyond its own expiry. Exact retry returns the same issued certificate; an unacknowledged rotation prevents a second rotation. Acknowledgement retires the old identity.

Interrupted responses preserve retryable state; an agent outside the valid recovery overlap/expiry fails closed and requires explicit operator recovery. Do not delete its state directory or reuse enrollment as an automatic recovery shortcut. [Current test progress](reports/m1-node-certificate-rotation-2026-11-06.md); actual-process rotation, old-certificate retirement, daemon outage/reconnect and revocation passed in the linked report. The earlier enrollment report remains bound to its original non-rotation revision.

## Administrator browser overview

The authenticated administrator dashboard now lists node inventory and offers manual refresh, ticket issuance and revocation. Capabilities are labelled as reported observations; Validating nodes remain unschedulable. A non-administrator has no host controls, and server APIs enforce current administrator status independently of what the browser displays.

A newly issued raw ticket appears only transiently. Transfer it securely to the intended node's protected ticket file, then dismiss it. Reload/dismiss clears the display; it is not saved to browser storage or URL parameters. Replaying issuance returns metadata without recovering the token. Do not capture a screenshot or log while a raw ticket is visible.

Revocation requires confirmation. Canceling sends no request; confirmation revokes the node identity and subsequent heartbeats fail. Use manual refresh for current inventory. If administrator permission is removed, the next denied request clears host/ticket data. The overview handles inventory text as text, not executable markup. [Actual browser/security evidence and revision boundary](reports/m1-node-overview-2026-11-06.md).

These controls do not make a host Ready or provide lifecycle execution; runtime helper, smoke qualification and scheduling remain separate gates.
