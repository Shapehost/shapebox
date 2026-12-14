# Restricted control-plane recovery mode

After [preflight](#server-tls-and-release-compatibility), start the reviewed control plane with `--historical-recovery --config
/path/to/original/server.json`. Preserve the original TLS, signer, database
schema and node identity. This mode does not make startup read-only: normal
schema migrations still run. First back up the exact retained schema, verify
an isolated restore, and preserve protected configuration, identity and journals.
Keep ordinary node workers stopped. Never substitute a new bootstrap or issuer.

The mode disables the entire scheduled maintenance loop: private execution/file
expiry purges and idle reconciliation do not run. An outer exact-method and
canonical-path allowlist permits only health/session login/logout, explicit
inventory reads, node certificate recovery, project retirement/disposal admission
and disposal status, and node retirement/disposal delivery. Existing Origin,
CSRF, session, membership, administrator, mTLS and execution-grant checks remain.
The checkpoint next route may return unrelated queued work; the exact-operation
[node recovery command](historical-checkpoint-delivery.md) refuses that work.
Ordinary execution-authorization routes remain unavailable.

All other routes, unsupported methods, query strings, encoded paths, trailing
slashes and unknown endpoints return 403 before reaching the ordinary handler.
There is no browser UI, bootstrap, enrollment, heartbeat, rotation, qualification,
ordinary create/start/resume or unselected cleanup, exec/file/desktop transport or preview.
Relay/preview flags are rejected before configuration loading or migrations.
Use the CLI with a verified operator session. Session activity
and explicitly requested recovery actions can still mutate the schema; this is
not a forensic read-only server.

Stop the restricted process after the selected recovery work. Returning to
ordinary mode reenables maintenance and ordinary APIs and is a separate operation.
Successful retirement/disposal is not fresh qualification, upgrade compatibility,
warm-resume acceptance or permission to start ordinary workers.

Focused tests cover canonical route/method boundaries, preserved authorization
context, disabled maintenance and unchanged normal-mode maintenance startup.
Installed migration and recovery acceptance remain separate runtime gates.

## Retained ordinary-resume delivery

The restricted mode also permits exact selected ordinary recovery, recovery repair,
disposal, disposal repair, source cleanup and cleanup repair routes. Their `next`
requests select an operation and command hash; they do not poll ordinary work.
Peer cleanup permits normal `stop` admission, selected `desired`, genuine stopped
runtime `observe`/`stopped` reporting, and typed `delete` admission/authorization/
completion. It deliberately excludes `authorize-stop`: retained-peer reconciliation
reports the existing protected normal-stop receipt and sends no fresh stop signal.
A receipt with `Shutdown: null` remains an ordinary stop without a requested guest
shutdown claim. Ordinary create/start/resume, qualification and command polling
remain blocked. Existing object, user and execution-grant authorization still runs.

The November d03 fixture pre-dates the rename. Its work directory was
`/opt/agents-cloud-lab/service-split-3577d3e36f91`. Its original runner starts a
transient control-plane child, and the observed cleanup-failure branch invokes
bounded termination before retaining files. The report contains no gateway-stop
failure flag; this is not fresh process/listener absence proof. Before startup:

1. Verify the exact lab boot and owned process/listener absence, ordinary node
   inactivity and no pending activation. Preserve original source, units and logs.
2. Inspect protected `server.json` metadata and referenced files in that directory:
   `database.url`, `tls.pem`, `tls-key.pem`, `issuer/ca.pem`, `issuer/ca-key.pem`,
   and `execution-key.pem`. Export only ownership, mode, hashes, certificate
   identity/validity and non-secret listen/origin/schema metadata. Do not print DSNs,
   session cookies, CSRF tokens or keys. The original port and schema are generated;
   discover their retained values, never invent replacements.
3. Preserve the original isolated database search path and signer/issuer. Back up
   that exact schema to protected storage and verify an isolated restore before
   starting the composed executable. Startup runs embedded migrations in a single
   transaction with a transaction advisory lock, checksum validation and a
   30-second ceiling before listening. Do not bootstrap, seed CP rows, change
   issued authority, or substitute another schema. Preserve the backup for rollback;
   do not run an older binary against a migrated schema without review.
4. Inspect `candidate-user-state/session.json` metadata without exporting bearer
   fields. The original CLI login uses `node-lab@example.test`; its password was
   generated in runner memory, not a documented retained password file. Sessions
   last 12 hours and the original self-signed server certificate lasts one day.
   Verify current validity, matching origin, node certificate validity and protected
   identity/config paths. Apply the [identity and expiry checks](#identity-and-expiry-checks).
   The current release cannot assume compatibility with this pre-rename
   installation. Stop on any unsupported trust or identity change.
   Never synthesize a session or edit database rows.
5. Start only the reviewed `control-plane --historical-recovery --config` with that
   protected configuration and original loopback origin. Verify health and normal
   authenticated `shapebox user session` using the retained state directory and CA.
   Run explicit selected commands through the stopped-node delivery wrapper; retain
   `/etc/agents-cloud-services/node.json` and its `LoadCredential` inputs. The
   installer binds `/var/lib/agents-cloud/service-agent` to
   `/var/lib/agents-cloud-node` inside UID61002's unit; its `identity.json` contains
   both certificate and private key. Do not bypass that context by running the
   original work-directory `node.json`. Leave the ordinary node daemon closed. Stop the
   owned restricted CP when finished.

Retained d03 outcome: after recovery, disposal, cleanup and peer stop/deletion
completed, the owned restricted unit `ac-d03-recovery-cp-a0432516.service` was
stopped after the 15:58:27 UTC final verification on 17 November. Its PID, transient unit, cgroup and
127.0.0.1:40133 listener were absent afterwards, and the schema and rollback dump
were retained. The recovery helper stayed active pending typed installation teardown.
[Report](../reports/retained-d03-peer-cleanup-2026-11-17.md#restricted-control-plane-stopped).

This is a prerequisite checklist, not evidence that retained files, authentication,
migrations or installed recovery have passed fresh runtime checks. The local audit
has not contacted or modified the lab.

Local validation after composition with cleanup source `ede49c4f`:
`CGO_ENABLED=0 GOFLAGS=-buildvcs=false TMPDIR=/tmp go test ./cmd/control-plane ./internal/httpapi -run 'TestHistoricalRecovery|TestOrdinaryRepairMachineBoundaryBeforeStore|TestOrdinaryCleanup' -count=1`
passed (0.432s and 0.342s). The composed real HTTP test covers anonymous requests,
foreign Origin, browser credentials on machine endpoints, and creation refusal;
canonical method/path tests and scheduler-off tests also pass. It exposed missing
recovery-repair outer node-route registration, now fixed. Cleanup dependency's
later `e526aa32` composition changed only unrelated CLI/tracker seams.

## Identity and expiry checks

[LAB-02](../security/findings-register.md#lab-02) concerns three independent
credentials. **Stop before startup if the retained server trust cannot authenticate
the original HTTPS origin.** A password change or a node ticket cannot repair it.
An offline review of the current code does not establish access to a retained
installation. Preserve the original protected files, CLI state and journals
before any command. Confirm the trusted clock and record all expiries in UTC.

### Server TLS and release compatibility

1. Confirm the reviewed release matches the retained schema, configuration,
   node identity format and recovery tooling. The [rename](../design/rename-shapebox.md)
   changed the node URI from its legacy trust domain to
   `spiffe://shapebox/nodes/<id>`. The current [predecessor check](../../internal/nodeclient/certificate_recovery.go)
   accepts only the latter. Stop on a legacy identity. Do not start a current
   binary against a legacy database to see whether it works.
2. Compare the installed server URL and SHA-256 of the **exact server CA file
   bytes** with the protected [node state](../../internal/nodeclient/client.go).
   Verify the server certificate matches the protected key, covers the original
   host or IP and chains to that unchanged trust file for server authentication.
   Check the validity window covers the planned operation. Record only nonsecret
   results. Verify the served identity again after restricted startup.
3. For a CA-issued leaf, proceed only with a valid leaf under the unchanged
   trust file. If renewal is needed, require the installation's separately
   reviewed issuer procedure and recheck all bindings before startup.
   The [lab fixture](../../scripts/lab/service_split_smoke.py) uses a one-day
   self-signed certificate as the trust file itself. Reissuing it changes the
   pinned bytes even with the same key. The node CA trust-stage command handles
   a different trust file. There is no supported historical server-pin update
   here. If that certificate has expired, preserve the installation and request
   a separate recovery design. Never edit the identity, replace trust roots,
   disable TLS verification or change the clock.

### Operator session

After the backup, restore rehearsal and restricted startup, check HTTPS health
using the original trust file. Use the approved CLI version, exact HTTPS
`ORIGIN`, absolute `SERVER_CA` and existing private operator `STATE` directory.
Review output privately. The [client](../../internal/userclient/client.go)
updates local session state on success and can clear it on HTTP 401.

```sh
shapebox user session --origin "$ORIGIN" --ca-file "$SERVER_CA" --state-dir "$STATE"
```

Check the expected user ID, email, administrator status, expiry and project
access (`shapebox user projects` with the same flags). The [12-hour session](../../internal/auth/auth.go)
has no renewal endpoint. For expiry or required reauthentication, sign in
again only when [policy](../operator/authentication-policy.md) permits local
login for that account. The restricted [route list](../../cmd/control-plane/historical_recovery.go)
excludes OIDC, bootstrap and self-service password change. Stop if the
required method is unavailable. Leave policy unchanged.

If the password is unavailable, **first confirm that a new local login can be
used**. Only a separately authorized database operator can use the
[local recovery procedure](../local-account-recovery.md) for the verified,
enabled platform administrator. Confirm the target email and account ID
independently. The [command](../../cmd/shapebox/auth_recovery.go) requires
owner-only control-plane configuration and database credentials and
[verifies the existing migration ledger](../../migrations/verify.go).
It applies no migrations. Stop on incompatibility. With approval for the
credential change and loss of all that user's sessions, run once on the
control-plane host. Use the original absolute `CONFIG` and a privately
provisioned mode-0600 password file. Never record the password or its input.

```sh
shapebox auth recover --config "$CONFIG" --email "$EMAIL" --password-stdin < "$PASSWORD_FILE"
```

The [transaction](../../internal/auth/password.go) changes the password,
revokes the user's sessions and records the change without creating a session,
account or membership. Verify the returned user ID and change ID. If the
commit outcome is unknown, try the chosen password through normal login
before considering any retry. Stop on unresolved identity or outcome.

For a new session, use the known or recovered password via a protected
mode-0600 file. Set `EMAIL` to the verified account and `PASSWORD_FILE`
to the absolute path. Keep original request journals for reconciliation.

```sh
shapebox user login --origin "$ORIGIN" --ca-file "$SERVER_CA" --state-dir "$STATE" \
  --email "$EMAIL" --password-stdin < "$PASSWORD_FILE"
```

Repeat the session and project checks. Remove the temporary password file
through the approved secret-handling procedure. When the work is finished,
use `shapebox user logout` with the same origin, CA and state directory to
close the newly created session.

### Node client certificate

Only after establishing operator access, check the exact node, current leaf,
issuer validity and revocation status. Leave a valid identity in place.
For an expired current leaf on a non-revoked node, follow the
[bound ticket sequence](../node-certificate-recovery.md) through the
[stopped-unit delivery wrapper](ordinary-recovery-delivery.md#expired-node-certificate-through-the-stopped-unit).
Verify the replacement key and client certificate, unchanged node ID and
trust pins, preserved journals and holds, and stopped ordinary service.
Recovery clears qualification. Stop on any mismatch or unresolved ticket.
The [d03 evidence](../reports/retained-d03-recovery-preparation-2026-11-17.md#installed-certificate-recovery-verified)
covers node leaf replacement while server TLS and operator access worked.
It provides no evidence for replacing expired server trust or recovering
a lost password on that installation.
