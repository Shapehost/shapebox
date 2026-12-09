# Restricted control-plane recovery mode

Start the reviewed control-plane executable with `--historical-recovery --config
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
Use CLI access with the existing authenticated operator session. Session activity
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

For retained d03d, source-local audit identifies the work directory as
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
   identity/config paths. An expired operator session without the original password
   is a genuine authentication gap, not permission to create a session or reset DB
   rows. Certificate renewal/recovery needs its own reviewed identity-preserving
   procedure if required.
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
