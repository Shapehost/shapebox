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
ordinary lifecycle, resume, cleanup, exec/file/desktop transport or preview.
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
