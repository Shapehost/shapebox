# HTTP API compatibility for independent clients

This describes the current control plane's JSON reads and selected error responses. Follow the [server-client trust boundary](server-client-trust.md) for identity, origin, session and CSRF handling. Keep cookies, CSRF values and raw response bodies out of diagnostics.

## Discovery and maintenance

Pin the supported path family, currently `/v1`. There is no version negotiation or generic feature manifest. An authenticated GET of `/v1/version`, `/v1/capabilities` or `/v2/projects` returns 404 `not_found` on this implementation. A missing resource can also return 404. Avoid probing mutations to discover support.

| GET | What a client can learn |
| --- | --- |
| `/healthz` | Public process liveness, 200 with `status=serving`. |
| `/readyz` | Public database readiness, 200 with `status=ready` or 503 `database_unavailable` for an unavailable or read-only database. Probes share a result for up to one second. The database check has a two-second timeout. |
| `/v1/session` | Session `user`, `csrf` and `expires_at`. The booleans `preview_enabled`, `file_stream_enabled`, `desktop_relay_enabled` and `terminal_relay_enabled` reflect configured brokers. Treat missing flags as unknown. Each use still requires authorization and available capacity. |
| `/v1/projects` | The session's accessible `projects`. Recheck scope when switching projects. |
| `/v1/projects/{project}/machine-templates` | `templates` and `can_manage`. Admission separately checks policy, capacity and quota. |
| `/v1/nodes/{node}/maintenance-plan` | Platform administrators can inspect `node_id`, `maintenance_mode`, `cordoned`, `heartbeat_current` and drain assessment. Both `draining` and `cordoned` block placement. An `active` node still needs to qualify for placement. |

The plan describes one node at read time. Changing its mode requires a separate authorized POST to the node's `maintenance-mode` route. There is no global maintenance schedule in these reads.

Keep the existing case of fields. In particular, `GET /v1/projects/{project}/operations/{operation}` returns `ID`, `ProjectID`, `Action`, `Status`, `Revision`, `DesiredState`, `ObservedState` and `CreatedAt`. Validate the project and operation IDs before using a result. Authorized state can contain private payloads. The [operation event stream](../../internal/httpapi/operation_events.md) has its own replay and redaction rules for a single operation.

## Inventory pagination

| GET | Legacy request without a query | Paged request |
| --- | --- | --- |
| `/v1/projects/{project}/machines` | `machines` in the `all` view, up to 1000, with optional `next_after` | Optional `view=all`, `view=active` or `view=history`, optional `limit` and `after`. The default limit is 1000. |
| `/v1/nodes` | Admin listing of up to 1000 `nodes`, with no continuation advertised | Supply `limit` and optionally `after` to receive `nodes` and optional `next_after`. |

For both paged routes, use canonical decimal limits 1 through 1000, single values, and at most 256 bytes of encoded query. IDs for these cursors match `[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}`. Machine lookup accepts `?id={machine}` alone and returns zero or one machine across both views. A pending deletion stays active until deletion is observed.

Pass the returned `next_after` unchanged as the next request's URL-encoded `after`, keeping scope and view fixed. Stop when the field is absent. Each read checks access again and selects IDs strictly greater than the cursor in database order. Pages share no snapshot. For example, after a page ending at `hist-2`, a newly committed `hist-5` is eligible while a newly committed `hist-1` requires a fresh scan. State changes can move a record between views. Reconcile by ID on a later scan when completeness matters.

### Import history

The [recovery view](../snapshot-recovery-view.md) uses a separate paging
contract. Use `restore_page=1` for the latest imports and pass the returned
`next_restore_before` as `restore_before` alongside that flag for older
imports. The boundary is a 32-digit lowercase hexadecimal operation ID.
Send each field once within 128 query bytes. The CLI retries the initial
GET without a query on HTTP 400 `query_not_supported` from an older
server. A request for older imports must retain its boundary.

## Errors, correlation and retries

For these JSON routes, expect `application/json` and `Cache-Control: no-store`. The control plane's telemetry middleware generates a fresh `X-Shapebox-Request` response header even for rejected queries. Record that opaque ID with the HTTP status and known error code for support. It carries no authorization or deduplication semantics.

| Status and JSON `error` | Client handling |
| --- | --- |
| 400 `query_not_supported` | Correct unsupported fields or malformed paging. Session, operation snapshot, maintenance plan and template reads reject extra fields. Machine inventory rejects duplicates, invalid limits and combined exact lookup filters. Other routes may use `invalid_request`. |
| 401 `unauthorized`, 403 `unauthorized` or `invalid_csrf` | Check authentication, current permissions and request protections before continuing. Discard cursors when changing identity or scope. |
| 409 `quota_exceeded`, `no_capacity` or `conflict` | Reassess the relevant constraints. Some typed refusals add `reason`. |
| 409 `exec_retirement_pending` | Explicitly reports `admission_status=not_admitted` and `retryable=true`. No fixed delay is promised. |
| 429 `rate_limited` | Check `scope` and honor `Retry-After` in seconds, rounded up with a minimum of one. |
| 429 `too_many_streams` or `try_later` | Stream pool refusals give a scope and a two-second delay. Login throttling also gives two seconds. An authentication busy response can omit the delay. |
| 503 `temporarily_unavailable` or `database_unavailable` | Retry safe reads with bounded backoff and jitter. An unexpected machine backend error maps to the first code without internal details. |

Honor any supplied retry delay. When the server supplies none, cap retries and elapsed time. After an ambiguous mutation outcome, reconcile the operation and follow the route's idempotency rules before replaying. No universal write retry guarantee exists.

## Evidence boundary

The [error fixtures](../../internal/httpapi/api_compatibility_test.go) compare complete selected JSON errors and retry headers. The [HTTP integration fixtures](../../internal/httpapi/api_compatibility_integration_test.go) exercise current v1 reads, unsupported paths and queries, a narrow legacy list decoder, concurrent inserts and permission revocation against PostgreSQL. They cover one server build. A release compatibility matrix still requires running previous client and server binaries against supported peers.
