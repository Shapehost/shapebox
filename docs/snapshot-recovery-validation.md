# Snapshot recovery view validation plan

Originally prepared in the isolated `codex/snapshot-recovery-view` worktree.
The bounded PostgreSQL and real-browser acceptance subsequently passed at
`b3caa9794f0110c67266c58a02ec34604b82becb`; the observed results below and
[acceptance report](reports/m4-snapshot-recovery-view-2026-11-14.md) distinguish
executed checks from remaining gates. No second full disk publication is necessary
to validate this read model and its UI.

The [14 December browser rerun](reports/s22-snapshot-browser-2026-12-14.md)
verified the current fixture with a process-scoped public key and three
separate PostgreSQL clusters. Use a private output directory with no
symlink components, including its ancestors, for the CLI state.

## Focused source and database checks

From the exact source checkout:

```sh
go test ./cmd/shapebox ./internal/userclient ./internal/httpapi ./internal/machines
node --test internal/httpapi/assets_test.mjs internal/httpapi/recovery_ui_test.mjs
```

For PostgreSQL, provide `SHAPEBOX_TEST_DATABASE_URL` through the existing
protected lab test configuration. Do not print it or copy it into reports. Use the
isolated lab test database, never an application database. Existing Go integration
fixtures create randomly named schemas, apply migrations and drop their own schemas.
Run only after the active fixture has finished:

```sh
go test -race -tags integration ./internal/machines ./internal/httpapi \
  -run '^TestSnapshotRecovery' -count=1 -v

go test -race -tags integration ./internal/machines \
  -run '^(TestPublicationAdmissionReplayChargesAndUndispatchedCancellation|TestPublicationAdmissionDeleteRacePreservesExactlyOneOwner|TestPublicationCancellationVerificationRaceHasOneWinner|TestPublicationRestoreAbortTransactionRollbackAndStartRace|TestSnapshotRestoreFreshIdentityReferenceAndColdStart)$' \
  -count=1 -v
```

The first command must execute, not skip, the project-authorization/current-charge,
released-publication/local-deletion, import-abort visibility and HTTP isolation
cases. Check release timestamps as well as amounts. The second covers existing
mutation boundaries that remain authoritative when a browser action becomes stale.
Retain exact command, source hash and sanitized result logs. Do not rerun unrelated
full runtime qualification merely to validate presentation.

## Fast browser fixture feasibility

The existing `service_split_smoke.py --browser-machine-ui` path is not a fast
read-model fixture. It requires `--concurrent-runtime`, performs service/runtime
work, requalifies the node and calls `browser_machine_fixture.hold_browser_session`.
That hold loop requires newly running machines and guest mark/check actions; it
cannot be used unchanged to certify a seeded snapshot catalog.

Reuse the established schema/migration, TLS/origin, authentication and protected
browser connection handoff patterns. The relay in `browser_machine_fixture.py`
restricts clients to the lab gateway and preserves host policy. Build a small
separate, explicitly opt-in read-model browser harness around those patterns; this
harness is now prepared as the opt-in test fixture described below. Its contract is to:

1. Verify the intended isolated VM, ensure the current acceptance fixture has ended,
   create its own private work directory and fresh random schema, and migrate it.
2. Run only a control-plane process on a dedicated loopback port against that schema.
   Do not start/reconfigure the node, helper, object store or guest runtime.
3. Seed a project and owner/operator login, a viewer, a user with no membership and
   an empty second project. Use normal auth bootstrap/password hashing; keep
   passwords, session cookies and CSRF values in owner-only handoff files.
4. Seed coherent fixture-only CP records and references. Prefer the same transition
   helpers used by `publicationFixture` and `publicationRestoreFixture`; their Go
   helpers are test-private and require a harness adapter rather than direct Python
   imports. Seeded verification records demonstrate presentation, not new object
   verification or runtime execution. Every record stays inside the owned schema.
5. Hold the CP server for real desktop/mobile browser checks and CLI reads, then
   stop only its owned process/relay, remove its private credentials and drop only
   its exact schema. Record cleanup and parent preservation separately.

No external backend credentials or real object upload are required. If no enabled
backend is configured, the view must explain disabled publish/restore actions. To
exercise enabled advisory buttons, configure only the existing isolated local test
backend identity; do not connect a worker that could consume the seeded queue.

## Realistic catalog states

Use distinct fixture IDs for parallel examples rather than repeatedly overwriting
a single row. Keep foreign keys and state constraints valid.

| Fixture state | Expected visible result |
| --- | --- |
| Ready offline snapshot, no references | Local available; retained local charge; restore/delete eligibility; offline consistency |
| Ready snapshot with publication or restore reference | Delete disabled with a reference reason; current reference counts |
| Deleted local snapshot with verified/released publication | Local unavailable and charge zero; publication remains visible with its independent remote charge |
| Pending publication, dispatched or undispatched | Remote and staging reservations held; cancel request offered |
| Verified publication before source release | Verified state with staging/source reference still held |
| Released publication | Verified/source export released wording; remote charge remains, staging zero |
| Undispatched canceled publication | Historical admission amount retained in embedded object, current remote/staging amounts zero |
| Canceling/canceled-dispatched publication | Cleanup-required state; remote debt retained; no restore action |
| Local backend and independent-unqualified backend | Explicit scope labels; neither reports off-host durability |
| Pending publication import | Staging charge and reference held; abort offered |
| Abort requested/drained | Holds remain; duplicate abort control unavailable |
| Abort receipt released or import reference released | Import staging charge zero; terminal state shown |

Where the fixture advances a release, update it through the corresponding CP
completion transaction when possible. If a fixture-only SQL transition is necessary,
label it as seeded data and preserve all related reservation/reference invariants.
Never interpret the displayed `released` publication state as deletion.

## Desktop, mobile and CLI scenarios

Use a desktop viewport around 1440×900 and a mobile viewport around 390×844. Capture
screenshots and browser console results without credentials or access-bearing URLs.

- Log in as operator and compare every displayed current amount/count to the GET
  projection. Confirm no horizontal overflow, readable disabled-action reasons,
  visible manual-retention wording, and separation of local availability from
  historical manifest durability.
- Verify hostile snapshot/publication text is rendered literally, not as markup.
- Switch to the empty project during a delayed response. Old project rows must not
  reappear. Log out or revoke membership during refresh; catalog and pending retry
  state must clear.
- Log in as viewer and as a foreign user. The API must reject unauthorized reads;
  the dashboard must not retain another user's previously rendered catalog.
- Exercise a safe undispatched cancellation or a fixture-only restore/abort request.
  Compare the server response and refreshed view; request acceptance is not worker
  completion. Cleanup must remove any newly queued fixture operations with the schema.
- Simulate a lost mutation response after the server accepts it. Retry must send the
  same route and idempotency key, with the current CSRF token, and yield one operation.
- Read the same project with `shapebox user snapshot-recovery --project PROJECT` and
  `shapebox user snapshot-recovery --project PROJECT --json` using a private CLI config.
  Human output must use current projection amounts; JSON must preserve the response.

## Server-side stale-action checks

Fetch a view in which the action is eligible, then change authoritative state before
clicking. Assert the actual API rejects it and the UI reports/refetches the result:

- Add an active transfer reference before snapshot delete: conflict and no delete
  operation or reservation release.
- Complete publication verification before cancel: conflict, with remote charge
  unchanged.
- Disable or replace the backend identity before publication restore: admission
  rejects it; no machine/import reference is created.
- Advance an import beyond unstarted pending state before abort: conflict; normal
  runtime cleanup remains required.
- Remove membership before any action: unauthorized; no mutation.

The projection is deliberately advisory. Browser tests must not treat an enabled
button as a readiness, capacity or authorization guarantee.

## Exit evidence and limits

Acceptance needs executed PostgreSQL tests, real desktop/mobile observations,
CLI/API agreement, stale-action rejection, exact revision verification and owned
fixture cleanup. Existing DOM-mock tests alone are not browser acceptance. This
slice adds no automatic retention, remote GC, live snapshot capture, independent-host
restore or off-host qualification.

## Opt-in CP-only fixture now prepared

The test-only `TestSnapshotRecoveryBrowserFixture` implements the bounded server
scaffold described above. It creates its own migrated schema, actual auth accounts
and TLS listener; its handoff is 0600 and its lifetime is limited to 15 minutes.
The initial catalog is four snapshots and four publications, including a deleted
local copy with a retained released publication, pending cancellation, cleanup debt
and stale-action targets. Import presentation remains covered by the separate
projection tests; this fixture does not pretend to execute an import worker.

First execute its seed contract test against the disposable PostgreSQL configuration:

```sh
go test -race -tags integration ./internal/httpapi \
  -run '^TestSnapshotRecoveryBrowser(SeedContracts|PrivateHandoff)$' -count=1 -v
```

For the browser phase, create a fresh private directory and provide its absolute
path via `SHAPEBOX_RECOVERY_BROWSER_DIR` together with the protected database
configuration. Start the test with a timeout exceeding its internal 15 minute limit:

```sh
go test -tags integration ./internal/httpapi \
  -run '^TestSnapshotRecoveryBrowserFixture$' -count=1 -timeout 17m -v
```

The driver consumes `handoff.json` from that directory. The handoff identifies the
actual origin, login credentials, CA, owned fixture IDs and private control/result/
completion paths. Do not copy it into reports. Control actions are strictly limited
to changing these seeded rows (`hold_snapshot`, `verify_publication`,
`damage_manifests` and `revoke_operator`). No fixture HTTP endpoint is installed.
The driver must confirm API, CLI, desktop, mobile, stale-action and
[damaged manifest](reports/m4-recovery-display-2026-12-14.md) checks before
writing completion. On desktop and mobile the ready snapshot and released
publication must both show a disabled Restore button and explain the
missing immutable initramfs. The driver reports `restore_blocked` after
checking both layouts. The server verifies that neither target acquired a
restore reference, no restore operation was admitted and both reservations
remain charged.

The final history check seeds 1,025 released references for a separate
publication under synthetic fixture operations. The original API must
return a conflict. The paged API and dashboard must show the same 1,024
latest rows in order. The CLI must advertise the same boundary and fetch
the single older import. Refresh must preserve the older window, Latest
must return to the newest window, and selecting another project must
start without a cursor. Completion requires `restore_paging` and an
independent database check of all 1,025 released fixture references.

The server removes credential handoff/control files,
closes its listener and drops only its generated schema. `fixture-result.json` contains sanitized completion and schema
cleanup results. Source compilation or an opt-in test skip is not fixture execution.

## Follow-up measurement queue

Measure fresh generation validation separately from this presentation increment.
Every bounded export/import request currently rehashes the pinned profile artifacts;
a 3 GiB transfer with 8 MiB chunks and 3 GiB of pinned artifacts implies approximately
1.125 TiB of logical validation reads per direction. That is an inferred workload,
not a measured storage-throughput result. Record generation wall time, per-artifact
bytes/hash duration, cancellation response and concurrency using fixed role/operation
labels without IDs, paths or secrets. Preserve fresh full hashing, grant checks
before and after validation, and lease/drain behavior. Metadata caches and sharing
an earlier validation result between requests are not equivalent guarantees.

The published M3 package stays at its reviewed revision. Its driver
precedes the paging receipt and cannot complete this fixture.
The current driver is `scripts/ci/snapshot_recovery_browser.mjs`. After the
handoff exists, run it on the same host as the CP test fixture so its private
control paths resolve locally:

```sh
node scripts/ci/snapshot_recovery_browser.mjs \
  --handoff /absolute/private-fixture/handoff.json \
  --vmctl /absolute/test-build/vmctl \
  --output /absolute/private-output
```

The output directory must already exist with mode0700, and the driver refuses a
preexisting CLI state subdirectory. An optional `--playwright /absolute/module`
selects an already installed Playwright module; the driver installs nothing.
The Mac's bundled Playwright/Chromium was found during preparation. The CP fixture
can run locally using a protected tunnel to the isolated lab test database after
the current acceptance finishes; it does not require moving the browser into the VM.

Browser certificate qualification is explicitly false: the browser accepts only
this literal-loopback fixture's test TLS, while the CLI verifies its supplied CA.
Screenshots and the sanitized result cover seeded data, not runtime execution.
The driver removes its exclusively created CLI state on success or failure; the
server separately reports schema and private handoff cleanup. A successful driver
result is incomplete without the server's cleanup result.

## Executed acceptance — final cleanup-corrected revision

The final run at `b3caa9794f0110c67266c58a02ec34604b82becb` passed actual
desktop/mobile/API/CLI and stale-action checks with driver/server exit 0, final 44
JavaScript tests, and schema/credential/container/configuration cleanup. The 625-file
manifest differs from prior `286cbce` only in the driver and its test file. All Go/
product source is unchanged, so executed PostgreSQL projection/auth and corrected
abort regressions, CLI/vet/build evidence remains applicable. The driver now
propagates cleanup errors; six focused driver tests, including injected browser-close and
state-removal failures, and the fresh actual run were reviewed. Prior runs are archived separately and not substituted for the
final browser run. See [the report](reports/m4-snapshot-recovery-view-2026-11-14.md).

The local loopback PostgreSQL 16 fixture was removed and seven existing local
containers retained their identities. No remote lab access, guest runtime,
host-enrollment acceptance or off-host qualification is claimed.

On macOS use canonical `/private/tmp` paths for CLI state and fixture paths. The
normal CLI guard rejects the `/tmp` symlink spelling. Synthetic integration
receipts must use the database-issued command/request/drain timeline, with explicit
validity assertions, rather than mixing Mac and container clocks. The fixture's
normal configuration prerequisites are satisfied with private ephemeral test files;
production validation is not bypassed.
