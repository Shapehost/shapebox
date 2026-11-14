# M4 snapshot and recovery visibility — 2026-11-14

Status: bounded local CP/API/CLI/browser acceptance passed at final product source
`b3caa9794f0110c67266c58a02ec34604b82becb`. Root reviewed the cleanup fix and the
fresh driver and server processes both exited 0. The [final source manifest](evidence/m4-snapshot-recovery-view/final/source-manifest.json)
records 625 files. Comparing it with the prior `286cbce` manifest shows only the
browser driver and its test file changed; all Go/product source is unchanged, so
prior PostgreSQL, CLI, vet and build evidence remains applicable. This advances
M4-05; full M4 and the original M0–M7 gates remain open.

## Product behavior

The dashboard and `vmctl user snapshot-recovery --project PROJECT` expose snapshots,
publications and publication-backed imports. The CLI defaults to readable output;
`--json` preserves the additive API projection. Existing snapshot/publication
response formats and mutation routes remain unchanged.

`GET /v1/projects/{project}/snapshot-recovery` reads a bounded catalog in one
repeatable-read transaction. Active project owners, admins and operators can read
it; viewer, foreign-project and disabled-user requests are rejected. Responses
are not cacheable. Current reservation amounts and release timestamps come from
reservation/reference rows, independently of embedded historical admission amounts.

The view distinguishes offline consistency, historical manifest durability, current
local availability, active references and current local/remote/staging reservations.
Recovery actions retain server-side admission checks, CSRF protection and exact-key
retry. Eligibility is advisory, not authority or a capacity/readiness guarantee.

Retention is manual; there is no automatic expiry or new remote GC. A released
publication means verification followed by source-export release, not remote
object deletion. Its remote charge may remain. Local deletion does not erase a
verified publication. Cancellation/import-abort requests retain holds until their
respective cleanup completion. Local and independent-unqualified storage never
claim off-host durability; live capture remains unavailable.

Final review identified swallowed cleanup errors in the prior driver. The correction
now propagates cleanup failure and has injected-failure unit coverage. A fresh
browser acceptance run completed after the correction; the earlier run and failed
attempts remain separately archived under `pre-cleanup-fix`.

## Executed checks

A fresh private loopback PostgreSQL 16 container on local Colima supplied isolated
schemas. No existing application database or remote lab VM was used.

| Check | Observed result |
| --- | --- |
| New PostgreSQL projection/authorization suite | Passed: machines 2.683s, HTTP 2.559s, including current charges, local deletion with retained publication, import-abort holds, HTTP isolation and browser seed contracts |
| Adjacent publication/snapshot mutation regressions | Cancellation-versus-verification, undispatched cancellation, concurrent deletion/admission and local restore-reference tests passed; abort fixture ordering failure was corrected and rerun separately |
| Corrected abort regressions | All three passed in 3.147s, including drain/release, old-start winner and transaction rollback/start race |
| CLI/userclient tests | Passed in 0.380s/4.093s |
| JavaScript tests | Prior 41/42 passed; final 44 passed, including cleanup-failure coverage |
| Vet and builds | Affected integration-tagged vet, native CLI build and Linux build artifacts completed successfully |
| Actual desktop/mobile/API/CLI driver | Final driver/server both exit 0; all completion flags true; server fixture 11.79s, package 12.131s |

Logs retain distinct runs: [focused tests](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/focused-tests.log),
[corrected abort tests](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/abort-regressions-corrected.log),
[client/UI/vet/build](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/client-ui-vet-build.log) and
[final JavaScript tests](evidence/m4-snapshot-recovery-view/final/final-js.log).
The focused log includes an earlier adjacent abort failure; it must not be read as
an all-green invocation. Its affected tests subsequently passed in the corrected log.

## Real browser and CLI evidence

The CP-only fixture used actual migrations, authentication, HTTP handlers and TLS.
Four snapshots and four publications were explicitly seeded presentation records;
no node/helper, guest or object-store worker ran. The driver checked desktop and
mobile layout, literal rendering, current amounts and reference counts, deleted
local availability, released-publication wording, cleanup debt, empty-project
clearing, membership revocation, viewer/foreign denial and CLI human/JSON agreement.

A safe undispatched cancellation was accepted, its reply deliberately dropped,
and the identical request retried. Stale delete/cancel actions reached real mutation
handlers and were rejected after the designated fixture state changed. The
[driver result](evidence/m4-snapshot-recovery-view/final/browser-result.json) records all
API, CLI, desktop, mobile and stale-action checks completed.

- [Desktop screenshot](../../output/playwright/snapshot-recovery-2026-11-14/final/desktop.png)
- [Mobile screenshot](../../output/playwright/snapshot-recovery-2026-11-14/final/mobile.png)
- [Server execution log](evidence/m4-snapshot-recovery-view/final/browser-server.log)

Browser certificate qualification is explicitly false for the literal-loopback test
TLS; CLI CA validation passed. TLS handshake noise is retained in the server log
and is not presented as certificate qualification. These results establish the
seeded CP/view flow, not a fresh guest restore or off-host durability result.

## Retained failures and corrections

1. Initial projection tests failed during a shared synthetic snapshot completion,
   before reaching projection code. PostgreSQL's command timestamp and the Mac test
   clock differed. The fixture now derives completion time from the issued command
   and explicitly validates the synthetic result. [Initial failures](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-clock-fixture-tests.log).
2. Abort test receipts similarly mixed clocks. Their final helper uses the returned
   lifecycle state and places removal after both request and drain, with explicit
   validity/order assertions. Production checks were not weakened. [Intermediate
   drain-order failure](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-drain-order-tests.log).
3. The first browser fixture omitted configuration prerequisites. It now creates
   private ephemeral test files that satisfy normal configuration validation; no
   production validation bypass was added. [Failure](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-fixture-config.log)
   and [cleanup](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-config-cleanup.json).
4. An earlier driver attempt failed; its server reported incomplete acceptance and
   cleaned its schema/private files. [Server log](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-browser-server.log)
   and [cleanup](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-driver-cleanup.json).
5. A CLI login attempt used the macOS `/tmp` symlink spelling. The private-path
   contract correctly rejected it. The successful run used canonical `/private/tmp`
   paths; the path guard was preserved. [Sanitized failure](evidence/m4-snapshot-recovery-view/pre-cleanup-fix/failed-cli-path.json)
   confirms browser and owned CLI-state cleanup.

6. Final review found swallowed driver cleanup failures despite successful cleanup
   in the earlier run. The corrected driver was tested with six focused driver tests, including injected
   browser-close and state-removal failures and rerun successfully. Its owned CLI state was absent after
   completion, and both processes exited 0. Prior completion files were not reused
   as final-revision evidence.

## Cleanup and preservation

The final successful [fixture result](evidence/m4-snapshot-recovery-view/final/fixture-result.json)
confirms completion, schema cleanup and credential-file cleanup. The
[environment cleanup record](evidence/m4-snapshot-recovery-view/final/cleanup.json) records
PostgreSQL 16.15, no remaining owned schemas, removal of the owned container and
private database configuration, and identical before/after identities for seven
existing local containers. No remote lab access or remote-parent mutation occurred.
This is local preservation evidence, not a new remote-parent health check.

Root inspected the prior desktop/mobile images and confirmed the final images use
the unchanged UI. The host-enrollment section is incidental to the page; no host
enrollment acceptance is claimed. Only sanitized logs/results/source hashes and
reviewed screenshots were archived.
Passwords, session files, handoff/control files, private configuration, signing keys
and database credentials were excluded.

## Remaining gates and next work

M4-05 remains in progress: this qualifies bounded manual-retention and recovery
visibility, not every retention feature or live-capture gate. Automatic retention,
remote GC, independent-host/source-unavailable recovery and qualified off-host
storage remain open. Full M4 and M0–M7 acceptance remain open.

Next measure fresh generation-validation cost: generation wall time, per-artifact
hash bytes/duration, cancellation and concurrency with fixed low-cardinality labels.
Preserve fresh full-byte verification, grants before/after validation and lease/drain
semantics. The inferred 1.125 TiB logical artifact reads per 3 GiB transfer direction
is a source-derived workload estimate, not a measured device-throughput result.
No metadata or cross-request verification cache is justified by this UI acceptance.
