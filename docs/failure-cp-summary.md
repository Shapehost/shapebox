# Failure-only control-plane diagnostics

`service_split_smoke.py` records `final_cp_failure_summary` when the run failed and its owned schema was created. Capture occurs before any runtime, service or schema cleanup. It does not change the original error, `passed`, or `cleanup_verified`; it cannot grant typed resource release or successful lifecycle cleanup.

This closes the evidence gap from disk run `service-split-2b2e8f803323`: all 100 writer cycles were verified, but final peer deletion failed and the schema was subsequently removed. The terminal report (`fd43e022cb88a1d9009ab858112811b4d04662d27121311a116398e3d9a720d3`) remains failed. Its final CP state cannot be reconstructed from fixture teardown alone.

The capture uses the existing SQL hook and only fully qualified tables in the generated `node_smoke_<12 hex>` schema. Every section runs in its own read-only transaction, with 1.5-second statement, 250-millisecond lock and 2-second idle transaction timeouts. The existing hook limits each process to 15 seconds and output to 64 KiB. A 20-second admission deadline bounds the sequence (at most 35 seconds including the last admitted hook). Sections are independently observed, explicitly non-atomic, and never described as a consistent transactional snapshot.

Allowlisted fields include machine desired/observed/current-operation state, IDs, generations and identity hashes; typed Stop/Delete and checkpoint operation status and receipt presence; and machine compute/disk, checkpoint disk and cold-source disk holds. Full-table total and held counts accompany at most 32 ordered detail rows per section. Recent checkpoint/stop rows come first. `truncated` explicitly marks incomplete details. JSON sections are capped at 32 KiB and total captured content at 256 KiB. Missing migrations, query failure, invalid shape or budget exhaustion produce constant diagnostic codes and retain other successful sections.

No command, receipt JSON, request payload, raw exec content, DSN, credential or exception text is retained. Failure capture is observational: it neither alters reservations nor repairs or retries lifecycle operations. A capture error never masks the original run failure. Counts describe the owning test schema only, not global infrastructure.

Local validation: `python3 -m unittest discover -s scripts/lab -p test_failure_cp_summary.py` passed six tests, covering failed peer deletion with retained disk hold, partial capture failure and secret suppression, invalid schema/success exclusion, bounds and unexpected payload rejection, deadline/truncation, and capture ordering before teardown. `test_service_split_cleanup.py` remains the existing fixture cleanup regression. Actual PostgreSQL/installed failure capture is pending root review and runtime qualification; this change claims no new disk/network reliability acceptance.

Canonical PostgreSQL integration coverage is prepared as
`go test -tags integration ./migrations -run '^TestFailureCPSummaryCanonicalSchema$' -v`.
It creates a unique owned `node_smoke_<12 hex>` schema, applies the actual complete
migration plan, seeds a stopped peer with pending deletion and retained typed
holds, and executes all seven Python-generated SQL sections over a bounded JSON
lines bridge. Python receives no database credentials. Assertions cover actual
column compatibility, operation states, machine/checkpoint/cold-source hold
counts, payload exclusion and unchanged reservations. Checkpoint collection
operation/status/receipt presence is included alongside suspend/resume/abort.
The test compiles locally but skips without the isolated test database variable;
actual PostgreSQL execution remains pending. No runtime acceptance is claimed.

Actual PostgreSQL execution subsequently passed at exact source
`f9a8ef77b6d625fc3c7082f9ba40645e59b065fe`: canonical integration test 0.82s,
package 0.990s, with all seven sections successfully captured from the real
migrated schema and seeded failed-peer/hold assertions satisfied. Root reviewed
the capture and integration test at that revision without blocking findings.
Private log:
`/Users/cristian/.local/share/agents-cloud-tools/failure-summary-pg-f9a8ef7.log`.
This supersedes the pending PostgreSQL statement above. Installed failed-run
capture and fresh disk/network reliability acceptance remain separate gates.

The canonical PostgreSQL test no longer needs a Python interpreter. The seven
statements `capture()` generates are pinned in
`scripts/lab/testdata/failure-cp-summary-statements.json` (with their allowlisted
field names), and `test_failure_cp_summary.py` fails unless the generator's output
matches that oracle byte for byte; regenerate it with
`FAILURE_CP_SUMMARY_WRITE_ORACLE=1 python3 -m unittest discover -s scripts/lab -p test_failure_cp_summary.py`.
`TestFailureCPSummaryCanonicalSchema` executes the oracle statements directly in
Go against the migrated owned schema and applies `capture()`'s section shape,
count-key, row-column, row-limit, byte-limit and scalar rules before the same
lifecycle, hold, payload-exclusion and unchanged-reservation assertions. Together
the two suites still prove the actual generated SQL against the canonical
migrations; this removes an environment dependency and claims no new runtime
acceptance.
