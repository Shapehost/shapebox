# Warm file cleanup evidence

Installed acceptance passed at source `57dd1cf7b1be2edb9cff2d436d8b114678d9b79f`, run `service-split-d5b51cbf1b94`, in 429.074301 seconds with normal cleanup verified. This is a bounded single-host lab result, not full M5 or off-host storage qualification.

- `accepted-runtime`: original guest report, command, five binary pins, 1105-file source manifest, Linux checks, final guest state, and immediate parent snapshots. Two real partial-stage/writer checkpoint cycles, historical release, successor preservation, and normal typed cleanup passed.
- `runtime-attempt-1`: original pre-Suspend failure at `03263e5`; oversized WebSocket message in the lab client. Normal cleanup passed.
- `runtime-attempt-2`: original post-Suspend client-join failure at `cd174e4`; normal cleanup failed and retained ownership. `guest-report/warm-maintenance-attempt2` records separate signed maintenance. Original result unchanged; fixture schema disposal is not CP lifecycle-release proof.
- `foundation-41f8c2f`: actual Linux Go1.27.3 focused race/vet, 1100 source files verified. The nodeclient selection ran no tests and is compilation-only; five other packages executed named tests.
- `linux-regression-9d078dc`: actual Linux interrupted-stage/same-basename successor and control-disconnect regression, 1101 source files verified; vet passed.
- `postgresql-validation.json`: timings/selectors from root's actual isolated PostgreSQL checks, not a raw subprocess transcript. `local-pg-cleanup.json` proves the owned container/config removal and preservation of eight preexisting containers.

The client has no per-chunk protocol acknowledgment: guest inspection proves staged bytes. Old release replay during a successor is CP terminal-receipt replay; helper busy protection has source tests. No lost-reply injection is claimed. Generic first-cycle `exact_key_replay` remains false in the original report; the custom strategy independently asserts same-key Suspend/Resume replay, while the generic second-cycle replay also passes. Original evidence is not rewritten to normalize those fields.

Parent preservation compares immediate snapshots, not historical-baseline flags. Raw logs are retained as generated. `archive-index.json` indexes every evidence file other than itself.
