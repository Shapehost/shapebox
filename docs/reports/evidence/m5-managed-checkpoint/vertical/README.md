# Installed vertical evidence archive

Attempt 2 and 3 terminal results are curated projections of the original JSON, retaining observed checkpoint cycles, typed deletion receipts, outcome/cleanup status and source/binary pins. They are not byte-identical copies. `archive-index.json` records original and archived hashes separately; logs are normalized to one final newline. Full source-file hash inventories are included without source/config contents.

Both attempts remain failed. Separate maintenance cleanup/network/teardown receipts do not replace their original outcomes. No private configuration, DSN, password, signing key, ticket, session or complete runtime metadata tree is included.

Attempt 4 has no terminal result. Its interruption receipt was captured while ACPI recovery was still pending; it is a historical observation, not the final recovery outcome. The report records the subsequently observed scoped reset. Its source inventory is retained. Parent snapshots contain only actual observed container/service/firewall fields; `parent-comparisons.json` recomputes equality for each named interval rather than copying older preservation booleans. All four archived interval comparisons match in those three fields.

`vertical-build.log` is corrected Linux validation at source 024ae80; `shutdown-preflight-attempt1-vertical-build.log` preserves the prior failed fixture run. Neither substitutes for a normal installed end-to-end teardown pass. Attempt 5 subsequently passed normal cleanup; its curated result and exact source/build/runtime evidence are archived separately.

The attempt 4 quarantine summary records a manual lab-only move of owned installation paths. Runtime/work/schema and old holds remain retained; both runtime recovery and normal cleanup are explicitly false.

Final attempt 5 passed in 370.159787s. Earlier attempt 4 quarantine and old-boot ownership remain unresolved; final fresh-run cleanup does not include those retained paths.
