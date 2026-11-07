# Machine command delivery verification — 7 November 2026

Final live run `service-split-9b2961ce0430` passed with verified cleanup after the inbox-directory parent-fsync retry fix. All 183 final source hashes match the tested VM files and local working tree. Exact-commit review and PR remain pending. This verifies command delivery and durable receipt, not execution.

The scope is an immutable shared command envelope, current-authority mTLS delivery, historical exact acknowledgement and explicit `receive-command` with durable bounded inbox before ACK. Acknowledgement remains `assignment_received` with `executed: false`; observed machine state remains pending. See [design and acceptance](../architecture/command-delivery.md).

The separate read-only parent observation at 08:44:53Z preserved eight baseline container identities and normalized firewall rules. The existing rtkit discrepancy remains at 54/55 baseline services; uuidd and a separate Askio validation service were additionally observed. No parent changes were performed. This observation is not evidence that the pending command-delivery increment passed.

Final result and tested-source manifest are retained under `evidence/m2-command-delivery/`; their revision binding is distinct from the initial run. Persistent tenant lifecycle and full M0–M7 gates remain open.

## Interim validation and review finding

Initial race suites passed: machines 20.946 s, HTTP 4.151 s, nodeclient 2.871 s and cmd/node-agent 1.012 s. The migrations suite initially failed `TestTemporaryLedgerCannotShadowSelectedSchema` because an assertion expected version 109 while its fixture used 99. After correcting that test typo, migrations race passed in 6.481 s; vet passed. This was a test-fixture mismatch, not a passing migration run.

Initial live run `service-split-37aeca0a743b` passed with cleanup, with initial manifest/evidence retained under `evidence/m2-command-delivery/`. Review then found that retry after an interrupted inbox-directory creation could skip parent-directory fsync. The client owner fixed this durability gap and added regression coverage before final verification.

## Final verification

After the parent-fsync fix, nodeclient race tests passed in 3.435 s and cmd/node-agent in 1.012 s; vet passed. The machines (20.946 s), HTTP (4.151 s) and corrected migrations (6.481 s) results cover source unchanged by that fix. Final live `service-split-9b2961ce0430` reports `passed: true` and `cleanup_verified: true`. Initial `service-split-37aeca0a743b` remains a separate pre-fix result.

The fresh 08:51:20.333125Z parent comparison preserved eight baseline container identities and normalized firewall rules. The rtkit discrepancy remains: 54/55 baseline services running. uuidd and the separate Askio validation service were additionally observed; no parent changes were performed.

The increment is verified pending exact-commit review and PR. Machines remain observed pending; ACK is assignment receipt with no execution. Persistent Linux lifecycle/reconciliation and the full M0–M7 goal remain open.
