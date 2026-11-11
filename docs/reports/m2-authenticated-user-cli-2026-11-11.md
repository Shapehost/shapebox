# Authenticated user CLI verification — 11 November 2026

Final [run service-split-12e4e511fc13](evidence/m2-user-cli/service-split-12e4e511fc13.json) passed with verified cleanup and all 260 [source hashes](evidence/m2-user-cli/tested-source-sha256.json) matching. The [CLI receipt](evidence/m2-user-cli/user-cli-receipt.json) records completed acceptance and a closed response-loss proxy. This verifies the bounded authenticated CLI workflow, not full M2.

## Actual CLI acceptance

A lost accepted mutation response replayed the exact machine and operation. A third CLI process returned the cached result without another POST. Two networked machines reached running. Cold start advanced to generation 2 while preserving guest root/data markers. Running Delete preserved the peer's boot identity, network and markers. Viewer mutation and cross-project read access were denied. Both machines were deleted, reservations released and logout completed.

These operations use the existing authenticated HTTP lifecycle contracts, not a separate CLI execution path. Protected request envelopes preserve exact identity across process restart; current permission checks still gate cached-result disclosure.

## Validation and platform boundaries

The [initial focused tests](evidence/m2-user-cli/initial-focused-tests.log) passed userclient race in 1.219 s and vmctl race in 1.048 s. Their CLI source hashes are unchanged in the final run. Vet and Linux/Darwin builds passed. The full run's shell tests/builds passed before entering the harness. A transient SSH reset lost stdout polling, but authoritative remote receipts completed; no run restart or rerun was needed to manufacture output.

The [native Darwin storage check](evidence/m2-user-cli/native-darwin-storage.json) verifies native file-permission behavior only, not Darwin network/lifecycle acceptance. [Earlier read-only TLS API checks](evidence/m2-user-cli/initial-live-api.json) remain separate from the final mutation workflow.

## Cleanup and parent observation

The [parent comparison](evidence/m2-user-cli/parent-preservation.json), 11:49:52→12:06:00, retained the same containers and firewall, with all 54 baseline services still running. `systemd-timedated` was additionally active at 12:05:59 UTC. Cause is unknown and no parent mutation was performed. Baseline services were preserved, but the complete active-service set was not identical.

The response-loss proxy closed and the harness reports cleanup verified. Exact final review and PR are handled by the root integrator. Operation SSE is a separate worktree/increment; active-fleet qualification renewal, user guest access, broader profiles/two-host scheduling and original M0/M1/M3–M7 gates remain open. See [architecture](../architecture/authenticated-user-cli.md).
