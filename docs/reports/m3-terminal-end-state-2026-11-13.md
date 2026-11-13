# Terminal end-state and idle UX — 13 November 2026

Final product `c882a24ef481502fb11b2aaacb28c6cd1acbcf92` passed reviewed source checks and bounded browser end-state acceptance in run `182c6da4c02c`. The combined run passed in 688.382777 seconds with final cleanup verified and 428 matching source hashes. PR #58 is ready for final review of this bounded scope. Branch `codex/terminal-end-state` follows merged PR #57 (`3a7fa56`). Full M0–M7 acceptance remains open.

## Current bounded result

The [final browser receipt](evidence/m3-terminal-end-state/final-browser-assertions.json) records all 15 checks passing. Additional checks confirmed detached exit status 23 without automatic replacement, five consecutive natural-exit-17 cycles, and closed proof after 91.7 seconds detached beyond the configured idle limit. No shell was automatically created. The [metadata observation](evidence/m3-terminal-end-state/final-natural-exit-metadata.json) found seven closed sessions and one open session, the current idle-test shell, after the natural-exit cycles.

Typing completed in 4.531 seconds as a functional observation, not a latency SLO. The expired-state screenshot was visually reviewed. Console output contained expected 401/403 responses and a verbose form hint only. Browser, tunnel and private credentials were cleaned up; the surrounding runtime also completed successfully as recorded below.

Only valid identity-bound closed/exited evidence establishes an ended shell. UNKNOWN, disconnect and denied authorization do not. Metadata closes after an empty ended read has been successfully delivered, preserving final buffered output and releasing live-session quota. New terminal creation remains explicit. Authorization closure is distinct from process-cleanup proof.

## Final source validation

Revision `c882a24` was reviewed with no blocking findings. All 62 JavaScript tests passed. Final HTTP race/integration passed in 23.337 seconds; vet, control-plane, lab-client and Darwin CLI builds passed. Earlier four-Linux-binary builds cover unchanged guest, node and vmctl code. All 428 source hashes matched the final snapshot. Existing image `HNV89aZ3` remains unchanged.

Commands used:

```sh
node --test internal/httpapi/assets_test.mjs internal/httpapi/terminal_controller_test.mjs internal/httpapi/terminal_ui_test.mjs
go test -p 1 -race -tags=integration -count=1 -timeout=5m ./internal/httpapi
go vet ./internal/httpapi
CGO_ENABLED=0 go build -o /opt/agents-cloud-lab/terminal-end-state-bin/terminal-relay-client ./scripts/lab/terminal-relay-client
CGO_ENABLED=0 go build -o /opt/agents-cloud-lab/terminal-end-state-bin/control-plane ./cmd/control-plane
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o /opt/agents-cloud-lab/terminal-end-state-vmctl-darwin ./cmd/vmctl
```

The actual lab harness uses the existing isolated two-guest candidate/browser workflow, with PostgreSQL environment loaded from the protected file without printing its values:

```sh
python3 /opt/agents-cloud-lab/terminal-end-state-source/scripts/lab/service_split_smoke.py --linux-product-candidate /var/lib/agents-cloud/linux-images/candidate-HNV89aZ3 --browser-terminal
```

The combined runtime receipt passed; process-crash qualification is not inferred from browser assertions.

## Combined runtime result

Final run `182c6da4c02c` passed in 688.382777 seconds. All 15 browser assertions and 31 execs passed. Package installation and root/data state survived cold restart; peer state was preserved, both guests were deleted, reservations were released and source images remained unchanged. Cleanup was verified with 428 matching source hashes.

The [final parent comparison](evidence/m3-terminal-end-state/final-parent-preservation.json) covers 14:19:57.463846–14:34:24.208060 UTC and records unchanged current containers, services and firewall. This final combined success does not erase the earlier package-download failure retained below. The browser idle and natural-exit checks do not establish browser absolute-lifetime expiry behavior.

## Remaining gates

Next qualify an owned control-plane crash, followed by node-relay, guest-agent and helper crashes separately, with exact identity, UNKNOWN/no-duplicate input, cleanup and resurrection checks. Actual browser absolute-lifetime expiry, native IME, latency SLOs, desktop and full milestone acceptance remain open. Guest-shell idle and future machine-idle accounting are separate; passive viewing must not implicitly extend machine lifetime.

## Historical validation and attempt 1

All 62 JavaScript tests passed. The initial HTTP race/integration run passed in 24.654 seconds, but subsequent review found a maintenance-cancellation race: closing authorization state could cancel the stream before its final result reached the browser. The implementation now writes that result before `CloseTerminal`. The final affected HTTP race/integration run passed in 23.128 seconds. Vet, four Linux binary builds, Darwin CLI and lab-client builds passed; all 428 source hashes matched the lab snapshot.

Existing guest candidate `HNV89aZ3` matches the rebuilt guest binary, so no image change is needed. At that revision, actual browser acceptance had not yet run. Its required 15 checks add natural exit and expired reconnect; the driver separately exercises an exited shell while detached and reconnect with exit status 23. Those checks subsequently ran as recorded below. The corrected source race was resolved before live execution and is retained here as review history.

### Earlier actual run

Run `0c1bf33ac912` uses source `911d6e5`. Partial browser observations passed: typing completed in 4.782 seconds, Unicode and desktop geometry 22 rows by 95 columns; mobile geometry 20 rows by 33 columns without horizontal overflow; Ctrl-C; a 9-second reconnect preserving working directory and environment; escape handling and close.

A shell that exited with status 23 while detached returned validated exited/closed evidence on reconnect. Input controls were disabled, zero automatic replacement terminals were created, and starting a new terminal remained an explicit action. Connected shell exit with status 17 also passed. The detached idle check subsequently passed after more than 72.4 seconds: validated closed evidence was returned and no terminal was automatically created. All 15 browser checks passed on `911d6e5`, along with the extra detached-exit-23 check. Console output contained only expected 401/403 responses and a verbose form hint. The browser, tunnel and private credentials were cleaned up; the surrounding post-browser runtime subsequently failed on the package download described below. The typing observation is not a latency SLO.

### Subsequent metadata-quota correction

Before merge, review found that a naturally ended shell could leave terminal metadata open and consume its live-session quota. The correction closes metadata only after an empty ended read has been successfully written, ensuring the final buffered output has drained first. A new PostgreSQL/WebSocket regression accompanies this change.

Final Go checks were subsequently run from the separate `terminal-end-state-source` source path, preserving the original fixture and its source. The successful browser observations above bind revision `911d6e5`; they do not establish validation of this subsequent patch. The corrected source and its later browser checks are recorded above. Process-crash qualification remains open.

## Attempt 1 runtime outcome and regression-fixture correction

The full runtime portion of `0c1bf33ac912` failed at package-update sequence 15 while fetching the approximately 15 MB universe index. Cleanup was verified and all 428 source hashes matched. The parent comparison from 14:10:28.368794 to 14:19:57.463846 UTC found unchanged current containers, services and firewall. The 15 browser checks remain valid for the earlier source, before the natural-exit metadata-quota correction; the whole run did not pass.

The new drained-output regression initially failed because its test reused a decoded result structure. JSON omits an empty data field, so decoding into that structure retained bytes from the previous response. Resetting the test result before decoding fixes this fixture error. The retained `drained-test-initial-failure.log` also contains a cleanup deadlock whose cause is unconfirmed. Neither observation is presented as a confirmed product end-state failure. Final checks subsequently passed.

