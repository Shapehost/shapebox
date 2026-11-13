# Browser terminal — 13 November 2026

Status: initial source checks passed; the first actual browser attempt was deliberately ended incomplete with cleanup verified. Bounded browser functional checks passed in attempt 4; its surrounding runtime fixture failed during package-index download and cleanup was verified. The separate candidate-only runtime recheck passed; bounded PR #57 acceptance is ready for final review on `codex/browser-terminal`, based on merged [PR #56](https://github.com/ccycv/agents-cloud/pull/56), commit `2e0b1f53764286b5e814de2107d49d76afe43764`. Full terminal failure qualification is not claimed. The [relay report](m3-terminal-websocket-relay-2026-11-13.md) supplies the prior transport evidence, separately from this increment.

Final product source `2f82` was reviewed with no blocking findings and passed all 58 JavaScript tests. The browser and separate runtime evidence below establish bounded functionality; they do not close the remaining terminal failure or milestone gates.

## Scope and acceptance

Integrate pinned, same-origin xterm.js rendering with the existing cookie-authenticated gateway and one-use attachment tickets. Retain the exact terminal, open identity and guest epoch across reconnect; creating a replacement shell requires an explicit separate action. Terminal input, output, tickets and leases must not be logged or persisted by the browser controller.

Input and resize share one ordered mutation sequence. Bound input batching and queue size, serialize requests, and advance the output cursor only after rendering completes. A ring-buffer gap must produce a visible loss notice. Slow rendering may result in such a gap; this is not a claim that the guest producer is blocked.

An UNKNOWN outcome freezes mutations. No automatic retransmission or new-sequence retry is permitted. Explicit user recovery can consider only the exact retained bytes or geometry and original sequence, after checking the same terminal and epoch and fresh guest sequence evidence. If evidence cannot safely resolve the attempt, report uncertainty without sending replacement input or opening another shell.

Acceptance must cover actual typing, Unicode, resize, exit, reconnect and exact-retry side effects; bounded paste/output and gap behavior; logout, project change, revocation and cold-incarnation fencing; stale callback suppression; desktop and 390-pixel mobile layout; and complete cleanup. Risky hyperlink/clipboard integrations remain disabled. Passive rendering and keepalives are not future machine-idle activity; existing guest-shell idle and absolute lifetime limits are distinct.

## Validation

Product revision `fe6647bd32010788ad7f874e8c1892c151a821fa` was reviewed with no blocking findings. All 55 JavaScript tests passed. HTTP race/integration checks passed in 20.234 seconds; vet, four Linux binaries, Darwin `vmctl` and the lab client build passed. All 428 compiled/harness source hashes matched the lab snapshot.

The embedded dependencies are pinned to xterm.js 6.0.0 and fit addon 0.11.0. The npm vendor check passed and the audit reported zero vulnerabilities at validation time. Synthetic desktop (approximately 1280 pixels) and 390-pixel mobile panel checks found no horizontal overflow. An initial CSP failure blocked generated terminal styles; the correction narrowly permits `style-src-elem 'self' 'unsafe-inline'`, while script sources remain restricted to self. These synthetic checks are not actual guest-terminal browser acceptance.

Candidate `HNV89aZ3` built in 84.534 seconds with guest SHA-256 `de73feaf9c593a78559e8037f6549a32cbd3fa42fd31b653bc1402777b7c619b`. This is one build, not a new reproducibility pair. The first actual browser fixture completed cleanup, but did not establish acceptance; the next run will use the controller revision described below. The guest image is unchanged. Prior transport tests and the prior actual relay run do not establish this browser integration's behavior. Process-crash recovery, multi-gateway operation, desktop access and the remaining M0–M7 requirements remain open.

## Recorded validation commands

- `node --test internal/httpapi/assets_test.mjs internal/httpapi/terminal_controller_test.mjs internal/httpapi/terminal_ui_test.mjs`: 58 tests passed on the final product source.
- `go test -p 1 -race -tags=integration -count=1 -timeout=5m ./internal/httpapi`: passed with real PostgreSQL, 20.234 seconds.
- `go test -p 1 -race -count=1 -run 'TestTerminalAssetsUseSameOriginBoundary|TestPublicPageHasNoInlineScripts' ./internal/httpapi`: final asset checks passed, 1.021 seconds.
- `go vet ./internal/httpapi`: passed. `CGO_ENABLED=0 go build` passed for `./cmd/node-agent`, `./cmd/vmctl`, `./cmd/control-plane`, `./cmd/guest-agent` and `./scripts/lab/terminal-relay-client`; `GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/vmctl` also passed.
- `npm run check --prefix tools/terminal-assets`: pinned vendor integrity passed.
- `python3 scripts/lab/service_split_smoke.py --linux-product-candidate /var/lib/agents-cloud/linux-images/candidate-HNV89aZ3 --browser-terminal`: attempt 4 passed its browser substage; the later package update timed out. The separate runtime recheck omits `--browser-terminal`; its result is recorded separately below.

## First actual attempt and follow-up

Attempt `9cc1b815925d` used source `fe6647b` with 428 matching hashes. The browser connected, but the initial driver used `keyboard.insertText`, which did not feed xterm input in screen-reader mode; inspection of the pinned input-event guard confirmed this driver mismatch. Switching to actual keyboard typing exposed per-keystroke queue latency: sending 17 characters exceeded a 30-second wait. Root deliberately submitted an incomplete, all-false acceptance receipt so the fixture could exit cleanly. Cleanup passed; this was not a full product pass or an unobserved timeout. No actual browser acceptance is credited.

Two preceding harness setup errors were also resolved: an overly long temporary SSH socket path and an unavailable bundled Chromium executable. The harness used a shorter socket path and installed Chrome. These are tooling issues, not product behavior failures.

The controller now coalesces adjacent unsent input into batches of at most 4 KiB, preserving the exact in-flight bytes and resize ordering boundaries. That revision advanced to attempt 2 below; it did not establish actual browser acceptance.

`attempt1-parent-preservation.json` records unchanged current parent containers, services and firewall during this attempt. This preserves that observation window, without asserting that older historical baseline drift was restored.

## Second fixture hold and geometry correction

Attempt `bbcf84b71a60` at revision `9b68dd0` was deliberately ended incomplete before browser QA. Source review confirmed that initial and reconnect fitting occurred while disconnected, leaving the guest at its default 24 rows by 80 columns. Cleanup passed and 428 source hashes matched. `attempt2-parent-preservation.json` records unchanged current parent containers, services and firewall during this window. No browser execution or acceptance is credited to this attempt.

The UI now explicitly sends its fitted rows and columns once on each connected transition, suppresses duplicate fit/resize requests, and avoids repeated notice-driven focus changes. All 58 JavaScript tests passed; focused asset checks passed in 1.021 seconds and the control-plane build passed. The final actual rerun is recorded below. Image `HNV89aZ3` remains unchanged; source and browser validation of the new controller are separate gates.

## Third actual attempt: partial browser behavior, reconnect unqualified

Run `8059d37cb3ce` used source `2f82`. Actual browser typing, Unicode paste, desktop rendering, 390-pixel mobile geometry (20 rows by 31 columns) without horizontal overflow, and Ctrl-C passed. These are partial observations, not completed terminal acceptance.

Reconnect was not qualified. An early attachment race was observed; a later connection reattached but received an uncertain response. Prolonged debugging exceeded 60 seconds, so shell expiry is a possible explanation, not a confirmed cause. Root deliberately submitted an incomplete receipt; the harness exited with status 1. Collected evidence verifies cleanup and 428 exact source hashes. `attempt3-parent-preservation.json` records unchanged current parent container and service arrays and firewall.

Attempt 4 ran the same source `2f82` and unchanged guest image with a continuous script and a 9-second disconnect pause. There are no new product changes. Its browser observations and remaining boundaries are recorded below. The previous two incomplete attempts remain retained above.

## Fourth attempt: bounded browser functional checks passed

Run `service-split-3965280432b3` uses the same source `2f82`. The [browser assertion receipt](evidence/m3-browser-terminal/attempt4-browser-assertions.json) records all 13 actual browser checks passing. A scripted 9-second disconnect preserved the same shell working directory and environment. Mobile geometry was 20 rows by 33 columns and desktop geometry 22 rows by 95 columns, without horizontal overflow. Ctrl-C, escape-sequence handling, close, project/logout teardown and viewer denial (HTTP 403) passed. Desktop and mobile screenshots were visually reviewed.

The initial stage-A typing action timed out with no visible characters. Retrying after explicitly focusing xterm's textarea passed in 4.431 seconds. This driver failure is retained; the run does not establish a latency SLO or native IME behavior. Browser console observations were limited to expected 401/403 responses and a verbose form hint, with no runtime or CSP error observed.

The browser, tunnel and private browser credential were cleaned up. The surrounding runtime fixture subsequently failed: package-update sequence 14 fetched the main index successfully, but sequence 15 timed out fetching the approximately 15 MB `noble/universe` index. The failed sequence evidence is retained. Cleanup was verified, all 428 source hashes matched, and current parent containers, services and firewall were unchanged.

Browser success remains valid, but the full attempt did not pass. Root started a fresh candidate-only acceptance run against the same `2f82` source and image, without a browser hold, to check the surrounding package installation, cold restart and deletion workflow. No product changes were made. Its successful outcome is recorded separately below; the two results do not constitute a single combined-run pass. Broader failure qualification and full M0–M7 acceptance remain open.

## Separate candidate-only runtime recheck

Run `441ed1b29af3` passed in 376.681251 seconds with cleanup verified and 428 matching source hashes, using the same product source and guest image without the browser hold. All 31 execs completed successfully. Package installation, root/data preservation across cold restart, unchanged peer state, deletion of both guests, reservation release and unchanged source images passed.

[runtime-recheck-parent-preservation.json](evidence/m3-browser-terminal/runtime-recheck-parent-preservation.json) records identical current containers, services and firewall from 13:55:39.509734 to 14:02:27.674646 UTC. This result qualifies the surrounding runtime workflow separately from attempt 4's 13 passing browser checks and package-download failure. It does not rewrite the failed attempt or claim a combined-run pass.

[PR #57](https://github.com/ccycv/agents-cloud/pull/57) is ready for final review of this bounded scope. Next acceptance is accurate shell-ended/idle-expiry UX, followed by explicit owned-process crash scenarios. Native IME, latency SLOs, broader terminal failure qualification, desktop and full M0–M7 acceptance remain open.
