# S20 desktop retry after browser exit, 14 December 2026

The dashboard reconnected a waiting viewer after the operator's browser exited. The test exercised the dashboard's automatic seven-second retry independently of the workflow adapter's explicit reconnect. The [gateway test](../../internal/httpapi/desktop_integration_test.go) separately confirmed the same busy response, unused ticket and attachment release with PostgreSQL.

## Browser behavior

The [desktop test](../../scripts/lab/persistent_workflow_browser_desktop_test.mjs) launched two browser processes against the [loopback fixture](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs) at `bd76bce7fa1490fc4407bc75a02fda35abd5ce0a`. The shipped dashboard and noVNC handled the connection. The fixture simulated the control plane, session roles, desktop and node. It can now return the documented [busy close](../operator/stream-close-reasons.md) when requested. Existing tests still exercise the untyped drop.

1. An operator connected in control mode. The viewer requested a desktop in the same project and received WebSocket close code 4409 with reason `attachment_busy`.
2. The viewer dismissed the panel and opened a new one. The second session received the same refusal. Only the operator's stream was attached.
3. The operator's browser exited with control still connected. The waiting dashboard requested one more ticket for the second session and connected in view-only mode. The dismissed session made no further request.
4. Closing viewer access left zero streams and zero retained attachments after the simulated release delay. At most one attachment was live. No ticket or session quota was exceeded. Each browser pair logged exactly two expected noVNC refusal errors and no other page or console errors.

| Linux ARM64 dashboard | From second close to next WebSocket open |
| --- | ---: |
| Chromium 151.0.7922.34 | 7,019 ms |
| Firefox 153.0 | 7,014 ms |

Both checks passed with the cached Playwright 1.62.1 Noble image, Node 24.18.1, an unprivileged user, no external network and all capabilities dropped. The source and dependencies were mounted read-only. These timings describe the retry timer in a local fixture. No latency objective was evaluated. A temporary copy with automatic retries disabled failed at the expected retry notice. The temporary source copies and browser state were removed.

## Go gateway

At `9c59c0e2d8f6c91fa374ad29356602c57454c1cf`, a second project member attempted a view-only connection during an active control stream. The real gateway returned 4409 with the expected reason. The database recorded one live unused viewer ticket and zero consumed viewer tickets. Closing the control socket caused the sole operator attachment to be marked revoked. A new viewer ticket completed the framebuffer handshake. The database now had one used and one unused viewer ticket. Closing that socket also released its sole attachment.

The race-enabled integration case uses a disposable PostgreSQL 16.16 cluster and simulated node and guest transport. It waits for the database to confirm release before requesting the next ticket. The dashboard timer is tested separately.

## Regression results

All 19 default workflow desktop tests and 36 desktop UI tests passed on macOS ARM64 with Node 22.22.3. Native Chromium 151.0.7922.34 recorded 7,019 ms. The full gateway test passed in all six modes with Go 1.27.3 and the race detector. No fixture schemas remained before the cluster was stopped and removed. The stream close and refusal tests and integration vet also passed.

## Reproduction

Install matching Playwright engines and set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database. The default Node run uses Chromium. Set the opt-in below for both engines.

```sh
SHAPEBOX_DESKTOP_LIFECYCLE=1 node --test --test-name-pattern='desktop busy retry' scripts/lab/persistent_workflow_browser_desktop_test.mjs
node --test internal/httpapi/desktop_ui_test.mjs
node --test scripts/lab/persistent_workflow_browser_desktop_test.mjs
go test -p 1 -race -count=1 -tags integration -run '^TestDesktopGatewayOneUseModeAndIndependentRevocation$' ./internal/httpapi
go test -p 1 -race -count=1 -run '^TestStream(Close|Refusal)' ./internal/httpapi
go vet -p 1 -tags integration ./internal/httpapi
```

This extends [desktop lifecycle coverage](s20-browser-lifecycle-2026-12-14.md). L02 and L03 still need installed guest and transport evidence, including real desktop teardown and permission changes.
