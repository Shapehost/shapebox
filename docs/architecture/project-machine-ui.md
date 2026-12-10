# Project machine discovery and lifecycle UI

Branch `codex/project-machine-ui` follows concurrent-runtime [PR #38](https://github.com/Shapehost/shapebox/pull/38), merged `5f8f427bc7c097abf71aceae267e9aaca04d1e43`, reviewed `c4f9ac636c9f332f280d700aa86be7dbdd7a60e8`. Final run9cf7909a5d43 passed with cleanup and254 matching hashes; [report](../reports/m2-project-machine-ui-2026-11-11.md). This slice advances source-plan M2 machine management without claiming full M2 or M3 browser access.

Project-scoped template discovery exposes eligible qualified templates and a server-derived `can_manage` capability. Discovery must respect membership, quota pool and active artifact policy; templates are choices, not a promise that capacity remains available. Lifecycle mutations still authorize independently. Viewer UI restrictions are convenience, not the authorization boundary.

Machine controls use existing create/start/stop/delete APIs and operation status. Show desired and observed state, runtime freshness and generation honestly; accepted requests are not running guests. Keep an immutable idempotency key/body for an uncertain request and retry that same action rather than generate a duplicate. Project switch, logout or role loss must fence stale asynchronous responses and clear privileged actions. Treat server/template text as text, not HTML.

## Acceptance matrix

| Area | Required evidence |
| --- | --- |
| Actual lifecycle | Authenticated browser creates two eligible machines and observes both running through the automatic node path; no manual runtime launch. |
| Persistence | Browser stops and cold-starts a machine; root verifies the browser-fixture /data marker survives; the preceding runtime harness separately checks root/data persistence while the UI reflects the new generation. |
| Delete | Browser requests Delete for a running machine and observes durable stop→delete completion; another machine remains unaffected. |
| Authorization | Viewer can inspect permitted project state but cannot mutate; server rejects forged actions, outsider project/template access and role-loss actions. |
| Uncertain response | Lost response preserves the original key/body; retry returns the original operation without duplicate machine or action. |
| Async state | Project changes/logout/demotion prevent stale rows, controls or progress from reappearing. |
| Errors and layout | Capacity/policy/conflict failures are actionable; no optimistic running; hostile names render safely; desktop and390px mobile fit without overflow. |

Root owns the isolated lab/browser harness and state/data observations. Backend worker owns project discovery/capability authorization; UI worker owns assets and behavior tests; coordinator owns documentation. Final source-bound tests, actual browser artifacts and cleanup must distinguish automated assertions from visual review.

Remaining M2 scope includes a user CLI, durable SSE/events where not delivered, general qualified profiles, two-host scheduling and the full isolation/failure matrix. M3 terminal/files/desktop/session access, M0 qualification, remaining M1 and M4–M7 remain open. Lifecycle UI does not expose a terminal or desktop and must not be labeled as doing so.

Implemented progress: the list exposes current-head `lifecycle_operation_id` so operation inspection survives reload. Clean-stopped/desired-running recovery uses an explicit Stop→Start path; the UI must not imply that stale desired state already restarted a guest. Behavior tests and review passed for these changes, but actual browser acceptance passed within the report’s scope.

Residual renewal gate: the deferred-renewal fix permits lifecycle cleanup, but automatic qualification renewal cannot run its smoke while an active fleet owns the workspace. An expired challenge still needs explicit recovery/drain. Fresh qualification in the browser fixture supports this bounded test only; it does not solve production renewal at full host capacity. Safe renewal alongside active fleet reservations remains required before higher-milestone readiness claims.
