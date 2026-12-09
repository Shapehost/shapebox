# Authenticated user CLI — acceptance pending

Branch `codex/authenticated-user-cli` follows UI [PR #39](https://github.com/ccycv/agents-cloud/pull/39), merged `421e8893982277c2e8436d5d43077051c78f86fb`, reviewed `a423fca700501f9223a07587e987935dd86b60fc`. Final run12e4e511fc13 passed cleanup and 260 matching hashes, including the full two-guest CLI lifecycle and exact lost-response replay; see the [report](../reports/m2-authenticated-user-cli-2026-11-11.md).

`shapebox user` uses the same authenticated user HTTP contracts as the browser for login/session/logout, project/template/machine discovery, create/start/stop/delete and operation watching. It does not bypass authorization through the database, node mTLS or privileged helper. User state is separate from installation configuration. Password input is redirected stdin, not arguments or retained credentials; private session storage and TLS verification remain mandatory.

Mutations require a stable local `--request` name. Before sending, persist the immutable origin/project/action/body and idempotency key in protected bounded storage. Retry preserves exact bytes and identity after process restart or an uncertain response; changed inputs conflict. Current authentication and project permission must be checked before disclosing cached completed responses. No silent fresh operation is created to recover lost output.

## Acceptance matrix

Prove real TLS CLI login, session inspection, project/template selection and two-machine lifecycle through automatic node execution. Exercise create/watch, stop, cold start with retained guest data, running delete and exact reservation cleanup. Distinguish accepted operations from observed running and runtime freshness.

Inject a lost mutation response, restart the CLI process and retry the same request name; verify the same machine/operation and no duplicate reservation. Reject changed inputs, insecure state paths, invalid TLS, cross-origin redirects, expired/revoked sessions and unauthorized project/viewer mutations. Confirm secrets are absent from output, logs and URLs; session files remain private and logout invalidates remote/local state.

Operation watch must have bounded polling, timeout/cancellation and useful nonzero failure exits. Machine-readable JSON must remain stable. Initial read-only endpoint success is not mutation or end-to-end acceptance. Root owns isolated runtime/TLS testing and Git; the CLI worker owns implementation in this separate worktree.

Durable SSE, safe qualification renewal with active fleet, guest access/terminal/files/desktop, broader profiles/two-host scheduling and original M0–M7 gates remain open.
