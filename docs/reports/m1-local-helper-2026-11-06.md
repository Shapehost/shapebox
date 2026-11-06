# Local helper boundary verification — 6 November 2026

The fixed read-only helper probe passed actual Linux Unix-socket peer authentication in the isolated M0 VM. [Receipt](evidence/m1-local-helper/local-helper-ce666929106d.json) records run `local-helper-ce666929106d`, 0.154661 seconds and verified cleanup. This qualifies the transport and observation interface only. It does not qualify privileged VM operations, installation of a helper service, or node Ready promotion.

The root helper accepted configured UID 65534 and returned `PreflightPassed`, `scope: observation_only`, and `ready: false`. It rejected UID 65533 with the same group and unconfigured root UID 0. A caller-supplied path query returned HTTP 400. The client rejected a fake helper running as UID 65534 before sending any HTTP bytes. An existing socket-path entry was preserved; shutdown removed the owned socket and preserved a neighboring sentinel.

All three attempts used product binary SHA-256 `cd805b4d64a215905b75f5dbcc8dc00fa2d0260a76f5e7765671da7a7e2dfb59`. The successful harness SHA-256 is `8020833881022d16ad31149f3d2904905f2420f4b06cb44db93ba2dd9f70ff90`. Source and module hashes are included in the final receipt and were verified by the integration owner.

| Attempt | Outcome | Interpretation |
| --- | --- | --- |
| [0413ab6d40c1](evidence/m1-local-helper/local-helper-0413ab6d40c1.json) | Failed in 0.005378 s; cleanup passed | Executable under `/run` was denied by its existing noexec mount. The harness moved its owned executable directory to `/opt`; no mount policy changed. |
| [151a3ac45ca8](evidence/m1-local-helper/local-helper-151a3ac45ca8.json) | Failed in 0.146570 s after UID checks; cleanup passed | Inline Python CRLF string was malformed. The historical generic “Caller path parameter accepted” message was misleading: reconstruction matched the old harness hash and reproduced a SyntaxError. Corrected raw string and compile check address the harness error. |
| [ce666929106d](evidence/m1-local-helper/local-helper-ce666929106d.json) | Passed; cleanup passed | All peer, fixed-request, fake-server and filesystem-preservation assertions passed. |

Validation in the isolated Linux environment used Go 1.27.3: `go test -p 2 -race -count=1 ./internal/localhelper ./cmd/node-agent` passed (1.055 s and 1.011 s); `go vet ./internal/localhelper ./cmd/node-agent` passed. The bounded live harness was `scripts/lab/local_helper_smoke.py`. No additional parent application health check is claimed by this receipt.

[Setup and protocol limits](../local-helper-boundary.md) describe the current interface. The existing restricted root inventory service remains unchanged. A dedicated unprivileged service identity, helper service lifecycle, typed privileged runtime operations and smoke-based Ready qualification remain open, alongside the original M0 qualification gates. [PR #16](https://github.com/ccycv/agents-cloud/pull/16) merged as `6a2ae8d` after exact review `165690b180299424b58b2eb5c791221ab91ecb29` with no blockers and source/module/harness hash verification.
