# Automatic lifecycle controller verification — 11 November 2026

Final [run service-split-a8d4b5f05557](evidence/m2-lifecycle-controller/service-split-a8d4b5f05557.json) passed with verified cleanup and all 228 [source-manifest hashes](evidence/m2-lifecycle-controller/tested-source-sha256.json) matching. [PR #35](https://github.com/ccycv/agents-cloud/pull/35) merged `5e3c358a3dbf33b09955e8075b51c280e6160372`, reviewed `64992732292685106ea52e06b62a2e6b7145327c`. This verifies the bounded automatic lifecycle, not complete M2.

Actual desired-state reconciliation reached running, stopped and deleted. Node restart preserved the same child PID while new heartbeats were recorded. Browser/API stop completed, and lost stop acknowledgement was recovered across restart. The controller used fresh signed start/stop authority and existing verified deletion, with durable exact proof delivery.

## Usage and scope

Enable `lifecycle_reconciliation` in node configuration to opt the run loop into automatic reconciliation; a configured helper is required. For one explicit reconciliation pass:

```sh
node-agent lifecycle-reconcile --config FILE
```

The browser/project stop API is `POST /v1/projects/{project_id}/machines/{machine_id}/stop` with JSON `{ "key": "<request-key>" }`, authenticated project authorization and the normal Origin/CSRF checks. The legacy `runtime-stop` command remains an operator path; automatic lifecycle stop obtains fresh signed stop authorization.

Polling is current-mTLS and bounded to 32 round-robin items. Stopping frees actual process RAM after verified exit but conservatively retains compute and disk reservations. Delete releases reserved capacity only after exact completion. Stop-capacity release and cold restart/new generation remain open. The fixed one-active/no-NIC runtime boundary remains.

## Tests and revision boundaries

The initial full race suite passed: grants 1.023 s, machines 34.793 s, migrations 18.613 s, nodeclient 5.983 s, localhelper 6.320 s, hostruntime 3.432 s, HTTP 4.068 s, operations 8.056 s, command package 1.011 s and serviceinstall 1.039 s. Vet and builds passed. Earlier wrong-proof and migration-version assertions were corrected before that full passing run.

Initial [run125402677c8b](evidence/m2-lifecycle-controller/service-split-125402677c8b.json) passed with cleanup before review found that pending stop acknowledgements needed draining before helper lookup. The fix ensures recovery still works when the helper is unavailable or desired state changed. Regression `TestLifecycleRecoversStopAckBeforeHelperOrChangedDesired` covers that ordering. The review blocker was resolved.

After the fix, affected race tests passed: nodeclient 5.110 s, localhelper 6.317 s, command package 1.013 s and serviceinstall 1.030 s; vet and all four builds passed. Final live evidence is separate from the initial revision.

## Parent observation and remaining work

The [parent observation](evidence/m2-lifecycle-controller/parent-observation.json) found containers and firewall unchanged and no services stopped. `fwupd.service` started during the comparison interval. The evidence does not establish its cause, and this report does not claim all services were unchanged or the historical November 6 baseline restored.

See [architecture](../architecture/lifecycle-controller.md). Stop reservation release, cold restart, broader resource/network profiles, two-host scheduling and original M0/M1/M3–M7 gates remain open.

## Recorded validation commands

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/executiongrant ./internal/machines ./migrations ./internal/nodeclient ./internal/localhelper ./internal/hostruntime ./internal/httpapi ./internal/operations ./cmd/node-agent ./internal/serviceinstall
go vet -tags=integration ./internal/executiongrant ./internal/machines ./migrations ./internal/nodeclient ./internal/localhelper ./internal/hostruntime ./internal/httpapi ./cmd/node-agent ./internal/serviceinstall
go test -p 2 -race -count=1 ./internal/nodeclient ./internal/localhelper ./cmd/node-agent ./internal/serviceinstall
go vet ./internal/nodeclient ./internal/localhelper ./cmd/node-agent ./internal/serviceinstall
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification --readiness-policy --machine-admission --command-delivery --persistent-runtime --runtime-reconciliation --machine-deletion --lifecycle-controller
```

Commands ran inside the isolated Ubuntu lab with the pinned Go 1.27.3 toolchain and protected PostgreSQL test environment. The four built components were node-agent, vmctl, control-plane and guest-agent. No GitHub Actions workflows were added or changed.
