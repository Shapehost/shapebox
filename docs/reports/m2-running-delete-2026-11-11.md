# Running-machine deletion verification — 11 November 2026

Final [run service-split-8400aeb18dbc](evidence/m2-running-delete/service-split-8400aeb18dbc.json) passed with verified cleanup and all 237 [source hashes](evidence/m2-running-delete/tested-source-sha256.json) matching. Implemented in [PR #37](https://github.com/ccycv/agents-cloud/pull/37); exact final review and merge status are recorded on the PR. This verifies bounded running-machine stop→delete orchestration, not complete M2.

The `--running-delete` mode used a real generation-3 running guest after cold restart. With only the node-agent stopped, Delete intent was persisted; premature delete authorization and cold start were denied. Control-plane/node-agent restart then completed automatic stop→delete and replay. The helper's stopped-only cleanup boundary and exact-proof reservation release remain intact; pending/unknown ownership still fails closed.

## Validation

Race tests passed: machines 37.847 s, nodeclient 8.674 s and HTTP 5.063 s. Vet and all four static component builds passed. Exact commands:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/machines ./internal/nodeclient ./internal/httpapi
go vet -tags=integration ./internal/executiongrant ./internal/machines ./migrations ./internal/nodeclient ./internal/localhelper ./internal/hostruntime ./internal/httpapi ./cmd/node-agent ./internal/serviceinstall
for app in node-agent vmctl control-plane guest-agent; do CGO_ENABLED=0 go build -o /opt/agents-cloud-lab/service-split-bin/$app ./cmd/$app; done
```

## Parent comparison and limits

The [parent observation](evidence/m2-running-delete/parent-observation.json) found containers and firewall unchanged. One service stopped during the interval: `askio-phase1-lock-attribution-checks-ea83c2abc96b-v1.service`. A read-only systemctl check reported inactive/dead, Result=success and ExecMainStatus=0; those fields may be defaults for an unloaded unit, so no cause is inferred. No parent writes were performed. This report does not claim all parent services were preserved or the historical baseline restored.

The runtime remains fixed-profile, same-node and no-NIC. Concurrent networked machines are a proposed next increment with no implementation credit yet. General profile qualification, two-host scheduling, authenticated user access and original M0/M1/M3–M7 gates remain open. See [architecture](../architecture/running-delete.md).
