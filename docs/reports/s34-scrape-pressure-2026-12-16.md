# HTTP scrape pressure on 16 December 2026

**Local M7-04 evidence.** The [registry](../../internal/metrics/registry.go)
builds one complete response in memory for each scrape and retains it until
the write returns. The existing series budgets limit individual snapshots.
They left the number of simultaneous snapshots unbounded.

The [control-plane test](../../cmd/control-plane/metrics_pressure_test.go)
held four writes open after rendering, then sent 32 concurrent GETs to
another handler for the same registry through a loopback HTTP server. A
test gauge counted renders. The control plane refreshed its snapshot from a
fixture while the four writes were blocked.

| Observation | Before at `898f7e6e2` | With the [HTTP limit](../../internal/metrics/http.go) |
|---|---:|---:|
| Extra GETs refused with HTTP 503 and a one-second retry hint | 0 of 32 | 32 of 32 |
| Total renders before releasing the writes | 36 | 4 |
| HEAD status | 200 | 200 |

When the four writes failed with a closed pipe, the next GET returned
HTTP 200 and the updated outbox count of 37. The registry reported zero
series refusals. [Separate tests](../../internal/metrics/http_pressure_test.go)
checked cancellation before rendering and during a write, a broken pipe,
slot release and the next successful scrape. A cancellation during a
write frees the slot when the writer returns.

On macOS ARM64 with Go 1.27.3 and `GOMAXPROCS=3`, all 20 pressure runs
passed under the race detector. The metrics packages and the selected
control-plane and node tests passed three times under race, including
the shipped alert selectors and dashboard checks. Native and Linux AMD64
vet passed.

```sh
go test -race -count=20 -timeout=3m ./cmd/control-plane -run '^TestControlPlaneMetricsScrapePressure$'
go test -race -count=3 ./internal/metrics/...
go test -race -count=3 ./cmd/control-plane ./cmd/node-agent -run 'Metrics|Scrape|Series|Rule|Dashboard|Alerts|HandlerServes|^TestHTTPInstrument'
go vet ./internal/metrics/... ./cmd/control-plane ./cmd/node-agent
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/metrics/... ./cmd/control-plane ./cmd/node-agent
```

Four slots accommodate two monitoring replicas, a sampler and one operator
scrape. This is a conservative concurrency budget. The fixture used
simulated stalled writers and a synthetic database snapshot. It measured
no installed memory or latency threshold. Installed alert delivery, capacity
measurements and the uninterrupted [72-hour soak](../runbooks/soak.md)
remain open.
