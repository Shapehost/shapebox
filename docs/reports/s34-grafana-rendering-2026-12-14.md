# Local Grafana dashboard rendering, 14 December 2026

Grafana OSS 12.3.1 provisioned the three shipped dashboards unchanged.
Playwright 1.62.1 ran Chromium 151.0.7922.34 against an isolated Grafana
instance on macOS ARM64. All 104 data panels rendered and all 137 query
targets returned numeric samples from Prometheus 3.7.3.

| Dashboard | Data panels | Query targets |
| --- | ---: | ---: |
| [Control plane](../../packaging/grafana/control-plane.json) | 52 | 72 |
| [Node agent](../../packaging/grafana/node-agent.json) | 41 | 51 |
| [Backup](../../packaging/grafana/backup.json) | 11 | 14 |

The [fixture](../../scripts/lab/grafana_dashboard_smoke.py) provides a
synthetic exposition for each dashboard based on the referenced metric
names. Scrapes run every second. The [browser test](../../scripts/lab/grafana_dashboard_smoke.mjs)
selects the fixture data source and all instances, then checks the
dashboard's own requests through Grafana. It matches panel IDs and query
references, checks the PromQL after instance substitution and requires
a finite number for every target.

A tall viewport keeps all rows in the render window. The test checks
unique panel titles, rendered dimensions, graph canvases, table elements
and numeric stat text. It rejects missing panels, page errors and
unexpected external requests. The totals exclude 17 row headings.
The test does not perform pixel comparisons or judge normal-screen
readability.

## Reproduce locally

The test used verified native executables and the project's pinned
Playwright installation with its cached Chromium. The
[Grafana release metadata](https://grafana.com/api/grafana/versions/12.3.1)
listed SHA-256 `d14e9f39577ebba18cf32eaeb25d9aefe3dcbae0300f3a0020e57c2d79bed5e1`
for `grafana_12.3.1_20271043721_darwin_arm64.tar.gz`. The archive matched
before extraction. The [Prometheus forwarding report](s34-prometheus-delivery-2026-12-14.md)
identifies the verified Prometheus archive.

Set `GRAFANA_HOME` to the extracted distribution containing `bin/grafana`
and `PROMETHEUS` to the executable. Use the existing Playwright module
path, or set it as below for a checkout with test dependencies installed.
Run from the checkout root. The macOS sandbox profile restricts outbound
network traffic to loopback for the full process tree.

```sh
export SHAPEBOX_PLAYWRIGHT_MODULE="$PWD/scripts/lab/node_modules/playwright/index.mjs"
sandbox-exec -p '(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))' \
  python3 -B scripts/lab/grafana_dashboard_smoke.py "$GRAFANA_HOME" "$PROMETHEUS"
```

All listeners used ephemeral ports on IPv4 loopback. Grafana used a
temporary SQLite database, anonymous viewer access and built-in components.
Reporting, update checks, plugin installation and public key downloads
were disabled. No external renderer, provider, installed monitoring
service or production metrics were involved. The fixture closed Chromium,
stopped the servers and removed its temporary configuration and storage.

[OPS-04](../security/findings-register.md#ops-04) remains open. A passing
render confirms the dashboards work with synthetic values and the
selected software versions. The existing registry checks cover exported
names and labels. Actual scrape coverage, installed dashboard provisioning
and operator receipt of alerts require separate evidence.
