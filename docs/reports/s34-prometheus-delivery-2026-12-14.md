# Prometheus to Alertmanager on loopback, 14 December 2026

Prometheus 3.7.3 evaluated all 60 shipped alerts and forwarded a synthetic
critical alert and a warning to Alertmanager 0.35.1. Only the critical alert
generated notifications. The SMTP and HTTP sinks each received exactly one
firing message and one resolution. The test stopped both native services
and discarded their data after the run.

## Reproduce

Use verified local executables and run the [fixture](../../scripts/lab/prometheus_delivery_smoke.py)
from the checkout. The fixture needs no containers or external services.
Allow about 90 seconds for service startup, evaluation and delivery.

```sh
python3 -B -W error scripts/lab/prometheus_delivery_smoke.py "$PROMETHEUS" "$ALERTMANAGER"
```

The Darwin ARM64 Prometheus archive came from
[release 3.7.3](https://github.com/prometheus/prometheus/releases/tag/v3.7.3).
Its SHA-256 matched the
[official checksums](https://github.com/prometheus/prometheus/releases/download/v3.7.3/sha256sums.txt)
before extraction and execution.
The digest was `322025a09dce52c8599a0e1c9fe712221de87b1d9673664f7ba4e56ef200fe15`.
The [receiver exercise](s34-alertmanager-delivery-2026-12-14.md) records
the Alertmanager executable and the substitutions in its temporary config.

## What the exercise established

The fixture copied the [32 control-plane](../../packaging/prometheus/control-plane-alerts.yml),
[20 node-agent](../../packaging/prometheus/node-agent-alerts.yml) and
[8 backup](../../packaging/prometheus/backup-alerts.yml) rules unchanged.
It compared rule names and source filenames against the Prometheus rules
API and required successful evaluation of every rule at each observed
state. Only the two rows below were driven through a firing cycle.
The fixture served synthetic control-plane metrics and an empty successful
node scrape. No actual node, control plane, certificate or checkpoint was
used.

| Rule | Synthetic metric before and after recovery | Alertmanager receiver |
| --- | --- | --- |
| ShapeboxNodeCACannotIssue | `shapebox_node_ca_can_issue_node_certificate` from 0 to 1 | `beta-owner` |
| ShapeboxCheckpointResumeFailed | `shapebox_checkpoint_resume_failures_recent` from 1 to 0 | `no-page` |

Both rules moved from pending to firing after their original one-minute
hold. On Python 3.13.13 the fixture queried Alertmanager's active alerts
API and confirmed both severities and receiver names before recovery.
An earlier Python 3.9.6 run checked Prometheus states and both sinks.
After the metrics changed, both rules returned to inactive. The test uses
one-second scrapes, rule evaluations, group wait and group interval. It
runs all listeners on loopback and uses the same temporary SMTP and HTTP
receivers as the direct Alertmanager test.

[OPS-04](../security/findings-register.md#ops-04) remains open. This
exercise covers local forwarding and filtering. It cannot confirm
installed scraping, TLS, provider acceptance or receipt by the beta owner.
