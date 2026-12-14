# Monitoring fixture coverage in CI · 14 December 2026

The [CI workflow](../../.github/workflows/ci.yml) runs Prometheus rule checks
and test cases on two pinned images. The [Python test runner](../../scripts/ci/python-tests.sh)
also discovers the new [monitoring tests](../../scripts/lab/test_monitoring_delivery.py)
as class `run`. No workflow or runner setting changed.

## What runs automatically

- A recording Bash function captures the [route script](../../scripts/ci/check-alert-routes.sh)
  arguments. The test compares them with the 60 alert names and severities
  in the rule files, plus missing and unknown severity. This checks which
  cases the script submits and which receiver it expects.
- The tests check the reviewed Alertmanager digest, destination
  substitutions, local Prometheus targets and unmodified rules. A changed
  example must fail before a temporary configuration is written.
- Synthetic API results exercise the [forwarding checks](../../scripts/lab/prometheus_delivery_smoke.py).
  Previously a second warning could collapse into the first in a set. A
  healthy rule could also overwrite an unhealthy rule with the same name.
  Both cases passed before this change. The checks now require one active
  alert of each expected kind with its own single receiver, unique source
  rule names and the expected number of evaluated rules.
- A local SMTP client and an HTTP client send synthetic firing and resolved
  records directly to the [loopback sinks](../../scripts/lab/alertmanager_delivery_smoke.py).
  The verifier refuses webhook-only delivery and an extra warning page.

## Local verification

All six Python tests passed with isolated imports and warnings treated
as errors on macOS ARM64 with Python 3.9, 3.11, 3.12 and 3.13. They also
passed with Python 3.12 in a Linux container with external networking
disabled. Both locally cached Prometheus images (2.55.1 and 3.7.3) passed
`promtool check rules` for all 60 rules and all three rule test files with
networking disabled.

```sh
bash scripts/ci/python-tests.sh --list | grep test_monitoring_delivery
(cd scripts/lab && python3 -B -W error -m unittest test_monitoring_delivery)
```

Actual route evaluation with `amtool`, [native receiver delivery](s34-alertmanager-delivery-2026-12-14.md)
and [forwarding through both services](s34-prometheus-delivery-2026-12-14.md)
remain separate exercises. No native Alertmanager was available in this
run. No external email, push service or installed deployment was contacted.
