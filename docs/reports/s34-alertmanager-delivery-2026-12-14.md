# Alertmanager delivery on loopback, 14 December 2026

Alertmanager 0.35.1 sent exactly one firing notice and one resolution
through each of the two integrations of `beta-owner`. Both receivers
were disposable threads on the same Mac. No message went to
the owner or a provider.

## Reproduce

From the checkout, use a previously verified Alertmanager executable
for the host and a standard Python installation. The
[smoke test](../../scripts/lab/alertmanager_delivery_smoke.py) takes only
the executable path. It downloads nothing.

```sh
python3 -W error scripts/lab/alertmanager_delivery_smoke.py "$ALERTMANAGER"
```

The test pins the [example](../../packaging/alertmanager/beta.example.yml)
by SHA-256 before writing a temporary copy. A changed example requires
review of all destinations and substitutions before updating the pin.
A test with an unrelated configuration stopped before writing the copy.
The example digest was unchanged before and after the exercise.

Only the temporary copy uses a local plaintext SMTP sink, an HTTP
webhook on loopback and one-second group wait and group interval.
The sinks and API bind ephemeral ports on `127.0.0.1`. Alertmanager
runs with clustering disabled and an empty environment. It uses no
credentials. The test stops the process, closes both sinks and removes
the temporary configuration, storage and logs.

## Observations

The fixture posted a synthetic critical `ShapeboxNodeAgentDown`, a
warning and an alert without a severity to the Alertmanager v2 API.
It waited for both firing deliveries before resolving all three alerts.

| Receiver | Firing | Resolution |
| --- | --- | --- |
| SMTP | One message with the critical alert name and `[FIRING:1]` | One with the same name and `[RESOLVED]` |
| HTTP | One `firing` payload for the critical alert only | One `resolved` payload for that alert only |

The test checked the SMTP envelope against the example's placeholder
addresses. It checked the webhook path, receiver, group status, alert
name and individual status. Neither sink received any other notice
through two further group intervals. The test passed with warnings
treated as errors on Python 3.9.6, 3.11.15, 3.12.13 and 3.13.13.

The Darwin ARM64 archive SHA-256 was
`c4d75dabccde271a4cb9d1df07386776070c0c60bc4e3e9888278067bba43455`.
The extracted executable SHA-256 was
`85e98a98250e1dc6a1c2adad79df1e200617df1a763001d7a8114e7d4bf66098`.

[OPS-04](../security/findings-register.md#ops-04) remains open. This
exercise bypassed Prometheus and used accelerated timings. Installed
forwarding, production TLS, real mail and push acceptance and receipt
by the designated owner still require independent confirmation.
