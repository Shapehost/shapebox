# Control-plane warnings after fenced restore, 16 December 2026

**Readiness alone cannot establish release freshness.** A control plane
with compiled security epoch 0 reached HTTPS readiness after restoring
a backup at floor 1. It emitted one `below_security_floor` warning and
retained floor 1. This follows the beta report-only policy. Check the
intended minimum independently when selecting a recovery release.

The [scheduled recovery fixture](../../internal/cprecovery/scheduled_fenced_integration_test.go)
created two encrypted backup points using separate disposable keys,
removed the source installation and restored the later, earlier and
later points into fresh databases. Three repetitions gave nine process
starts on the same Mac. Each used the control plane built from this
checkout. The fixture set the later database floor one above the
compiled epoch using the migration API. It used no future release binary.

| Backup point | Starts | Warnings per start | Epoch gauge | Floor gauge |
| --- | ---: | ---: | ---: | ---: |
| Earlier | 3 | 0 | 0 | 0 |
| Later | 6 | 1 | 0 | 1 |

The [process check](../../internal/cprecovery/scheduled_startup_integration_test.go)
waited for a fresh `shapebox_observability_snapshot_timestamp_seconds`
before comparing `shapebox_release_security_epoch` and
`shapebox_release_security_floor` on a separate loopback listener. This
excluded initial zero gauges. All nine targets refused the former
ticket and certificate, enrolled a replacement node and accepted its
heartbeat. The stored floor and recorded raise time at second resolution
were unchanged after shutdown. The fixture compared stderr in memory.

## Reproduction and limits

Use the [two-cluster setup](scheduled-fenced-2026-12-16.md#reproduction).
From the repository root run

```sh
SHAPEBOX_TEST_RECOVERY_STARTUP=1 go test -tags integration -race -v \
  -count=3 -shuffle=on -timeout=5m -run '^TestScheduledFencedStartup$' \
  ./internal/cprecovery
go vet -tags integration ./internal/cprecovery
```

All three runs and vet passed on macOS ARM64 with Go 1.27.3 and
PostgreSQL 16.16. The test driver used race detection. Its child used
a standard Go build. Both clusters used private Unix sockets and had
zero extra databases and fixture roles before shutdown. The
[owner and runtime role split](release-floor-restore-2026-12-16.md)
was exercised separately. These checks cover one host, synthetic epochs
and disposable credentials. They do not establish downgrade enforcement,
independent backup custody or installed release qualification.
