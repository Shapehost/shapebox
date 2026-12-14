# Filesystem capacity signal and alert verification, 14 December 2026

A failed filesystem read used to remove every capacity sample for the
affected volume. A healthy agent could still be scraped while its free
space and inode alerts silently stopped evaluating. At `3123f0047` the
agent keeps a [read success gauge](../../cmd/node-agent/system.go) per
configured volume. The existing headroom samples still disappear on failure.
[ShapeboxNodeFilesystemUnreadable](../runbooks/alerts.md#shapeboxnodefilesystemunreadable)
warns after five minutes. This local warning threshold needs installed tuning.

## Tests

- The [agent fixture](../../cmd/node-agent/telemetry_test.go) configured
  an existing state directory and a missing scratch directory. Creating and
  removing scratch changed its reading from 0 to 1 and back. The three
  headroom families returned on success and disappeared again on failure.
  No path or unconfigured runtime volume appeared in the scrape.
- At `3123f0047`, the filesystem observation, registry cap, alert and dashboard
  checks passed three times on Linux ARM64 in a network-disabled container
  without Linux capabilities. Those four checks and the bounded volume name
  test also passed three times on macOS ARM64 under the Go race detector.
- At `f9ca39ff0`, both the control-plane and node-agent alert and dashboard
  registry checks passed under the race detector. These verify the query
  references against the exported families. They do not render Grafana.

## Rule evaluation

At `d8bc4bb6829708383cda40d968aa1049d7b76195` both Prometheus images pinned
in [CI](../../.github/workflows/ci.yml) ran offline against a clean archive.
Promtool 2.55.1 and 3.7.3 each accepted all 59 rules (31 control plane,
20 node agent and 8 backup) and passed all three fixture files. The
documentation citation checks also passed.

The [node fixtures](../../packaging/prometheus/tests/node-agent-alerts.test.yml)
cover a sustained failure, a shorter failure, another job and a healthy
volume. They check that 4% free for five minutes becomes critical and
recovery to exactly 5% clears it. Continued low space at 5% still triggers
the ten-minute warning. Exactly 10% free and exactly 10,000 free inodes
clear their respective warnings. The [control-plane fixture](../../packaging/prometheus/tests/control-plane-alerts.test.yml)
checks a disk reservation ratio of 110% for fifteen minutes, recovery to
90% and isolation from vCPU reservations.

These checks do not prove that the correct filesystem is mounted, that
a notification reaches an operator or that a host supports a particular
load. OPS-02 and OPS-04 remain open for installed measurements, evaluation
and operational decisions.
