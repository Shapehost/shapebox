# Boot timing and cleanup checks, 14 December 2026

The [boot timing tool](../../scripts/lab/boot_timing.py) at `6ed2c3909`
records failed samples but excludes them from the timing summary.
The [fixture](../../scripts/lab/test_boot_timing.py) reproduced three
problems on `a094e6dbb`.

| Fixture | Earlier result | Revised result |
| --- | --- | --- |
| The launch consumes the five-second deadline plus one nanosecond | Reported success | Failed before accepting ready |
| The console reader reports an error while draining after ready | Reported success | Failed with zero valid cold samples |
| The first teardown leaves a busy cgroup | Started the next sample | Stopped after one launch and retained its files |

A separate test delivered a timeout result while making all marks visible
to the caller. The timeout took precedence. A simulated lab02 CPU without
a hypervisor flag still produced a nested receipt with no claim of control
over the parent cache.

Run the suite from the repository root with Python 3.12.

```sh
python3 -B -m unittest discover -s scripts/lab -p test_boot_timing.py -v
```

All 24 tests passed in an offline Linux ARM64 container with a read-only
root and no capabilities. On macOS ARM64 23 passed and the cross-mount
test skipped because it requires `/dev/shm`. Linux ran that test.

These cases use a simulated jailer, page cache, cgroups and namespaces.
No node cache was cleared. The [measurement procedure](../runbooks/m0-baseline-measurement-tools.md)
still needs authorized cold and cached runs on each reviewed image and
dedicated host. Keep M0-11 open and retain the [existing baseline](m0-baseline-2026-12-14.md).
