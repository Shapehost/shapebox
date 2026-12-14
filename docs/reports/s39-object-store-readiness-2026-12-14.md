# LAB-14 local object store after reboot · 14 December 2026

The [reboot procedure](../runbooks/release-n-reboot-replay.md#local-object-store-fixture-after-reboot)
now uses an explicit `--verify-existing` mode. The [preparation tool](../../scripts/lab/prepare_local_object_store.py)
could previously return a successful plan when the fixture was absent.
Its service checks could also stop a running fixture on failure.

The new mode requires an existing completed receipt, matching backing
image, pinned binary, account, environment file permissions and unit
definitions. Both mounts must be read-write. The service must already be
active. The probe checks the executable, temporary mounts and listeners,
then requires an unauthenticated HTTP 403 directly from the loopback
endpoint. It follows no redirects and uses no proxy. The verifier checks
the main PID again after the probe and the boot ID before returning.
It does not plan, provision, enable, start or stop anything. The normal
provisioning path retains its stop-on-failed-start behavior.

## Offline verification

The [readiness tests](../../scripts/lab/test_local_object_store_readiness.py)
use synthetic command responses, process records, files and HTTP replies.
They refuse inactive service, missing receipt, read-only data or loop
mount, changed PID or boot, temporary mount drift, unexpected listener,
redirect and combined apply and verify options. Only expected read
commands are permitted in the verification fixture.

On macOS ARM64 all 17 checks passed on Python 3.9, 3.11, 3.12 and 3.13.

```sh
cd scripts/lab
python3 -B -W error -m unittest test_local_object_store_readiness \
  test_prepare_local_object_store \
  test_m3_lab02_operator_helpers.ObserveServiceCgroups.test_teardown_fixture_uses_the_prepared_object_store_argv
```

No guest was contacted. LAB-14 still needs an observed post-boot result
on the intended lab and a separate authenticated bucket check for storage
work. No automatic startup, off-host storage or durability claim follows.
