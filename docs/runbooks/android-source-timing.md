# Measure Android disk checks before enrollment

Use this optional [Linux test](../../internal/hostruntime/android_source_timing_linux_test.go)
on a disposable, approved, quiescent guest. It reads all six artifacts
twice. It cannot issue a ticket, start a VM, change a deadline or
qualify the host. Do not run it on a shared installation.

Build the test executable from a trusted checkout. Compare the source
validators with the candidate release before interpreting the result.
For a Linux AMD64 guest, use the following command and independently
pin the output digest before transfer.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -trimpath -c \
  -o "$PRIVATE_DIR/timing.test" ./internal/hostruntime
```

Check the [test environment](../testing/hostruntime-test-environment.md)
and protect the executable and output directory from other writers.
Run as root, with the test process outside PID 1. Stage the reviewed
[Android smoke profile](release-n-format4.md#managed-android-service-inputs)
as `/etc/shapebox-input/smoke-profile.json`. Use the default DATA root
and compact JSON with sorted keys, no optional empty fields and one
final newline. Keep the approved SHA-256 of those exact bytes separately.
The profile contains no ticket. The account, node and control plane are
unnecessary for this measurement.

Require root ownership, protected ancestors, single-link regular files
and these permissions. Leave all inputs unchanged for both passes.

| Item | Mode |
| --- | --- |
| Profile, kernel, initrd, rootfs and data_disk | 0600 |
| firecracker and jailer | 0755 |
| `/var/lib/shapebox/workspace` | 0700 |

Use the same six paths under `/var/lib/shapebox/inputs/` as the profile.
Require a new private destination for each output. Preserve stdout and
stderr on every exit, including a failed test.

```bash
umask 077
set -C
SHAPEBOX_ANDROID_SOURCE_TIMING=1 \
SHAPEBOX_ANDROID_PROFILE_SHA256="$REVIEWED_PROFILE_SHA256" \
  "$PRIVATE_DIR/timing.test" -test.run '^TestAndroidSourceTiming$' \
  -test.v -test.count=1 >"$RESULT" 2>"$DIAGNOSTICS"
```

Require exit zero, a passing test without a skip, and exactly one
`android_source_timing` result for each of `serial` and `paired`, both
with `success=true`. Inspect any environment warning separately. A failure,
a modified input or a missing measurement requires investigation.
Elapsed times use a monotonic clock and include full profile validation.
The serial pass uses the service planner's protected profile loader and
checks the digest of the exact profile bytes against the independent pin.
The paired pass uses the previously decoded profile with parallel disk reads,
as in [fleet startup](../../internal/hostruntime/fleet.go). It covers only
the validator, excluding cgroup setup, locks, recovery and readiness.
The second pass may benefit from the first pass filling the page cache.
Compare them with the [individual operations](../reports/android-qualification-2026-12-15.md#timing-evidence)
including queue, launch and cleanup costs. Only the installed workflow
can establish whether it meets its deadlines.

## Deciding whether to continue

Before issuing a ticket, compare the paired duration with the actual
[generation deadlines](../../internal/localhelper/generation.go). The
helper allows 45 seconds including queue time. Operator and reboot
clients allow 35 seconds. If the disk check alone reaches a required
deadline, stop and investigate the host before enrollment. Record the
timings even when both digest checks succeeded. A faster result still
needs enough time for the rest of the operation, including contention.
Repeat the measurement on the target guest after a hardware change.
The [29 December pilot](../reports/android-qualification-2026-12-29.md#timing-and-stop-condition)
verified both digests in all three measurements and still missed the
helper startup deadline. Record boot and cycle results separately.
