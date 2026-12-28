# Android fork writes and viewer continuity, 14 December 2026

The [managed driver](../../internal/androidacceptance/m604.go) used to read
the same generation on both sides of a fork. A simulated fork that shared
the source's writable app data passed. The driver now checks the copy,
writes once to the fork and reads the original after cold restart.

## Expected fixture readings

Each cell gives the generation and check byte in decimal for a settled
`ok` screen. The fork tap occurs with the source stopped. The driver keeps
the original expectation independently of the fork's readback.

| Proposed fixture | Source written | Fork copied | Fork after tap | Source restarted |
| --- | --- | --- | --- | --- |
| Kotlin | 1 / 32 | 1 / 32 | 2 / 231 | 1 / 32 |
| Java with x86_64 JNI | 1 / 220 | 1 / 220 | 2 / 115 | 1 / 220 |

The [fixture tests](../../internal/androidacceptance/m604_test.go) cover
missing writes and shared data for both packages, including teardown.
They also cover a lost screenshot of each fork write. The ARM-only fixture
continues to require a typed refusal and absence from the package list.

## Final source readback

Four simulated two-cycle runs passed incorrectly before this change.
During the second resume the fake guest either lost the source record or
advanced it to generation 2 for one of the two proposed durable apps.
The Java probe retained its activity state in all four cases.

The [driver](../../internal/androidacceptance/driver.go) now runs
`resumed_app_data` once after all requested cycles pass, with `m6_04`
enabled. It closes the final probe viewer before launching each durable
app on the source. It sends no additional tap. Two consecutive readings
from the portrait viewer must agree with the original source record.

| Required assertion for the proposed set | Expected reading | Screenshot under `screenshots/` |
| --- | --- | --- |
| `M6-04.resumed.kotlin-durable.durable_retained` | `com.agentscloud.kotlindurable state=ok generation=1 check=32` | `app-kotlin-durable-resumed.png` |
| `M6-04.resumed.jni-durable.durable_retained` | `com.agentscloud.jnidurable state=ok generation=1 check=220` | `app-jni-durable-resumed.png` |

The four cases now fail the appropriate assertion. Separate tests for
each app cover launch, viewer and screenshot failures. Both simulated
cycles retain their passing results in these ten cases, the run fails,
all viewers close and teardown deletes the machines. A lost probe state
on the second resume instead fails `M0-10.app_state`, skips the final
readback and proceeds to cleanup. This measures the record after the
sequence. Only the Java probe checks RAM on every cycle.

## Capacity after a cleanup failure

Separate simulated fork and snapshot deletion failures let the source
restart before teardown. The driver now checks for pending cleanup
before requesting a cold start. In both tests the failed run skips
restart and checkpoint cycles, and teardown removes the leftovers.
A successful start admission now appears as `M6-01.start` in the report.

## Input and display

A simulated swipe that changed the tap counter used to pass both the graphics
profile and concurrent viewer checks. Both now require the established button
digest alongside the expected swipe colour. A [blank-frame case](../../internal/androidacceptance/driver_test.go)
previously settled after three reads despite a blank second frame. The driver
now waits until the third and fourth frames agree.

## Local verification

```sh
go test -p 1 -count=1 ./internal/androidacceptance ./cmd/android-acceptance ./internal/androidops
go vet -p 1 ./internal/androidacceptance ./cmd/android-acceptance ./internal/androidops
```

These checks use simulated apps and viewers. The [managed runbook](../runbooks/android-managed-acceptance.md)
still requires owner approval of the sample set, dedicated capacity and a
reviewed guest for L15. No device, guest or reservation was used. A clean
restart does not establish crash durability.

## Resume operations and final cleanup

The first regression run reproduced six cases that received cleanup
credit. A synthetic observer omitted the newest resumed runtime. A
subprocess observer returned one comma-joined string for two operations.
Four otherwise passing 100-cycle reports lacked the operation list, the
last operation, the checkpoint cleanup assertion or the leak assertion.

The [driver](../../internal/androidacceptance/driver.go) now records each
verified resume's current operation ID. It hands a copy of the requested
operations to the observer and checks the returned version, verb and
ordered operation list before crediting clean results. The
[external observer](../../internal/androidacceptance/observer.go) also
checks individual list entries. The driver preserves the requested list
even if a test observer changes its copy.

The [final consistency check](../../internal/androidacceptance/cycle_completion.go)
requires every resumed runtime in order, rejects duplicate or empty scan
entries, and requires checkpoint retirement followed by a clean scan
after the last cycle. The [100-cycle regressions](../../internal/androidacceptance/cycle_completion_test.go)
include missing middle and last scans, repeated and reordered resumes,
a premature teardown entry and a scan placed before retirement. The
[subprocess regression](../../internal/androidacceptance/components_test.go)
uses a local fixture that prints fixed JSON.

The local Go test and vet commands above used Go 1.27.3 on macOS ARM64.
These checks used synthetic data. They establish the driver's evidence
requirements. The managed-node scan and Android lifecycle remain L15 work.

## Fork uninstall and failed writes on 26 December

At `cab98bfb4`, the simulated run passed with zero uninstall requests.
The driver now verifies the copied probe, removes it on the disposable
fork and confirms absence with a new list. Cold restart still requires
the original package and a successful launch. Tests cover refusal,
unknown outcome, wrong package or binding, failed list, retained package,
shared deletion and cleanup.

Both simulated durable apps also passed after two error frames followed
by a readable record. The driver now stops on the confirmed error.
The JNI fixture checks the native return code after rename and directory
sync. The Kotlin fixture checks synchronous preference commit and handles
write exceptions. The failure survives resume of that activity. Activity
recreation can clear it before the driver observes it.

The Android driver, command and operation suites, focused races, vet,
14 builder tests and the two-process host JNI store check passed.
Both activity sources compiled against Android 34 and the JVM model tests
passed with JDK 21 and Kotlin 2.2.10. This local compiler differs from the
builder pin of 2.4.21. No APK was built or installed. Fresh builds and
hashes are needed before the [managed run](../runbooks/android-managed-acceptance.md).
