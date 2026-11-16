# Android source integration recovery

This branch merges preserved PR163 head7953f350981d6823b6e703aaf0faa1ef1ee74296
into network integration d7c1aa2d. It preserves the full accumulated Android product
dependencies, rather than copying a controller without its runtime/API support.
The old /private/tmp worktree paths are absent; their committed branches remain
preserved. Neither those branches nor the running Linux bundle was modified.

Conflicts retain both Android and checkpoint-transition HTTP routes, existing
network qualification provenance, helper resource policies, exact lab identity and
protected data/reports/runs admission. Android builders and cold/smoke runners now
use the same exact01/02 hostname/SMBIOS allowlist. This does not authorize execution
on retained lab01 or make lab02's insufficient resources acceptable.

The merged dependency graph exposed androidops→guestfilestream→checkpoint→
guestprotocol→androidops. Only the immutable NetworkConfig and unchanged validator
moved into networkprofile; guestprotocol retains a type alias. Checkpoint network
JSON, validation and canonical hashing remain covered by existing tests. A stale
readiness positive fixture used2x3 pixels after the Android orientation change
required the actual720x1280 profile; its fixture now matches that contract.

Validation:33 Android Python tests,4 qualification-provenance tests,7 storage
preflight tests,4 paired-identity tests and27 JavaScript browser-controller tests
passed. Native affected-package checks exposed the import cycle, then passed all
non-Linux-only package suites; the Linux-only guest-agent and serviceinstall
platform requirements were checked separately in Linux. Nineteen affected package
test targets compiled for Linux ARM64; targeted Android/network/provenance/warm
cleanup/profile/consumption/install checks ran in a fresh network-disabled bounded
Ubuntu container. One opt-in real network-namespace test skipped; it is not credited.
Exact logs: `/Users/cristian/.local/share/agents-cloud-tools/android-integration-validation-xxvhn88j`.
This is source/controlled-fixture validation, not an Android device or database
integration acceptance result. Existing PR-specific PostgreSQL evidence remains
bound to its original revision.

The full managed Android contract remains6vCPU,20.5GiB available RAM and
196.375GiB free data space beyond stored immutable assets. Cold, then2, then100
full microVM checkpoint cycles remain required, with app/RAM/data continuity,
Binder/ADB/display/input and clock evidence. No resources were resized and no
candidate was rebuilt or promoted by this integration task.

## Per-resume input response

A separate follow-up commit adds one F8 input after each managed Android resume.
The fixture app records its response only in process RAM; it never reconstructs
this counter from disk. The collector brackets the response with current PID,
start ticks and guest boot checks, and requires the original run ID and RAM
canary. It sends the input once and polls at most ten times; absent, duplicate,
stale, foreign or restarted responses refuse acceptance without retransmission.
The managed report records this response before crediting the cycle. Existing
Binder/ADB/display, durable app data, clock and real microVM lifecycle gates remain.

The final Android Python suite passed 34 tests, including response refusal cases
and both successful managed cycle hooks. The offline APK builder compiled the
actual Activity and executed CounterState JVM tests, then aligned, signed with a
disposable test key and verified the APK. Result: 16,785 bytes, SHA256
`9cac1ae8cc642adea652cd5460184ab188359d620fc6ecd6b821d189aa04cb5a`.
Local receipt: `/Users/cristian/.local/share/agents-cloud-tools/android-integration-validation-xxvhn88j/input-probe-apk/build-receipt.json`.
Command: `python3 scripts/lab/build_android_counter_apk.py --sdk /Users/cristian/Library/Android/sdk --jdk /Users/cristian/.local/share/mise/installs/java/temurin-17.0.19+10 --output /Users/cristian/.local/share/agents-cloud-tools/android-integration-validation-xxvhn88j/input-probe-apk`.
No APK was installed and no live input or Android microVM acceptance is claimed.
Hardware admission still requires 6 vCPU, 20.5 GiB available RAM and 196.375 GiB
free data space; current lab02 does not meet that contract.

## Current-revision PostgreSQL validation

At revision `f1ce3224fccd70ad1f08f9cd47afbcf20e425f5e`, the root reviewer ran
`CGO_ENABLED=0 GOFLAGS=-buildvcs=false go test -tags=integration ./internal/machines -run '^TestAndroid' -count=1 -v`
against the existing isolated local PostgreSQL test database. All three top-level
tests passed (package duration 1.559s): unauthorized project/viewer/session and
revoked-session refusal; queue replay, session binding and late revocation; and
pinned Android runtime shape/kernel admission. The database URL was supplied only
through the private environment and is not recorded here. Sanitized local output:
`/Users/cristian/.local/share/agents-cloud-tools/android-pr258-pg-validation.txt`.

Review confirmed that the NetworkConfig extraction preserves its fields and
validator unchanged, with a guestprotocol type alias. Review also inspected the
per-resume input collector's fixed loopback ADB command, single injection,
process identity checks and bounded response polling. These are reviewed slices;
review of the complete integration remains in progress. These database tests do
not establish live Android boot, Binder, display/input, or checkpoint acceptance.

## Integration source review

Root and the coordinated runtime reviewer completed source review at
`0a488f8e778beadc3d92b1d5150aa4ebada76d65` with no blocking findings.
Root checked API/session authority at admission, delivery and execution;
typed guest action routing; immutable committed-upload consumption and bounded
APK parsing; display identity/orientation leases; the input collector; and shared
network configuration extraction. The runtime reviewer checked startup,
persistent image/service wiring, managed checkpoint execution, resource-policy
selection and merge-conflict integration. Managed Android leaves the optional
helper envelope disabled and expects no helper policy; API-only mode enables and
passes its explicit policy. Existing network qualification provenance remains
preserved.

Root also ran `CGO_ENABLED=0 TMPDIR=/tmp GOFLAGS=-buildvcs=false go test ./internal/androidops ./internal/androiddisplay ./internal/androidorientation ./internal/androidtext ./internal/guestexec ./internal/guestprotocol ./internal/hostruntime ./internal/desktoprfb -count=1`.
All eight native package suites passed (hostruntime 13.414s). Linux-only bodies
are not part of that native result; their prior controlled Linux evidence remains
separately described above. This review approves source integration only. The
original cold, two-cycle and 100-cycle Android microVM gates remain unproven.
