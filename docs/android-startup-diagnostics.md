# Fixed privileged profile and sanitized startup stages

Read-only inspection of failed frozen run `android-persistent-17d7caae612c`
found the pinned image and a created container with zero start/finish timestamps,
PID 0, no OOM flag, and no recorded runtime error. Its retained HostConfig contains
exactly `SecurityOpt=["label=disable"]`, Docker's implicit privileged SELinux
label default. Frozen startup rejected every nonempty SecurityOpt list before
starting the container. This establishes a concrete profile rejection compatible
with the retained never-started state; the original generic service error does
not identify its precise command boundary. No ADB or OOM cause is inferred.

Startup and readiness now share `ValidSecurityOptions`: the fixed privileged
profile accepts an empty list or exactly one `label=disable`. Duplicate options,
extra seccomp/AppArmor settings, different labels and nonprivileged profiles are
refused. Existing devices, mounts, image, network, command and other startup
profile constraints remain enforced. The sanitized exact retained HostConfig is
embedded in `internal/androidruntime/testdata/captured-hostconfig.json` for
regression coverage; tests preserve and start the exact existing container rather
than creating or importing a replacement.

Failures now report a source-defined stage: startup identity/lock, storage,
Docker info, input/forward firewall, image list/archive/load/inspect, container
list/create/inspect-before/image-profile/start/inspect-after, or ADB connect.
The error still matches `ErrUnconfirmed` through `errors.Is`. It does not include
child stderr/stdout, command arguments, environment, credentials or underlying
error text. Stages locate a failed phase, not a proven underlying cause. No new
retry, repair, restart or cleanup behavior is introduced.

Private retained evidence:
`/Users/cristian/.local/share/agents-cloud-android-cold-6bf8778-kphp_obf/retained-container-profile.log`
and adjacent `retained-container-state.log` / `retained-disk-inspection.log`.
The Python diagnostic's User/WorkingDir equality booleans compared missing JSON
with empty strings; they are not evidence of a Go profile mismatch, because Go
normalizes absent string fields to empty strings. The earlier failed run remains
unchanged with its deadline failure and verified fixture cleanup.

Local validation: native `go test -race ./internal/androidruntime
./internal/guestprotocol` passed (1.236s / 1.233s). Linux/amd64 runtime and protocol
test binaries compile, including the embedded captured-profile fixture, exact
security-option refusal tests and stage/error redaction regressions. Actual Linux
execution, fresh cold Android startup and managed two/100-cycle gates remain
pending; this change claims no runtime acceptance.

Root reviewed exact source `358a1707a93e6fb70d7531591d3d7900fd671065` without
blocking findings. Actual Linux/arm64 execution passed all six selected runtime
top-level tests and all ten `^TestAndroid` protocol top-level tests without skips,
including the captured privileged profile, security-option negatives and
sanitized stage failures. Executed binary SHA-256 values matched:

- Runtime: `f4a3f77e39d73652718b8057f63cc813f3adbcc67fbaf0fd2f8b9596fcbb9dea`.
- Guest protocol: `75268dc7ec5f5502d67e06585e9116ac496905223ca81b6df96f159c4ff3e0e7`.

Private evidence is retained at
`/Users/cristian/.local/share/agents-cloud-reboot-atomic-358a170-runtime-ynm0cqbo`
and `/Users/cristian/.local/share/agents-cloud-reboot-atomic-358a170-guest-8dnpvwus`.
Both runs preserved original containers and removed their owned test container.
This supersedes the pending actual Linux execution statement above. A rebuilt
candidate and fresh cold/managed two/100-cycle acceptance remain pending; the
frozen failed candidate and original failure evidence are unchanged.
