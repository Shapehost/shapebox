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
