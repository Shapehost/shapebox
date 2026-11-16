# Protected qualification provenance

Fresh fleet qualification now captures full observed root and qualification-lane
host generations when both profiles have explicit runtime shapes and the helper
has a complete resource envelope. The capture occurs around the actual successful
smoke operation. It stores the unchanged smoke receipt and its hash in a separate,
immutable helper-owned sidecar, preserving existing receipt serialization.

Root and lane workspaces are opened through protected no-follow ancestry and
remain pinned by descriptors during observation and capture. Their device/inode
identities must match both observed generations and the original named paths.
Root/lane generation drift, an unrelated receipt, incomplete evidence, or a
replaced workspace cannot produce a valid capture. Historical receipt lookup
never backfills provenance from current observations.

Root and lane may have different network device layouts. Both compatibility
observations are stored as observed. Host identity, kernel, CPU, microcode and
Firecracker/jailer versions must agree; a resolver accepts only one of the exact
observed compatibility values. It never rewrites a captured generation or invents
a device-layout hash.

Captures live under `qualification-provenance/<challenge-id>.capture.json` in the
fleet workspace. Each record is limited to 64 KiB and the directory is limited to
256 records (16 MiB reserved in qualification storage admission). Records are
never automatically overwritten or pruned. Reaching the bound refuses further
capture; it does not silently discard retained historical evidence. Read-only
lookup rechecks the canonical capture bytes and the matching retained smoke
receipt. Missing or legacy incomplete provenance cannot authorize a transition.

This change does **not** assert control-plane acceptance or grant launch
permission. The next integration must bind the capture to an authenticated,
CP-signed acceptance of the exact node/challenge/epoch/generation/receipt hash.
Node-forwarded unsigned acceptance JSON is insufficient. Transition execution
must additionally resolve both protected records, observe the current environment,
verify checkpoint payload and process fences, and obtain fresh action-specific
execution authority. The original retained legacy checkpoint without historical
root/resource-envelope evidence remains unsupported for helper-upgrade resume.

Validation uses injected generation/smoke observers with real protected filesystem
records. It covers fresh capture, historical lookup, immutable replay, replaced
root/lane paths, generation drift, missing envelope, mismatched receipt generation,
and refusal to backfill an existing complete historical journal. These tests are
not a real Linux qualification or restored-microVM acceptance run.

## Frozen validation

Source `93b69d38ce6993c7b829eb3d0414ba4ba6ed133d` passed root source review
without blocking findings. Native focused provenance/generation/policy tests passed
in 0.442s. A bounded isolated Linux ARM64 container ran the frozen test binary
(SHA prefix `46f4b69d`) with three top-level tests and five negative subcases:
all passed, with no skips. The log is retained locally as
`qualification-provenance-93b69-linux.txt` under the tools evidence directory.
Observers and smoke execution were injected; filesystem permissions, descriptor
pins, canonical capture writes/reads and historical refusal were real. This is
not actual qualification, CP acceptance, or restored-microVM evidence.
