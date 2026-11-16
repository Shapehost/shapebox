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
256 captures plus one 4 KiB acceptance binding per capture (17 MiB reserved in qualification storage admission). Records are
never automatically overwritten or pruned. Reaching the bound refuses further
capture; it does not silently discard retained historical evidence. Read-only
lookup rechecks the canonical capture bytes and the matching retained smoke
receipt. Missing or legacy incomplete provenance cannot authorize a transition.

The capture alone does **not** assert control-plane acceptance or grant launch
permission. The separate signed binding below authenticates CP acceptance of
the exact node/challenge/epoch/generation/receipt hash.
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


## Signed acceptance binding

After the authenticated control plane accepts the exact qualification receipt,
normal runtime-enabled node workers fetch the helper's local capture and request
`/v1/nodes/qualification/provenance-authorize`. The control plane rechecks the
current node, challenge, epoch, generation, receipt hash and acceptance interval.
It signs a separate 30-second `linux_qualification_provenance_accept` grant over
the complete acceptance and capture hash. This grant cannot authorize checkpoint
resume or any runtime action.

The helper resolves its protected capture and retained receipt again, verifies
the configured node identity/signature, and immutably writes
`<challenge-id>.accepted.json`. An exact replay returns the original binding;
a changed epoch/receipt cannot overwrite it. Historical reads verify the original
signature at its issue time, retaining evidence after the short binding grant
expires. Current transition policy and execution authority remain separate gates.
Unsigned node-forwarded acceptance JSON never becomes protected acceptance.

The node persists completion only after the helper acknowledges the binding.
Lost acknowledgements retry the same capture; already completed bindings avoid
repeated HTTP/helper work. Missing legacy capture is recorded as unavailable and
does not fabricate provenance or prevent ordinary same-stack qualification.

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


## Signed acceptance validation

Focused native tests cover capture/acceptance contracts, helper signature and
scope boundaries, node retry after a lost helper acknowledgement, unavailable
legacy capture, and existing checkpoint grants. Root-owned filesystem cases skip
on macOS and require the separate Linux test run; native success is not Linux
positive-path evidence.

Actual isolated local PostgreSQL checks cover exact accepted-receipt authority,
stale epoch and altered-receipt refusal, plus mTLS/browser/strict-body HTTP guards:

```
go test ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./internal/executiongrant -run 'TestQualification|TestHistoricalAcceptedProgress|TestCheckpoint' -count=1
go test -tags integration ./internal/machines ./internal/httpapi -run 'TestQualificationProvenanceAuthority|TestEnrollmentHTTPRequiresMTLSAndRevocation' -count=1
```

Both commands passed against the composed source. The database test uses a private
isolated local database configuration, not the lab or a live control plane.
No remote host, installed helper, real qualification or transition execution was
changed or tested by this source slice.

### Frozen Linux acceptance tests

Root reviewed source `a645cf87226628bac116e131ca1526c92200fc33` without
blocking findings. The unchanged ARM64 hostruntime test binary SHA256
`6dcd214f77b28c5ee5fbd0b995076317ef9cfcac95d74f8f7ec7ae66e223da48`
passed all five top-level provenance tests and thirteen subcases, with no skips
and exit zero, using this bounded isolated local command:

```sh
docker --context colima run --rm --init --user 0:0 --read-only --network none \
  --cap-drop ALL --security-opt no-new-privileges --memory 1g --cpus 1 \
  --pids-limit 128 --tmpfs /run:rw,nosuid,nodev,mode=0700,size=64m \
  -e HOME=/run -e TMPDIR=/run \
  --mount type=bind,src=/Users/cristian/.local/share/agents-cloud-tools/qualification-provenance-acceptance-linux-arm64.test,dst=/test,readonly \
  --entrypoint /test sha256:8efafb5922b98d5effdccb914f7848c556bdfe45d954a6e2b06b850a6ce52db8 \
  -test.run '^TestQualificationProvenance' -test.v
```

Output is retained in the root tool transcript, chunk `38c121`; no standalone
log file was created. Capture observers and smoke execution were injected;
protected filesystem records and Ed25519 verification were real. This is unit
and filesystem integration evidence, not an installed qualification or microVM
transition. The authority transaction holds the node row's `FOR UPDATE` lock
through signing and commit, serializing generation/qualification replacement.
