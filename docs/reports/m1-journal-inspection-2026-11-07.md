# Historical helper journal inspection

Installed-service run `service-split-4adad537b079` passed with verified cleanup in `agents-cloud-m0-01`. The helper now exposes read-only historical receipt lookup, including after artifact drift and restart. This provides evidence needed for qualification recovery; it does not reset client progress, retire challenges, repair uncertain runtime state or implement full recovery.

## Interface and trust boundary

```sh
node-agent smoke-inspect --helper-socket /run/agents-cloud-helper/helper.sock --operation-id CANONICAL_32_HEX_ID
```

The command uses `GET /v1/linux-smoke/receipts/{id}` through the existing root-authenticated Unix socket. The helper still admits only the configured agent UID. Requests must use a canonical lowercase hexadecimal operation ID, no query, no body and GET. Lookup shares the single smoke admission slot and exclusive workspace lock. No client-supplied paths or commands are accepted.

The response is version 1, scope `linux_smoke_history`, `ready:false`, the requested `operation_id`, `found` and an optional exact historical `receipt`. A missing record returns HTTP 200 with `found:false`; it is not permission to clear an uncertain started attempt. Unknown, incomplete, malformed, mismatched, unsafe or cleanup-unverified journal records prevent lookup. Failure returns bounded diagnostics without private paths. A clean failed receipt is inspectable and returns a successful inspection response, while retaining its original unsuccessful runtime result.

The shared journal scanner validates protected record ownership/modes, IDs, format, generation bindings, timestamps and intent/receipt pairing across the complete bounded journal. Lookup performs no runner invocation, artifact observation, path creation, file write, repair or fsync. Existing empty journals are treated as uncertain rather than evidence of no prior work.

Helper startup uses a protected metadata-only profile loader so historical evidence remains accessible when current artifacts are missing or changed. This loader is not execution authorization. Both runtime smoke and current-generation observation still perform full artifact verification and fresh prerequisite/policy checks before allocation. Historical lookup never turns an old receipt into current qualification.

## Validation

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/hostruntime ./internal/localhelper ./cmd/node-agent
go vet ./internal/hostruntime ./internal/localhelper ./cmd/node-agent
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification --readiness-policy --journal-inspection
```

All passed on Go 1.27.3 in the isolated lab. Race-test durations were 2.141, 6.262 and 1.012 seconds. Unit tests cover missing lookup without allocation, historical profile drift, unfinished/corrupt/symlink/unknown/empty journals, lock contention, metadata-only loading with unavailable artifact files, strict HTTP validation and response scope/identity checks. Existing smoke execution, replay, policy, shutdown and transport tests remain green.

The [live receipt](evidence/m1-journal-inspection/service-split-4adad537b079.json) records exact success and clean-failure lookup, missing-ID lookup without allocation, helper restart with an intentionally changed fixture root image, continued historical lookup, denial of a new launch against the changed image, malformed-journal refusal and unchanged journal hashes. The fixture restores its own original root-image byte in a finally block. Existing automatic qualification, Ready approval/revocation and managed service-stop cleanup also passed.

[156 source/module/SQL/harness hashes](evidence/m1-journal-inspection/tested-source-sha256.json) match the tested VM files. Python syntax and diff checks passed. No production or parent-server runtime changes were made.

## Preservation and next work

The [parent observation](evidence/m1-journal-inspection/parent-observation.json) at 08:14:09Z preserves eight container ID/name pairs and normalized firewall rules. The previously observed rtkit discrepancy remains 54/55 baseline services, with uuidd additionally running; cause remains unknown and no parent service was changed.

Next implement the [recovery transaction](../architecture/qualification-recovery.md): authenticated control-plane status/compare-and-swap retirement, immutable client history and serialized progress publication. A missing helper record alone cannot fence a delayed launch. Ambiguous runtimes remain blocked. Qualification retention, runtime reconciliation, scheduling and the original M0–M7 gates remain open.
