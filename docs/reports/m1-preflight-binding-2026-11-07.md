# Qualification preflight-policy binding

Installed-service run `service-split-baa63eee6496` passed in 19.756743 seconds with cleanup and normalized lab-network preservation. The automatic node qualification now binds the helper's configured preflight policy and stable storage/platform identity into its host generation, and checks that preflight passes both before execution and after cleanup. Node state remains `Validating`; no Ready transition is added.

## Binding and failure behavior

The trusted helper observes its fixed installer configuration and rejects qualification when status is not `PreflightPassed`, a blocking/reboot finding exists, clock synchronization or systemd is absent, KVM/CPU virtualization is unavailable, required cgroup controllers are missing, configured memory/disk floors are unmet, or supported platform/storage identity cannot be established.

The digest includes the complete non-secret installer configuration (including artifact pins and admission floors), machine identity hash, Ubuntu version, architecture, kernel, filesystem type, mount identity, data device/inode and sorted cgroup controllers. Available memory/disk values and observation timestamps are excluded from the digest because they fluctuate; the configured floors are still checked on every observation. A floor/pin/configuration or stable storage identity change requires a new qualification generation.

`RunWithPolicy` runs the observer inside the durable smoke journal flow before intent allocation and again after runtime cleanup. Failure or a changed digest on the final observation prevents a successful receipt from being written. The read-only helper generation endpoint uses the same observer, so heartbeat generation and execution evidence bind the same policy. Low-level unbound smoke APIs remain diagnostic evidence and cannot satisfy current control-plane qualification acceptance.

## Existing evidence after upgrade

Historical clean receipts remain readable and validated as smoke history. Current qualification additionally requires `preflight_policy_sha256` within the bound host generation. The agent can reopen older accepted state, but a new bound generation causes a fresh challenge; missing binding from an older helper causes it to omit the generation and invalidate prior evidence.

Control-plane inventory and heartbeat acknowledgements no longer count stored unbound receipts as `linux_smoke_current`, even before a new agent heartbeat arrives. No historical rows are deleted and exact past timestamps remain intact. This distinction avoids both promoting obsolete evidence and rejecting all clean persisted client state merely because the qualification requirements advanced.

The binding is within the trusted host/mTLS model. It is not an approved-artifact allowlist or remote attestation. Existing `storage.reflink_unverified` observations remain explicitly unqualified: the digest does not turn an observation into a successful reflink test.

## Validation

On Go 1.27.3 with the isolated lab PostgreSQL:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./internal/enrollment
go vet -tags=integration ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./internal/enrollment
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification
```

All passed. Package race-test durations were 1.748, 6.260, 1.305 and 8.210 seconds. Tests cover volatile-observation stability, policy-floor/storage-identity changes, failed clock/reboot/KVM/memory/disk/mount/controller/status/findings, final-observation generation drift, historical client-state acceptance and immediate retirement of unbound control-plane evidence. Existing durable-retry, network/isolation and journal checks remained green. Python syntax and diff checks passed.

The [live receipt](evidence/m1-preflight-binding/service-split-baa63eee6496.json) includes the actual automatic accepted qualification with preflight digest `15df4c16db515e1f36ab42b16d2e8d3fbe8f280d182ba2da9abe680920556298`, preserved qualification across node/control-plane restart, the managed runtime checks and cleanup. [143 final source/module/SQL/harness hashes](evidence/m1-preflight-binding/tested-source-sha256.json) match the tested VM. The initial build caught an incorrect field reference in observation validation and stopped before runtime execution; it was corrected before the recorded final tests and live run.

## Preservation and next gates

All runtime changes stayed inside `agents-cloud-m0-01`. The fresh [parent observation](evidence/m1-preflight-binding/parent-observation.json) retained all eight baseline container ID/name pairs and normalized firewall rules. 54/55 baseline services were running; the previously recorded rtkit-daemon discrepancy persists and uuidd was additionally running. Cause remains unknown; no parent service was changed or restarted.

Next requirements include actual product-path reflink/clone qualification with explicit runtime-workspace-to-data-mount binding, approved artifact policy and the complete Ready acceptance rule, explicit recovery/retention and runtime reconciliation. Original independent-host/off-host, Android-cycle, active-I/O and subsequent M2–M7 gates remain open. Passing this increment does not close M0 or M1.
