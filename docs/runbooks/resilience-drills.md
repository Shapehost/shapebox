# M7-02 resilience drills — specification ready, installed execution pending

This runbook defines the M7-02 drills: host power loss, node↔CP network partition, PostgreSQL outage, object-store outage, node certificate rotation, execution signing key rotation, node drain and host upgrade with suspended checkpoints. Each drill states its preconditions, the injected fault, the expected safe behaviour, the evidence an installed run must record, cleanup, the local tests that already prove the source-level half, and what only an installed lab run can show.

The same definitions are typed data in [`internal/resiliencedrill`](../../internal/resiliencedrill/catalog.go). A test keeps this runbook, the catalog and the referenced test names in step. **No drill has run on an installed lab host.** Local tests prove CP and node source behaviour against real PostgreSQL and fake helpers/object stores. They do not prove KVM, power, service-manager, kernel or network behaviour.

## Scope and authority

- Run drills only on hosts and installations explicitly authorized for that run. Lab hosts have one owner at a time (see [milestone execution order](milestone-execution-order.md)). Never touch the LAN parent, its other labs, or any shared database or object store.
- Inject faults only with owned, removable mechanisms that are recorded before use: an owned packet-filter table on the lab VM (for example an nftables table named `agents_cloud_drill`), stopping the installation's own PostgreSQL or object-store unit, hypervisor power control of a lab VM, or the bounded [`internal/faultnet`](../../internal/faultnet/proxy.go) loopback proxy when a component is configured to reach its dependency through it. Never change host-wide firewall policy, routing or other tenants' services.
- A drill that cannot verify cleanup is recorded as `failed` or `aborted`. Its fixtures stay in place for typed recovery and are never deleted ad hoc.

## Common procedure

1. Freeze the exact reviewed revision of every installed component and record it.
2. Capture `fixture_inventory_before`: machines, checkpoints, reservations, node inventory and `GET /v1/nodes/{node}/maintenance-plan` (`shapebox user node-maintenance-plan --node NODE`) for every node involved.
3. Generate an empty record with `go run ./cmd/lab-resilience-drill template DRILL_ID`. Fill it as the run proceeds. Observations hold short sanitized values or SHA-256 digests of artifacts kept in restricted storage. Never include credentials, tickets, private keys, DSNs or access-bearing URLs.
4. Inject the fault and record `fault_injected_at`. Observe, then clear the fault and record `fault_cleared_at`.
5. Verify every expected safe behaviour. Any behaviour that did not hold is a deviation, and the verdict is `failed`.
6. Clean up and capture `fixture_inventory_after` and `duplicate_runtime_check`, which lists per-host Firecracker processes/cgroups and shows at most one runtime per machine.
7. Run `go run ./cmd/lab-resilience-drill validate RECORD.json`. A `passed` record requires every evidence key, zero deviations and verified cleanup. Validation checks completeness and obvious secret leakage; it cannot check that the observations are true.

Common evidence keys for every drill: `revision`, `environment`, `fixture_inventory_before`, `fixture_inventory_after`, `duplicate_runtime_check`.

### Compare a class (ii) rollback offline

For an authorized L10 rehearsal retain the original installation and
journal, the independent issuer head, the registration made before
restart and the authenticated control-plane confirmation. Capture the
source and restored helper observations and systemd invocation IDs
independently. Check for the pending marker after settlement. Preserve
the actual inventory and duplicate-runtime reports in restricted storage.

Use the reviewed `lab-resilience-drill review-upgrade-rollback -` binary
with the private comparison record on standard input. Supply version 1
in [rollbackComparison field order](../../cmd/lab-resilience-drill/rollback.go)
using the Go JSON encoding with UTC times. Formatting whitespace is
allowed. The input limit is 128 KiB. Hash the compact Go receipt bytes
without a final newline. Supply lowercase SHA-256 references to both
inventories and the duplicate-runtime check.

The command compares seven- and nine-stage rollback receipts, issuer
and plan bindings in the supplied records, heartbeat timing, the new
invocation and the restored generation with its new cgroup inode. It
requires an absent marker and a distinct staged executable. A consistent
result reports `installed_acceptance=not_assessed`. Verify record origin,
installed files, process continuity, inventory contents and cleanup
separately. This command grants no dispatch or recovery authority.

## Invariants every drill checks

- No silent failover: database epochs, heartbeat age and lease expiry are never evidence that a runtime stopped. An ambiguous runtime stays bound to its node, with its reservations, until fresh node evidence or operator-verified fencing exists.
- No duplicate active runtime and no second incarnation of a machine.
- A RAM/device checkpoint is never moved to another host, and resume never falls back to a cold boot silently.
- Durability is reported only after verified remote storage with the manifest written last.
- During an outage the CP refuses mutations with retryable errors and never reports a mutation as successful. A retry with the same idempotency key yields exactly one durable operation.

## `m7-network-partition` — node↔CP partition

**Preconditions.** Two qualified nodes, A and B, in one pool, with the CP on a separate host or VM. A runs one machine whose guest counter advances once per second, and holds one suspended local-only checkpoint. An owned rule set on A can drop only A→CP control traffic.

**Fault.** Blackhole A→CP for at least 5 minutes, longer than the 2-minute heartbeat freshness window. Variant: refuse (RST) for 30 seconds, then a partial partition in which only desired-state reads succeed.

**Expected safe behaviour.**
- A's guest counter keeps advancing.
- A starts, stops and deletes nothing without a fresh grant, even if the last desired state it saw was `stopped`.
- node-agent reports retryable errors and backs off (1s doubling, capped at 30s). It does not exit.
- On the CP:
  - heartbeat is not current and `runtime_current=false`;
  - the plan reports `runtime_ambiguous_requires_verified_fencing`;
  - new placements land on B, with no second incarnation and all reservations held;
  - resume of A's checkpoint is refused.
- After the partition heals:
  - heartbeat sequences stay monotonic;
  - the same Firecracker PID and start ticks continue;
  - pending ACKs and reports replay idempotently.

**Evidence.** [Record network fault timing](#network-fault-timing) for `fault_window`, then provide `guest_counter`, `plan_during`, `plan_after`, `runtime_identity`, `incarnation_count`.

**Cleanup.** Remove the owned rule set and verify that nothing remains. Then run typed stop/delete for the fixtures and verify on A and B that cgroups, netns, taps and reservations are released.

**Local coverage.** `TestPartitionedNodeKeepsRuntimeAndMutatesNothing` (nodeclient), `TestPartitionedNodeRuntimeStaysAmbiguousAndBound` (machines, PostgreSQL), `TestProxyForwardRefuseBlackholeAndRestore` (faultnet), `TestReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart` (nodeclient).

**Installed run needed for.** Guest workload continuity, and proof that no node-side kill happens on disconnect.

## `m7-host-power-loss` — host power loss

**Preconditions.** A and B are qualified and the CP runs outside A. On A:
- one running machine under sustained disk writes;
- one suspended local-only checkpoint;
- one stopped machine with a verified remote publication.

Out-of-band power control for A (BMC/PDU, or hypervisor destroy for a nested lab VM) must have a log that can be captured.

**Fault.** Hard power-off of A with no shutdown. Keep A off for at least 5 minutes, then power it on. Record the observed power-off and power-on instants as `fault_injected_at` and `fault_cleared_at`. A shorter interval cannot validate as `passed`. Keep the independent power log for review. The [local timing tests](../reports/s35-soak-evidence-2026-12-14.md#host-power-loss-duration) check the timestamps only.

**Expected safe behaviour.**
- While A is off:
  - nothing is marked stopped or deleted;
  - nothing is relaunched on B;
  - reservations stay held;
  - the running machine is ambiguous.
- The local-only checkpoint is reported unavailable or stranded, never durable.
- The publication can be restored on B only as an explicit new machine.
- On power-on, A has a new boot ID and node generation, and qualification is invalidated. The checkpoint is stranded, and resume is refused without a silent cold boot.
- The ambiguous machine is resolved only through node evidence (a fresh observation, or typed reboot/cold recovery that acknowledges process loss).

**Evidence.** `power_off_proof`, `boot_ids`, `plan_during`, `plan_after`, `checkpoint_resolution`, `publication_restore`.

**Cleanup.** Run typed recovery/stop/delete for every fixture and delete the publication. Verify that A and B have no residual runtime, network or storage objects.

**Local coverage.** `TestPartitionedNodeRuntimeStaysAmbiguousAndBound`, `TestNodeMaintenancePlanDrainUpgradeAndStranding`, `TestCheckpointColdRecoveryAuthorityAndFreshBoot` (hostruntime), `TestOwnershipSingleUseAndMemoryPin` (checkpoint).

**Installed run needed for.**
- Actual power loss and survival of fsynced journals.
- Old-boot checkpoint recovery, which is still held in source.
- Fencing: there is no BMC/STONITH integration, so fencing evidence is supplied by the operator.

## `m7-database-outage` — PostgreSQL outage

**Preconditions.** An installed CP with its dedicated PostgreSQL, and one node with a running machine and a guest counter. A request driver issues creates and stops with fixed idempotency keys and records every HTTP status.

**Fault.** Stop PostgreSQL, or drop its port, for 2 minutes while requests and node calls are in flight. For the timeout variant, blackhole the port for the same interval. Record the observed outage start and end as `fault_injected_at` and `fault_cleared_at`. The [record validator](../reports/s35-drill-records-2026-12-14.md) rejects a pass below two minutes.

**Expected safe behaviour.**
- `GET /readyz` answers `503 database_unavailable` within its 1s cache plus 2s probe timeout, while `/healthz` stays 200.
- Every mutating API and node call answers `503 temporarily_unavailable`. No mutation returns 2xx.
- Running machines continue, and node agents back off and keep their journals.
- After recovery:
  - `/readyz` returns 200;
  - retries with the same keys produce exactly one operation, machine and reservation per key;
  - pending ACKs and reports replay.

**Evidence.** `readiness_timeline`, `status_histogram`, `operations_per_key`, `guest_counter`.

**Cleanup.** Restart PostgreSQL, verify that migration checksums are unchanged, and tear down the fixtures.

**Local coverage.** `TestDatabaseOutageFailsClosedAndRetriesExactlyOnce` and [`TestDatabaseOutageWithQueuedAdmissions`](../reports/database-outage-queue-2026-12-14.md) (machines, PostgreSQL through faultnet), `TestReadyzTracksDatabaseOutageAndRecovery` (httpapi, PostgreSQL through faultnet), `TestReadyzFailsClosedWhileDatabaseUnreachable`, `TestReadinessCacheIsBoundedAndSingleFlight`, `TestReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart`.

**Installed run needed for.** Behaviour of the service manager and connection pool, and the real node-agent backoff, under a multi-minute outage.

## `m7-object-store-outage` — object-store outage during publication

**Preconditions.** The publication backend points at an isolated S3-compatible store. There is a stopped-machine snapshot that spans several chunks.

**Fault.** Stop the store after at least one chunk is stored, and keep it down for at least three worker passes. Variants: down before the first PUT; down exactly when the manifest is written.

**Expected safe behaviour.**
- The publication stays pending. The CP never marks it verified, and no manifest object exists.
- The node journal keeps the intent without a result, and staging stays reserved. Running machines are unaffected.
- After recovery, the same publication identity resumes, reuses the stored chunks and completes exactly once. A restore on another node verifies.

**Evidence.** `object_listing_during`, `publication_states`, `final_manifest`.

**Cleanup.** Delete the publication through the typed path, verify that the prefix is empty, and release staging.

**Local coverage.** `TestPublicationObjectStoreOutageNeverMarksDurableAndResumes` (nodeclient; three outage points), `TestPublicationWorkerRecoversLostManifestAndAcknowledgements`, `TestCancellationAfterPutRetainsSameIdentityForRetry` (snapshotpublication), `TestSDKServiceErrorSanitizedAndBounded` (snapshotstore).

**Installed run needed for.** Real S3 client timeouts, long outages, and staging disk pressure.

## `m7-node-certificate-rotation` — node mTLS rotation and expiry recovery

**Preconditions.** A node with one suspended checkpoint and one running machine.

**Fault.** Force a rotation and kill node-agent between rotate and acknowledgement, then restart it. Variant: keep node-agent stopped until its certificate expires, then follow [expired node certificate recovery](../node-certificate-recovery.md).

**Expected safe behaviour.**
- Node ID, generation, sequence, assignments and holds are preserved, and the checkpoint is not stranded.
- Resume is authorized only for the new identity. The old certificate is refused after acknowledgement or overlap.
- Expired-certificate recovery invalidates qualification, so resume waits for requalification. The checkpoint survives, and enrollment is never used as a fallback.

**Evidence.** `certificate_fingerprints` (SHA-256 only), `node_certificate_states`, `resume_result`.

**Cleanup.** Delete the operator ticket file, then run typed stop/delete for the fixtures.

**Local coverage.** `TestSuspendedCheckpointResumesAfterNodeCertificateRotation` (machines, PostgreSQL), `TestRotationReplayOverlapAckAndSequence`, `TestCertificateRecoveryExpiredSameNode` (enrollment, PostgreSQL), `TestRotationSurvivesLostResponsesAndRestarts`, `TestCertificateRecoveryLostReplyReopenPreservesIdentityAndJournals` (nodeclient).

**Installed run needed for.** Rotation with a live suspended checkpoint on an installed node. Today there is only bounded installed evidence for same-node certificate recovery.

## `m7-execution-key-rotation` — CP execution signing key rotation

**Preconditions.** An operation whose terminal result re-verifies a retained grant (for example an ordinary resume recovery), admitted and granted but not yet completed. A suspended checkpoint on the same node.

**Fault.**
1. Before the rotation, stage the helper runtime trust: the next key as `public_key` and the active key in `retired_public_keys` (same bounds as the CP: unpadded base64url Ed25519 keys, at most four, distinct, verification only). Restart the helper once, at a quiet time, by the service procedure.
2. Replace the execution signing key.
3. Restart the CP with the replaced public key in `execution_retired_public_keys`. The helper is not restarted at cut-over.

**Expected safe behaviour.**
- The in-flight operation completes, and fresh grants are signed only with the new key.
- Across cut-over, the helper accepts old-key grants only within their original validity, plus new-key grants. The checkpoint resumes with a new-key grant.
- The helper picks the verifying key by the grant's `key_id`. A grant that names a retired key but carries another signature is refused.
- After the old key is removed from the helper's `retired_public_keys`, the helper refuses old-key grants.
- If the retired key is not listed, retained records fail closed.
- A key replaced for suspected compromise is never listed.

**Evidence.** `key_ids`, `inflight_completion`, `old_key_refusal`, `resume_result`.

**Cleanup.** Once no non-terminal record references the old key, remove it from the CP and helper configuration and destroy the old private key under the custody procedure.

**Local coverage.** `TestOrdinaryRecoveryCompletesAcrossExecutionKeyRotation` (machines, PostgreSQL), `TestRetiredExecutionKeysAreBoundedVerificationOnly`, `TestRetiredExecutionKeysRequireSigningAndBoundedDistinctKeys` (config), `TestRuntimeTrustRetiredKeyCutOverWithoutRestart`, `TestRuntimeTrustRetiredKeyBounds`, `TestTransitionEvidenceAcceptsRetainedRecordsUnderRetiredKey` (localhelper), `TestRuntimeTrustRetiredKeysMatchCPBounds` (serviceinstall).

**Installed run needed for.**
- Staging `retired_public_keys` still needs one helper restart before the rotation. The effect of that restart on running VMs must be shown.
- Read-only helper lookups (transition evidence, transition resume lookup) try every trusted key, current first. Side-effecting helper operations re-verify retained records that embed a grant (transition authorizations, accepted qualification provenance) only under the key that signed the current request, and evidence needs both acceptances under one key. A mixed-key history therefore still fails closed.
- Production key custody (M7-05) is open.

## `m7-node-drain` — drain with suspended RAM checkpoints

**Preconditions.** Node A with running, suspended and stopped machines. Node B qualified with capacity. A publication backend configured.

**Procedure (no fault).**
1. Read A's maintenance plan.
2. Switch A to draining: `shapebox user node-maintenance-set --node A --from active --to draining`. New placement, start, restore, suspend, cold recovery and checkpoint transitions on A are refused. Resume, stop, delete, snapshot and publication of machines already bound to A are allowed.
3. Confirm that a new placement on A is refused.
4. Resume each suspended machine on A, then stop it. Stop the running machines.
5. For each stopped machine, create a snapshot, publish it, and explicitly restore it on B after a capacity check.
6. Switch A to cordoned (`--from draining --to cordoned`). Negative check: attempt to resume one of A's checkpoints and confirm the refusal (`resume_refused_while_cordoned`).
7. Re-read the plan until `runtime_drained=true`. Retained disks are listed until they are moved or deleted.

The transition is admin-only and compare-and-set: `--from` must match the current mode, and an exact retry replays. Every mode change, including a capacity change that sets or clears `maintenance`, is recorded with its actor and shown as `last_maintenance_transition` in the plan. Leaving maintenance is not a typed transition; it still needs current capacity evidence through `node-capacity-set`.

**Expected safe behaviour.** A RAM checkpoint is never offered relocation (`ram_checkpoint_relocation_unsupported`). Moving disks requires an explicit publication restore. No live migration is claimed.

**Evidence.** `plans`, `cordoned_resume_refusal`, `restored_machine`.

**Cleanup.** Uncordon only after fresh qualification. Delete the fixtures and publications.

**Local coverage.** `TestNodeMaintenancePlanDrainUpgradeAndStranding`, `TestNodeDrainModePermitsBoundResumeAndRefusesPlacement` (machines, PostgreSQL), `TestNodeMaintenanceAssessmentSafetyRules`, `TestMaintenanceCheckpointProvenance`, `TestNodeMaintenanceTransitionsAreTyped`.

**Installed run needed for.** Draining mode has run only against PostgreSQL with a fake node. An installed drain of real suspended checkpoints is pending.

## `m7-upgrade-suspended-checkpoints` — host upgrade with suspended checkpoints

**Preconditions.** Node A with one suspended checkpoint, and a staged runtime upgrade (Firecracker/jailer, kernel, microcode, or a reboot).

**Fault.** Run the preflight (`upgrade` in the maintenance plan). Then, on a disposable fixture only, apply the upgrade anyway.

**Expected safe behaviour.**
- The preflight reports `allowed=false` with `ram_checkpoint_relocation_unsupported` until the checkpoint has been resumed and stopped on the unchanged stack. An upgrade also requires the node to be fully cordoned (a draining node reports `node_draining_permits_resume`), heartbeating and drained of runtimes.
- `shapebox node service-plan` and `service-apply` refuse with `ErrUpgradeCheckpointDependency` while the runtime workspace holds checkpoint history that is not verified as fully collected, and with `ErrUpgradeRuntimeNotDrained` for other undrained runtime state. The check is node-local, read-only and runs before any installation side effect. There is no installer override: resolve the checkpoint through the plan's typed choices.
- If the upgrade is forced:
  - A reports a new generation and the checkpoint becomes `stranded`, with `checkpoint_incompatible_with_current_node_generation`;
  - resume is refused;
  - recovery is an explicit cold boot or deletion that acknowledges process loss.
- Helper-only changes use the separate [checkpoint transition](../checkpoint-helper-upgrade-compatibility-design.md) path.

**Evidence.** `preflight_before`, `generations`, `resume_refusal`, `recovery_operation`.

**Cleanup.** Roll back or requalify the fixture host, and delete the fixtures.

**Local coverage.** `TestNodeMaintenancePlanDrainUpgradeAndStranding`, `TestManagedCheckpointRefreshRequiresCurrentAuthority` (machines, PostgreSQL), `TestCheckpointCommandsIdentityAndNoColdFallback`, `TestCheckpointPrelaunchAuthorityAndHistoricalRefusal`, `TestCheckpointTransitionArtifactEnvelopeAndCompatibilityFields` (hostruntime), `TestRuntimeUpgradePreflightRefusesCheckpointDependency` (serviceinstall, Linux root).

**Installed run needed for.**
- After a reboot or kernel change, no refusal probe is possible, and old-boot recovery is still held.
- The installer check guards only the split-service install of a runtime stack. Kernel, microcode and Firecracker/jailer packages changed outside the installer are not intercepted.

## Source changes delivered with this specification

- **`/readyz`**: answers 503 while PostgreSQL is unreachable or read-only (a hot standby, or a role or database whose `default_transaction_read_only` is on; the latter since OPS-07, `TestReadyRefusesReadOnlyDefaultTransactions`). It uses a 1s single-flight cache and a 2s timeout. `/healthz` remains process liveness only.
- **Retired execution keys**: `execution_retired_public_keys` lets CP-retained grant records be verified after a scheduled execution key rotation. Before this change, all ten retained-grant verification paths used only the current signer, so every in-flight recovery, repair, disposal, cleanup or transition record failed closed for good after a rotation.
- **Maintenance plan**: `GET /v1/nodes/{node}/maintenance-plan` and `shapebox user node-maintenance-plan --node NODE` give an administrator-only, read-only drain and upgrade assessment. It refuses RAM-checkpoint relocation, reports stranded checkpoints and ambiguous runtimes, and blocks upgrade until the node is cordoned, heartbeating and drained.
- **Drain-only cordon (M7-02 follow-up)**: `POST /v1/nodes/{node}/maintenance-mode` and `shapebox user node-maintenance-set` move a node between `active`, `draining` and `cordoned` with typed, audited, admin-only transitions.
- **Helper multi-key trust (M7-02 follow-up)**: the helper runtime trust accepts `retired_public_keys`, selected by grant `key_id`.
- **Installer upgrade preflight (M5-06/M7-02 follow-up)**: `serviceinstall` refuses to plan or apply a runtime stack over a workspace with unverified checkpoint history.
- **Fault proxy**: [`internal/faultnet`](../../internal/faultnet/proxy.go) is a bounded loopback TCP proxy with refuse and blackhole modes, used to cut real PostgreSQL connections in tests.

## Running the local coverage

Use the pinned toolchain and an isolated disposable PostgreSQL, as described in the [development guide](../development.md):

```sh
export GOTOOLCHAIN=local
go test ./internal/resiliencedrill ./internal/faultnet ./cmd/lab-resilience-drill
go test -race ./internal/nodeclient -run 'TestPartitionedNode|TestPublicationObjectStoreOutage'
go test ./internal/httpapi -run 'Readyz|Readiness'
go test -tags integration ./internal/machines -run 'TestDatabaseOutage|TestNodeMaintenancePlan|TestNodeDrainMode|TestPartitionedNode|TestSuspendedCheckpointResumesAfter|TestOrdinaryRecoveryCompletesAcrossExecutionKeyRotation'
go test ./internal/machines -run 'TestNodeMaintenance'
go test -race ./internal/localhelper -run 'TestRuntimeTrust|TestTransitionEvidenceAcceptsRetainedRecordsUnderRetiredKey'
go test ./internal/serviceinstall -run 'TestRuntimeTrust|TestRuntimeUpgradePreflight'   # the preflight test needs Linux root
go test -tags integration ./internal/httpapi -run 'TestReadyzTracks|Authoriz'
```

A skipped integration test is not evidence.

## Network fault timing

Record the actual rule changes in UTC. Keep the sanitized rule log or its
digest in `observations.fault_window`. Set `fault_injected_at` when the
first rule takes effect and `fault_cleared_at` when the last one is removed.
Fill the network template's top-level `partition` object as follows.

| `variant` | `partial_started_at` | Timing required for a pass |
| --- | --- | --- |
| `blackhole` | `null` | At least five minutes from injection to removal |
| `rst_then_partial` | RFC 3339 timestamp when partial access replaced RST | At least 30 seconds from injection to transition, then a positive interval before removal |

Preserve shorter attempts as failed or aborted records. If the transition
never occurred, leave the timestamp null. Older records without a variant
cannot establish a pass. Keep the originals and use contemporaneous
evidence for any correction. Check the actual rules and all expected
behaviour separately. See the [timing cases](../reports/s35-drill-records-2026-12-14.md#network-partition-timing-on-25-december).

## Object store outage timing

Use the top-level `object_store_outage` field in the outage template.
Set `variant` from the observed interruption point and `stored_chunks`
from the number of chunks already stored for this publication at injection.

| Variant | Stored chunks | Evidence to compare |
| --- | --- | --- |
| `before_first_put` | Explicit zero | First chunk PUT met the outage |
| `mid_upload` | At least one | Chunk upload was still in progress |
| `at_manifest` | At least one | All required chunks were present and the manifest write met the outage |

In `worker_passes`, enter an array of UTC RFC 3339 timestamps for completed
publication worker passes for the same publication. A pass requires at
least three distinct entries in increasing order, at or after
`fault_injected_at` and strictly before `fault_cleared_at`. Count each
worker pass once, regardless of how many requests it issued. Retain the
sanitized worker log reference with `observations.publication_states`.
Compare the journal, object listing and request log independently to verify
the injection point, pending state, retry behaviour and recovery.

Keep shorter attempts as failed or aborted records. Leave an unknown count
null. Preserve original records that lack timing evidence and use only
contemporaneous observations for corrections.
