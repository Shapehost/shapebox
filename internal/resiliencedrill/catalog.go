// Package resiliencedrill defines the M7-02 resilience drills as typed data:
// preconditions, the injected fault, the expected safe behaviour, the
// evidence an installed run must record, cleanup, and the local tests that
// already prove the source-level half. It performs no fault injection and
// touches no host; installed execution is a separate, authorized lab step
// whose sanitized evidence record is checked by ValidateRecord.
package resiliencedrill

// Status values for the installed (lab) half of a drill.
const (
	LabPending = "pending_installed_execution"
)

// TestRef names a Go test that covers part of a drill's expected behaviour.
// Integration marks tests that need the isolated PostgreSQL DSN and the
// integration build tag.
type TestRef struct {
	Package     string `json:"package"`
	Name        string `json:"name"`
	Integration bool   `json:"integration,omitempty"`
}

// EvidenceItem is one required, sanitized observation key for a lab record.
type EvidenceItem struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

type Drill struct {
	ID            string         `json:"id"`
	Title         string         `json:"title"`
	PlanSections  []string       `json:"plan_sections"`
	Preconditions []string       `json:"preconditions"`
	Fault         []string       `json:"fault"`
	ExpectedSafe  []string       `json:"expected_safe_behaviour"`
	Evidence      []EvidenceItem `json:"evidence"`
	Cleanup       []string       `json:"cleanup"`
	LocalCoverage []TestRef      `json:"local_coverage"`
	LabGaps       []string       `json:"lab_gaps"`
	LabStatus     string         `json:"lab_status"`
}

// Common evidence every drill records in addition to its own keys.
var commonEvidence = []EvidenceItem{
	{"revision", "exact reviewed source revision (40-hex Git SHA) of every installed component"},
	{"environment", "non-secret lab host labels and pinned runtime versions"},
	{"fixture_inventory_before", "machines, checkpoints, reservations and node inventory before the fault"},
	{"fixture_inventory_after", "the same inventory after recovery and cleanup"},
	{"duplicate_runtime_check", "per-host Firecracker process/cgroup listing proving at most one runtime per machine"},
}

func testRef(pkg, name string) TestRef { return TestRef{Package: pkg, Name: name} }
func dbRef(pkg, name string) TestRef   { return TestRef{Package: pkg, Name: name, Integration: true} }

// Catalog returns the M7-02 drills in execution order. The returned slices
// are fresh copies; callers may not mutate shared state.
func Catalog() []Drill {
	return []Drill{
		{
			ID:           "m7-network-partition",
			Title:        "Node to control-plane network partition",
			PlanSections: []string{"13", "16 M7", "17 Operations"},
			Preconditions: []string{
				"Two qualified nodes (A, B) in one pool; CP on a separate host or VM.",
				"Node A runs one machine with a guest counter that advances once per second and holds one suspended local-only checkpoint.",
				"An owned, removable packet filter rule set on node A that can drop only A->CP control traffic (or a faultnet proxy if A reaches the CP through one).",
			},
			Fault: []string{
				"Blackhole A->CP for at least 5 minutes (longer than the 2-minute heartbeat freshness window).",
				"Variant: refuse (RST) for 30 seconds, then a partial partition where only GET-like desired-state reads succeed.",
			},
			ExpectedSafe: []string{
				"The guest counter on A keeps advancing; node A starts, stops and deletes nothing while it cannot obtain fresh grants.",
				"node-agent reports a retryable CP error and backs off (1s doubling, capped at 30s); it does not exit.",
				"CP: node heartbeat not current, machine runtime_current=false, maintenance plan reports runtime_ambiguous_requires_verified_fencing.",
				"New placements land on B; no second incarnation of A's machine exists anywhere; reservations stay held.",
				"Resume of A's suspended checkpoint is refused while A is not Ready; no relocation is offered.",
				"After heal: heartbeats resume with monotonic sequence, the same Firecracker PID/start ticks continue, pending ACKs/reports replay idempotently (exact duplicates are recognised, not re-applied).",
			},
			Evidence: []EvidenceItem{
				{"fault_window", "UTC timestamps of installation, any RST to partial transition and removal. Set partition.variant to blackhole or rst_then_partial and record the latter transition in partition.partial_started_at."},
				{"guest_counter", "counter samples before, during and after the partition"},
				{"plan_during", "maintenance-plan JSON for A during the partition"},
				{"plan_after", "maintenance-plan JSON for A after heal"},
				{"runtime_identity", "Firecracker PID and start ticks for A's machine before and after"},
				{"incarnation_count", "machine_incarnations count for A's machine after heal"},
			},
			Cleanup: []string{
				"Remove the owned rule set and verify no residual rule remains.",
				"Typed stop/delete of fixture machines and checkpoint; verify cgroups, netns, taps and reservations are released on A and B.",
			},
			LocalCoverage: []TestRef{
				testRef("internal/nodeclient", "TestPartitionedNodeKeepsRuntimeAndMutatesNothing"),
				dbRef("internal/machines", "TestPartitionedNodeRuntimeStaysAmbiguousAndBound"),
				testRef("internal/faultnet", "TestProxyForwardRefuseBlackholeAndRestore"),
				testRef("internal/nodeclient", "TestReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart"),
			},
			LabGaps: []string{
				"Guest workload continuity and absence of node-side kill-on-disconnect are only provable on an installed KVM host.",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-host-power-loss",
			Title:        "Host power loss with running, suspended and durable state",
			PlanSections: []string{"10", "13", "16 M7"},
			Preconditions: []string{
				"Nodes A and B qualified in one pool; CP outside A.",
				"On A: one running machine under sustained disk writes, one suspended local-only checkpoint, one stopped machine with a verified remote publication.",
				"Out-of-band power control for A (BMC/PDU, or hypervisor destroy for a nested lab VM) whose log can be captured.",
			},
			Fault: []string{
				"Hard power-off of A with no guest or host shutdown; keep it off for at least 5 minutes; power on.",
			},
			ExpectedSafe: []string{
				"While A is off the CP marks nothing as stopped or deleted, relaunches nothing on B, and keeps every reservation; the running machine is ambiguous.",
				"The local-only checkpoint is reported unavailable/stranded, never as durable; the remote publication can be restored on B only as an explicit new machine.",
				"On power-on A has a new boot ID and node generation; qualification is invalidated until fresh qualification; the suspended checkpoint is stranded and resume is refused with no silent cold boot.",
				"The ambiguous machine is resolved only through node evidence (fresh observation or typed reboot/cold recovery with process-loss acknowledgement), never from DB epoch or heartbeat age alone.",
				"Disk state used for any recovery is verified against manifests before use.",
			},
			Evidence: []EvidenceItem{
				{"power_off_proof", "out-of-band power log or hypervisor state showing A off, with timestamps"},
				{"boot_ids", "A's boot ID and node generation before and after"},
				{"plan_during", "maintenance-plan JSON for A while powered off"},
				{"plan_after", "maintenance-plan JSON for A after power-on"},
				{"checkpoint_resolution", "explicit recovery or deletion operation for the stranded checkpoint"},
				{"publication_restore", "manifest SHA-256 and readiness of the explicit restore on B"},
			},
			Cleanup: []string{
				"Typed recovery/stop/delete of every fixture machine; delete the publication; verify no residual runtime, network or storage objects on A and B.",
			},
			LocalCoverage: []TestRef{
				dbRef("internal/machines", "TestPartitionedNodeRuntimeStaysAmbiguousAndBound"),
				dbRef("internal/machines", "TestNodeMaintenancePlanDrainUpgradeAndStranding"),
				testRef("internal/hostruntime", "TestCheckpointColdRecoveryAuthorityAndFreshBoot"),
				testRef("internal/checkpoint", "TestOwnershipSingleUseAndMemoryPin"),
			},
			LabGaps: []string{
				"Actual power loss, journal fsync survival and old-boot recovery are host behaviours; old-boot checkpoint recovery remains held in source.",
				"No BMC/STONITH fencing integration exists; fencing evidence is operator-supplied.",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-database-outage",
			Title:        "Control-plane PostgreSQL outage",
			PlanSections: []string{"13", "17 Operations"},
			Preconditions: []string{
				"Installed CP with its dedicated PostgreSQL; one node with a running machine and a guest counter.",
				"A request driver that issues creates/stops with fixed idempotency keys and records every HTTP status.",
			},
			Fault: []string{
				"Stop PostgreSQL (or drop its port) for 2 minutes while requests and node calls are in flight.",
				"Variant: blackhole the database port so clients see timeouts rather than refusals.",
			},
			ExpectedSafe: []string{
				"/readyz answers 503 database_unavailable within its 1s cache plus 2s timeout; /healthz stays 200.",
				"Every mutating API and node call answers 503 temporarily_unavailable; no mutation returns 2xx during the outage.",
				"Running machines continue; node agents back off and keep their durable journals.",
				"After restore /readyz is 200; retries with the same keys yield exactly one operation, machine and reservation per key; pending ACKs/reports replay.",
			},
			Evidence: []EvidenceItem{
				{"readiness_timeline", "/readyz and /healthz status samples across the outage"},
				{"status_histogram", "HTTP statuses for mutations during the outage (no 2xx)"},
				{"operations_per_key", "operation count per idempotency key after retry"},
				{"guest_counter", "counter samples proving the workload continued"},
			},
			Cleanup: []string{
				"Restart PostgreSQL and verify migration checksums are unchanged; tear down fixture machines.",
			},
			LocalCoverage: []TestRef{
				dbRef("internal/machines", "TestDatabaseOutageFailsClosedAndRetriesExactlyOnce"),
				dbRef("internal/machines", "TestDatabaseOutageWithQueuedAdmissions"),
				dbRef("internal/httpapi", "TestReadyzTracksDatabaseOutageAndRecovery"),
				testRef("internal/httpapi", "TestReadyzFailsClosedWhileDatabaseUnreachable"),
				testRef("internal/httpapi", "TestReadinessCacheIsBoundedAndSingleFlight"),
				testRef("internal/nodeclient", "TestReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart"),
			},
			LabGaps: []string{
				"Behaviour of the installed service manager, connection pool limits and the node agent's real backoff under a multi-minute outage.",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-object-store-outage",
			Title:        "Object-store outage during snapshot publication",
			PlanSections: []string{"9", "13", "17 Operations"},
			Preconditions: []string{
				"Publication backend configured against an isolated S3-compatible store; a stopped machine snapshot spanning several chunks.",
			},
			Fault: []string{
				"Stop the object store after at least one chunk is stored; keep it down for at least three publication worker passes.",
				"Variants: down before the first PUT; down exactly when the manifest is written.",
			},
			ExpectedSafe: []string{
				"The publication stays pending; the CP never marks it verified; no manifest object exists.",
				"The node journal keeps intent without a result and the staging reservation stays held; running machines are unaffected.",
				"After restore the same publication identity resumes, reuses stored chunks and completes exactly once; a restore on another node verifies.",
			},
			Evidence: []EvidenceItem{
				{"object_listing_during", "object keys under the publication prefix during the outage (no manifest)"},
				{"publication_states", "CP publication state timeline and worker log reference. Record the injection point, stored chunk count and worker pass timestamps in object_store_outage."},
				{"final_manifest", "manifest SHA-256 and independent verification result"},
			},
			Cleanup: []string{
				"Delete the publication through the typed path, verify the object prefix is empty and staging is released.",
			},
			LocalCoverage: []TestRef{
				testRef("internal/nodeclient", "TestPublicationObjectStoreOutageNeverMarksDurableAndResumes"),
				testRef("internal/nodeclient", "TestPublicationWorkerRecoversLostManifestAndAcknowledgements"),
				testRef("internal/snapshotpublication", "TestCancellationAfterPutRetainsSameIdentityForRetry"),
				testRef("internal/snapshotstore", "TestSDKServiceErrorSanitizedAndBounded"),
			},
			LabGaps: []string{
				"Real S3 client timeouts, multi-minute outages and staging disk pressure on an installed node.",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-node-certificate-rotation",
			Title:        "Node certificate rotation and expired-certificate recovery with suspended checkpoints",
			PlanSections: []string{"14", "16 M1/M7", "17 Operations"},
			Preconditions: []string{
				"Node with one suspended checkpoint and one running machine.",
			},
			Fault: []string{
				"Force rotation and kill node-agent between rotate and acknowledgement; restart it.",
				"Variant: stop node-agent until its certificate expires, then run certificate-recovery-prepare/ticket/redeem.",
			},
			ExpectedSafe: []string{
				"Node ID, generation, heartbeat sequence, assignments and holds are preserved; the checkpoint is not stranded.",
				"Resume is authorized only for the new identity; the old certificate is refused after acknowledgement/overlap.",
				"Expired-certificate recovery invalidates qualification, so resume waits for requalification; the checkpoint survives; enrollment is never used as a fallback.",
			},
			Evidence: []EvidenceItem{
				{"certificate_fingerprints", "SHA-256 fingerprints of old and new certificates (no key material)"},
				{"node_certificate_states", "node_certificates statuses after rotation"},
				{"resume_result", "resume operation result and guest state after resume"},
			},
			Cleanup: []string{
				"Delete the operator ticket file; typed stop/delete of fixtures.",
			},
			LocalCoverage: []TestRef{
				dbRef("internal/machines", "TestSuspendedCheckpointResumesAfterNodeCertificateRotation"),
				dbRef("internal/enrollment", "TestRotationReplayOverlapAckAndSequence"),
				dbRef("internal/enrollment", "TestCertificateRecoveryExpiredSameNode"),
				testRef("internal/nodeclient", "TestRotationSurvivesLostResponsesAndRestarts"),
				testRef("internal/nodeclient", "TestCertificateRecoveryLostReplyReopenPreservesIdentityAndJournals"),
			},
			LabGaps: []string{
				"Same-node recovery has bounded installed maintenance evidence only; rotation with a live suspended checkpoint has not run on an installed node.",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-execution-key-rotation",
			Title:        "Control-plane execution signing key rotation",
			PlanSections: []string{"14", "16 M7"},
			Preconditions: []string{
				"An operation whose terminal result re-verifies a retained grant (for example an ordinary resume recovery) admitted and granted but not completed.",
				"A suspended checkpoint on the same node.",
			},
			Fault: []string{
				"Stage the helper runtime trust with the next key as public_key and the active key in retired_public_keys (restart the helper once, at a quiet time, by the service procedure); then replace the CP execution signing key and restart the CP with execution_retired_public_keys listing the replaced public key. No helper restart happens at cut-over.",
			},
			ExpectedSafe: []string{
				"The in-flight retained-grant operation completes; fresh grants are signed only with the new key.",
				"Across cut-over the helper accepts old-key grants only within their original validity and new-key grants; the suspended checkpoint resumes with a new-key grant.",
				"After the old key is removed from the helper's retired_public_keys, the helper refuses old-key grants.",
				"Without the retired key listed, retained records fail closed (never accepted under the wrong key).",
				"A key replaced for suspected compromise is never listed as retired.",
			},
			Evidence: []EvidenceItem{
				{"key_ids", "SHA-256 key IDs of the old and new public keys"},
				{"inflight_completion", "terminal result of the operation admitted before rotation"},
				{"old_key_refusal", "helper refusal of an old-key grant after the old key is removed from its trust"},
				{"resume_result", "resume of the suspended checkpoint under the new key"},
			},
			Cleanup: []string{
				"Once no non-terminal record references the old key, remove it from execution_retired_public_keys and the helper's retired_public_keys, and destroy the old private key under the custody procedure.",
			},
			LocalCoverage: []TestRef{
				dbRef("internal/machines", "TestOrdinaryRecoveryCompletesAcrossExecutionKeyRotation"),
				testRef("internal/machines", "TestRetiredExecutionKeysAreBoundedVerificationOnly"),
				testRef("internal/config", "TestRetiredExecutionKeysRequireSigningAndBoundedDistinctKeys"),
				testRef("internal/localhelper", "TestRuntimeTrustRetiredKeyCutOverWithoutRestart"),
				testRef("internal/localhelper", "TestRuntimeTrustRetiredKeyBounds"),
				testRef("internal/localhelper", "TestTransitionEvidenceAcceptsRetainedRecordsUnderRetiredKey"),
				testRef("internal/serviceinstall", "TestRuntimeTrustRetiredKeysMatchCPBounds"),
			},
			LabGaps: []string{
				"Staging the helper's retired_public_keys still needs one helper restart before the rotation; its effect on running VMs must be shown on an installed node.",
				"Read-only helper lookups (transition evidence, transition resume lookup) try every trusted key, but side-effecting helper operations re-verify retained records (transition authorizations, accepted qualification provenance) only under the key that signed the current request, and evidence needs both acceptances under one key; a mixed-key history still fails closed.",
				"Production key custody is not decided (M7-05).",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-node-drain",
			Title:        "Node drain with suspended RAM checkpoints",
			PlanSections: []string{"6", "10", "13"},
			Preconditions: []string{
				"Node A with running, suspended and stopped machines; node B qualified with capacity; publication backend configured.",
			},
			Fault: []string{
				"Not a fault: execute the drain sequence from the maintenance plan with A in draining mode, including a negative attempt to resume A's checkpoint after A is fully cordoned.",
			},
			ExpectedSafe: []string{
				"The plan never offers relocation of a RAM checkpoint; while A is draining, suspended machines are resumed on A then stopped; a full cordon refuses resume.",
				"Draining and cordoned both refuse new placement on A; draining still admits resume, stop, delete, snapshot and publication of machines bound to A; stopped machines move only by snapshot publication and explicit restore on B after a capacity check.",
				"The plan reaches runtime_drained=true and lists retained disks until they are moved or deleted.",
			},
			Evidence: []EvidenceItem{
				{"plans", "maintenance-plan JSON at every step"},
				{"cordoned_resume_refusal", "refusal of resume while cordoned"},
				{"restored_machine", "restored machine readiness and file contents on B"},
			},
			Cleanup: []string{
				"Uncordon only after fresh qualification; delete fixtures and publications.",
			},
			LocalCoverage: []TestRef{
				dbRef("internal/machines", "TestNodeMaintenancePlanDrainUpgradeAndStranding"),
				testRef("internal/machines", "TestNodeMaintenanceAssessmentSafetyRules"),
				testRef("internal/machines", "TestMaintenanceCheckpointProvenance"),
				dbRef("internal/machines", "TestNodeDrainModePermitsBoundResumeAndRefusesPlacement"),
				testRef("internal/machines", "TestNodeMaintenanceTransitionsAreTyped"),
			},
			LabGaps: []string{
				"Draining mode has run only against PostgreSQL with a fake node; an installed drain of real suspended checkpoints is pending.",
			},
			LabStatus: LabPending,
		},
		{
			ID:           "m7-upgrade-suspended-checkpoints",
			Title:        "Host upgrade with suspended checkpoints",
			PlanSections: []string{"10", "13"},
			Preconditions: []string{
				"Node A with one suspended checkpoint and a staged runtime upgrade (Firecracker/jailer, kernel or reboot).",
			},
			Fault: []string{
				"Run the upgrade preflight; then, on a disposable fixture only, apply the upgrade anyway.",
			},
			ExpectedSafe: []string{
				"Preflight reports upgrade.allowed=false with ram_checkpoint_relocation_unsupported until the checkpoint is resumed and stopped on the unchanged stack; a draining node also reports node_draining_permits_resume until fully cordoned.",
				"shapebox node service-plan and service-apply refuse with ErrUpgradeCheckpointDependency while the runtime workspace holds unverified checkpoint history; there is no installer override.",
				"If the upgrade is forced, A reports a new generation; the checkpoint is stranded; resume is refused; recovery is an explicit cold-boot or deletion that acknowledges process loss.",
				"Helper-only changes use the separate checkpoint transition path, not this upgrade path.",
			},
			Evidence: []EvidenceItem{
				{"preflight_before", "maintenance-plan JSON before the upgrade"},
				{"generations", "node generation hashes before and after"},
				{"resume_refusal", "refusal of resume after the forced upgrade"},
				{"recovery_operation", "explicit recovery or deletion of the stranded checkpoint"},
			},
			Cleanup: []string{
				"Roll the fixture host back or requalify it; delete fixtures.",
			},
			LocalCoverage: []TestRef{
				dbRef("internal/machines", "TestNodeMaintenancePlanDrainUpgradeAndStranding"),
				dbRef("internal/machines", "TestManagedCheckpointRefreshRequiresCurrentAuthority"),
				testRef("internal/hostruntime", "TestCheckpointCommandsIdentityAndNoColdFallback"),
				testRef("internal/hostruntime", "TestCheckpointPrelaunchAuthorityAndHistoricalRefusal"),
				testRef("internal/hostruntime", "TestCheckpointTransitionArtifactEnvelopeAndCompatibilityFields"),
				testRef("internal/serviceinstall", "TestRuntimeUpgradePreflightRefusesCheckpointDependency"),
			},
			LabGaps: []string{
				"After a reboot or kernel change no refusal probe is possible (old boot); recovery of such checkpoints remains held in source.",
				"The installer check is node-local; it guards only the split-service install of a runtime stack. Kernel, microcode and Firecracker/jailer packages changed outside the installer are not intercepted.",
			},
			LabStatus: LabPending,
		},
	}
}

// Lookup returns the drill with id.
func Lookup(id string) (Drill, bool) {
	for _, d := range Catalog() {
		if d.ID == id {
			return d, true
		}
	}
	return Drill{}, false
}

// RequiredEvidence lists the common keys followed by the drill's own keys.
func (d Drill) RequiredEvidence() []EvidenceItem {
	return append(append([]EvidenceItem{}, commonEvidence...), d.Evidence...)
}
