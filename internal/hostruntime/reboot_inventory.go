package hostruntime

import "context"

// RecoveryInventoryRefusal identifies a validated relative inventory location.
// It conveys no authorization and contains no journal contents.
type RecoveryInventoryRefusal struct {
	Reason string
	Path   string
}

func (e *RecoveryInventoryRefusal) Error() string { return "retained inventory " + e.Reason }
func (e *RecoveryInventoryRefusal) Unwrap() error { return ErrRecoveryRequired }

// RecoveryRefusalTransitionHistory is the typed refusal for any checkpoint
// execution-environment transition history in a retained root.
//
// Every transition record binds two node generations: the source manifest's
// generation and a target generation that ResumeTransitionProof requires to
// differ from it, and control-plane admission records the attempt as a machine
// incarnation on that target generation. A reboot registration binds exactly
// one old generation. The inventory requires every suspend of an owner to name
// it, and validateRebootOwnership requires every incarnation of every graph
// owner to be on it and forbids omitting a held owner. No transition family or
// phase can therefore be bound exactly to a single-generation registration,
// whatever its lifecycle phase: launched, terminal, disposed, ambiguous,
// collected or cleaned. The root stays held and unregistered (fail closed)
// until a reviewed multi-generation reboot contract exists.
const RecoveryRefusalTransitionHistory = "transition_history_cross_generation"

// RecoveryRefusalDeletedOwnerHistory is the typed refusal for an owner
// directory holding persistent-deletions. Only a completed ordinary delete
// writes that family, and the control plane completes the delete by releasing
// the machine's reservation, so such an owner is never a held graph owner.
// Registering it needs a typed control-plane class bound to the completed
// machine_deletions receipt and a storage-only collection variant, as 0067
// added for cleaned owners. Neither exists, so the inventory refuses the
// family by name (docs/reports/reboot-inventory-shutdown-deletions-2026-11-23.md).
const RecoveryRefusalDeletedOwnerHistory = "deleted_owner_history"

// RecoveryRefusalColdRecoveryHistory is the typed refusal for every cold
// recovery record: the source-side persistent-checkpoints records
// (.cold-claim, .cold-completed and the cold launch, contained and disposal
// intents and receipts) and the target-side checkpoint-cold-* families.
// Registering any of them on a new boot means deciding whether a disk pair
// derived from a pre-reboot checkpoint may keep booting, or boot again, a
// fresh owner after the reboot: CKP-10 open question Q6 (old-boot cold
// recovery, docs/design/checkpoint-damaged-recovery.md §6). The control plane
// also refuses a machine with machine_checkpoint_cold_recoveries rows
// (validateRebootOwnership). Until Q6 is decided the root stays held (fail
// closed).
const RecoveryRefusalColdRecoveryHistory = "cold_recovery_history_ckp10_q6"

// RecoveryRefusalDamageFence is the typed refusal for the reserved CKP-10
// damage fence name (persistent-checkpoints/<resume>.damage-fenced.json,
// design §2.2). No writer exists yet. After a reboot a fence's only remaining
// authority is an old-boot cold restart or typed damaged collection, so its
// inventory semantics wait for CKP-10 Q6 and slice S6a.
const RecoveryRefusalDamageFence = "damage_fence_ckp10_q6"

// checkpoint_cleanup_history, the name refusal of checkpoint-deletions, is
// retired: the checkpoint-deleted owner adapter (CKP-102, design CD1,
// reboot_inventory_checkpoint_deletions_linux.go) accepts a completed
// checkpoint delete and refuses every other shape with its own typed reason.

// Refusal reasons of the completed checkpoint abort adapter
// (reboot_inventory_checkpoint_abort_linux.go).
const (
	// RecoveryRefusalCheckpointAbortRecord: an abort intent or receipt that
	// does not validate as the live projection reader validates it, or a
	// receipt that is not the receipt of its intent.
	RecoveryRefusalCheckpointAbortRecord = "checkpoint_abort_record"
	// RecoveryRefusalIncompleteCheckpointAbort: an intent without its
	// receipt, or a receipt without its intent.
	RecoveryRefusalIncompleteCheckpointAbort = "incomplete_checkpoint_abort"
	// RecoveryRefusalCheckpointAbortMultiple: more than one abort for one
	// owner, which the live refusal probe and cleanup never allow.
	RecoveryRefusalCheckpointAbortMultiple = "checkpoint_abort_multiple"
	// RecoveryRefusalCheckpointAbortBinding: the abort does not name this
	// owner, node, old generation and boot, or an exact retained suspended
	// checkpoint and its source exit.
	RecoveryRefusalCheckpointAbortBinding = "checkpoint_abort_binding"
	// RecoveryRefusalCheckpointAbortLaunch: a claim, launch, status, lineage
	// or runtime storage record exists for the aborted resume.
	RecoveryRefusalCheckpointAbortLaunch = "checkpoint_abort_launch_record"
	// RecoveryRefusalCheckpointAbortRoute: the aborted resume's alias route
	// is not the exact warm route of its source, or the abort operation is
	// itself routed.
	RecoveryRefusalCheckpointAbortRoute = "checkpoint_abort_route"
	// RecoveryRefusalCheckpointAbortOwnership: the aborted checkpoint is not
	// exactly the unclaimed source_exited revision 1 ownership the abort
	// fenced, or it was collected or cleaned.
	RecoveryRefusalCheckpointAbortOwnership = "checkpoint_abort_ownership"
	// RecoveryRefusalCheckpointAbortIntegrity: the retained bytes are not
	// exactly the bytes the abort's integrity evidence observed, or the
	// evidence does not verify against the retained publication provenance.
	RecoveryRefusalCheckpointAbortIntegrity = "checkpoint_abort_integrity"
)

// Refusal reasons of the settled suspend abort adapter (CKP-105 S5a,
// reboot_inventory_suspend_abort_linux.go).
const (
	// RecoveryRefusalSuspendUnsettled: a suspend that failed after its
	// intent and is not settled: an intent with neither a receipt nor a
	// settled abort, or an abort intent without its receipt. After a reboot
	// every such case is R4 (docs/design/checkpoint-post-pause-recovery.md
	// §5); the path names the suspend intent.
	RecoveryRefusalSuspendUnsettled = "suspend_unsettled"
	// RecoveryRefusalSuspendAbortRecord: a suspend abort intent or receipt
	// that does not validate as the live projection reader validates it.
	RecoveryRefusalSuspendAbortRecord = "suspend_abort_record"
	// RecoveryRefusalSuspendAbortBinding: a settled abort that does not bind
	// its exact retained intent, its receipt, the source's prepared and
	// launched runtime and route, or a store and capture staging without
	// any entry for its checkpoint; or a receipt without its abort intent.
	RecoveryRefusalSuspendAbortBinding = "suspend_abort_binding"
	// RecoveryRefusalSuspendDisposalRecord: an R4 residue disposal intent or
	// receipt (CKP-105 S5b) that does not validate as the live projection
	// reader validates it.
	RecoveryRefusalSuspendDisposalRecord = "suspend_disposal_record"
	// RecoveryRefusalSuspendDisposalBinding: a settled failure that does not
	// bind its exact retained intent, its receipt and this owner's source
	// route, or a store and capture staging without any entry for its
	// checkpoint; or a receipt without its disposal intent.
	RecoveryRefusalSuspendDisposalBinding = "suspend_disposal_binding"
)

// Refusal reasons of the guest exec retention fence adapter
// (reboot_inventory_exec_retirement_linux.go).
const (
	// RecoveryRefusalExecRetirementRecord: a file other than the writer's
	// state.json, a nested directory, a foreign directory or file identity,
	// or a state that does not validate as readExecRetirement validates it.
	RecoveryRefusalExecRetirementRecord = "exec_retirement_record"
	// RecoveryRefusalUnfinishedExecRetirement: a batch without its receipt
	// (a committed command without receipt, a pending successor, or an
	// empty fence directory). Only a live RetireExec replay finishes it.
	RecoveryRefusalUnfinishedExecRetirement = "unfinished_exec_retirement"
	// RecoveryRefusalExecRetirementBinding: the fence names another owner,
	// node or generation, or a record of a retired entry remains.
	RecoveryRefusalExecRetirementBinding = "exec_retirement_binding"
)

// Refusal reasons of the guest file journal adapter
// (reboot_inventory_guest_files_linux.go).
const (
	// RecoveryRefusalGuestFileRecord: a name, directory, file identity or
	// record that is not the writer's, a record that is not its type's
	// canonical encoding, or a result shape guestfile.Result.ValidateFor
	// would refuse.
	RecoveryRefusalGuestFileRecord = "guest_file_record"
	// RecoveryRefusalUnfinishedGuestFile: an intent without a result or
	// expiry tombstone, an unknown outcome without a tombstone, or a record
	// an interrupted exclusive write left empty. The outcome is not known;
	// the control plane also refuses a pending or unknown machine_files row.
	RecoveryRefusalUnfinishedGuestFile = "unfinished_guest_file"
	// RecoveryRefusalGuestFileBinding: an intent that names no start route
	// of this owner with a prepared runtime of the old boot, a result or
	// tombstone for another file or command or without its intent, or a
	// tombstone other than the one fileExpireAt derives.
	RecoveryRefusalGuestFileBinding = "guest_file_binding"
)

// Refusal reasons of the dead-owner recovery adapter
// (reboot_inventory_persistent_recovery_linux.go).
const (
	// RecoveryRefusalDeadOwnerRecoveryRecord: a record that is not exactly
	// what RecoverStopped writes for a retained start of this owner.
	RecoveryRefusalDeadOwnerRecoveryRecord = "dead_owner_recovery_record"
	// RecoveryRefusalUnfinishedDeadOwnerRecovery: an intent without its
	// receipt, or a receipt without the stopped record it publishes.
	RecoveryRefusalUnfinishedDeadOwnerRecovery = "unfinished_dead_owner_recovery"
)

// Typed refusals for record families no adapter accepts yet, each naming the
// decision or finding that blocks it (docs/reboot-inventory-reader.md, family
// audit). Transition families, persistent-deletions and the families the
// CKP-102 adapter (#675) types are handled before these tables.
const (
	// RecoveryRefusalRestartOwnershipHistory: persistent-restarts. No writer
	// exists in this tree; live readers (cold launch, cold contained, cold
	// disposal, forwarding teardown) refuse any entry, so a present one is
	// pre-lineage restart ownership needing explicit reconciliation.
	RecoveryRefusalRestartOwnershipHistory = "restart_ownership_history"
	// RecoveryRefusalSnapshotPublicationHistory: restore and import records
	// no adapter binds. Since CKP-06 R1 these are a root
	// publication-import-allocation directory (no writer names one: the
	// journal is per owner), a root restore reference
	// snapshot-restores/<op>.json whose operation is no graph owner's restore
	// route (for example, its machine was deleted), and an import without its
	// allocation journal (the pre-journal import form, which the live reader
	// still reads but R1 does not accept; an open question for review).
	RecoveryRefusalSnapshotPublicationHistory = "snapshot_publication_history"
)

// inventoryRefusedOwnerFamilies maps an owner-directory family, or an
// owner-root record file, with no adapter to its typed refusal.
var inventoryRefusedOwnerFamilies = map[string]string{
	"persistent-restarts": RecoveryRefusalRestartOwnershipHistory,
	// checkpoint-network, the network rebind journal of a restricted warm
	// resume, is accepted by slice N2
	// (reboot_inventory_checkpoint_network_linux.go).
	// The owner-root restore and import markers and the per-owner
	// publication-import-allocation journal, typed by CKP-06 A0, are
	// accepted by slice R1 (reboot_inventory_restore_linux.go).
}

// inventoryRefusedRootContexts maps a registered-root child with no adapter
// to its typed refusal. Other unknown names refuse as unsupported_root_context.
var inventoryRefusedRootContexts = map[string]string{
	"publication-import-allocation": RecoveryRefusalSnapshotPublicationHistory,
	// snapshot-restores is the owner-bound restore reference directory
	// since CKP-06 R1 (reboot_inventory_restore_linux.go).
	// paired-snapshots, snapshot-exports and publication-import-aborts are
	// the node-held artifact class since CKP-06 S1
	// (reboot_inventory_node_held_linux.go).
}

// Refusal reasons of the qualification provenance adapter
// (reboot_inventory_qualification_provenance_linux.go, CKP-06 P1).
const (
	// RecoveryRefusalQualificationProvenanceRecord: a name, object or record
	// in qualification-provenance/ that is not exactly what
	// writeQualificationProvenance or AcceptQualificationProvenance writes.
	RecoveryRefusalQualificationProvenanceRecord = "qualification_provenance_record"
	// RecoveryRefusalUnfinishedQualificationProvenance: an empty record or
	// one that is not complete JSON. Both writers create the name before
	// they write its bytes, and empty a record whose write or fsync failed.
	RecoveryRefusalUnfinishedQualificationProvenance = "unfinished_qualification_provenance"
)

// Refusal reasons of the persistent-shutdown adapter
// (reboot_inventory_shutdown_linux.go).
const (
	// RecoveryRefusalShutdownRecord: a record that is not one of the
	// writer's three phases, or that does not equal the phase the terminal
	// stop implies.
	RecoveryRefusalShutdownRecord = "shutdown_record"
	// RecoveryRefusalUnfinishedShutdown: shutdown records without an
	// ordinary terminal stop that carries the shutdown evidence.
	RecoveryRefusalUnfinishedShutdown = "unfinished_shutdown"
	// RecoveryRefusalMissingShutdownProvenance: a terminal stop that carries
	// shutdown evidence without the records its writer must have left.
	RecoveryRefusalMissingShutdownProvenance = "missing_shutdown_provenance"
)

// RecoveryOwnerClaim must come from the original authenticated control-plane
// records. Inspection checks consistency; it does not authenticate these inputs.
type RecoveryOwnerClaim struct {
	OwnerOperationID string `json:"owner_operation_id"`
	ProjectID        string `json:"project_id"`
	MachineID        string `json:"machine_id"`
}
type RecoveryInventoryRequest struct {
	// For reinspection after another reboot only. Never accepted on the wire.
	registrationGeneration  *HostGeneration
	Version                 int    `json:",omitempty"`
	GenerationWorkspaceRole string `json:",omitempty"`
	NodeID                  string
	Root                    RecoveryRootDescriptor
	FleetProfile            Profile
	FleetLimits             FleetLimits
	OldGeneration           HostGeneration
	Owners                  []RecoveryOwnerClaim
	// OldGenerations and UndeliveredTransitions are the version 3 request
	// fields (design §4.6): the old-boot generation set and the control
	// plane's undelivered-attempt claims. Versions 0-2 never carry them.
	OldGenerations         []HostGeneration                `json:",omitempty"`
	UndeliveredTransitions []RecoveryUndeliveredTransition `json:",omitempty"`
}

// InspectRecoveryInventory never creates a manager, journal, or directory. A
// successful graph is a read-only observation, not retirement or collection.
func InspectRecoveryInventory(ctx context.Context, request RecoveryInventoryRequest) (RecoveryGraph, error) {
	return inspectRecoveryInventory(ctx, request)
}

// Refusal reasons of the restore network pool form
// (reboot_inventory_restore_network_linux.go, CKP-06 N1). A restore stages a
// fresh pool claim (SetupForRestore) and activates it only after the guest
// acknowledged the rebind (ActivateForRestore), so its pool set carries
// staged and activation-intent records that an ordinary allocation never
// writes.
const (
	// RecoveryRefusalRestoreNetworkRecord: a pool set with a staged or
	// activation-intent record that is not exactly what the restore writer
	// leaves: a missing intent or staged record, a staged claim without
	// the kernel identities its writer records, an activation intent or
	// active record without its predecessor, a record that differs from
	// the staged claim, or a qualification namespace (qualification
	// claims never stage).
	RecoveryRefusalRestoreNetworkRecord = "restore_network_record"
	// RecoveryRefusalUnfinishedRestoreNetwork: a restore pool set without
	// its active record. The activation never completed, so no resume ran
	// on this claim: the stage is still pending or its activation outcome
	// is unknown, or the restore was abandoned and the claim released.
	RecoveryRefusalUnfinishedRestoreNetwork = "unfinished_restore_network"
	// RecoveryRefusalUnboundRestoreNetwork: a complete restore pool set
	// (active, and possibly released), bound to its owner's prepared
	// runtime by the staged claim digest, that no provenance binds. Design
	// §3.2 accepts it only with the checkpoint-network journal of a
	// completed warm resume (slice N2); a restore marker (R1) never binds
	// one, because a snapshot restore or import never stages a claim.
	RecoveryRefusalUnboundRestoreNetwork = "unbound_restore_network"
)

// Refusal reasons of the checkpoint-network journal adapter
// (reboot_inventory_checkpoint_network_linux.go, CKP-06 N2).
const (
	// RecoveryRefusalCheckpointNetworkRecord: a name, object or record in
	// checkpoint-network/ that is not exactly what prepareCheckpointNetwork
	// and checkpointRebindAndActivate leave for a claimed warm resume of a
	// restricted checkpoint of this owner: a record that does not bind its
	// resume command, manifest or predecessor, a completed restricted
	// resume without its whole journal or with a proof that differs from
	// its result's evidence, or a completed journal whose stage-shaped
	// pool set is absent, incomplete or stages another claim.
	RecoveryRefusalCheckpointNetworkRecord = "checkpoint_network_record"
	// RecoveryRefusalUnfinishedCheckpointNetwork: a journal entry of a
	// resume that did not complete (request alone, request and ack, or an
	// active proof without its resumed result), an empty journal
	// directory, or a record an interrupted exclusive write left empty or
	// torn. The live verifier treats it as retained uncertainty.
	RecoveryRefusalUnfinishedCheckpointNetwork = "unfinished_checkpoint_network"
)

// Refusal reasons of the node-held artifact class
// (reboot_inventory_node_held_linux.go, CKP-06 S1): paired-snapshots,
// snapshot-exports and publication-import-aborts in the registered root.
const (
	// RecoveryRefusalSnapshotRecord: a name, object or record in
	// paired-snapshots/ that is not exactly what the snapshot writer
	// (Snapshot, publishSnapshotPair, deleteSnapshotPair) leaves.
	RecoveryRefusalSnapshotRecord = "snapshot_record"
	// RecoveryRefusalUnfinishedSnapshot: a capture intent without its ready
	// record, a delete intent without its deleted record, or a record an
	// interrupted exclusive write left empty or torn. The control plane
	// refuses a capturing or deleting row the same way.
	RecoveryRefusalUnfinishedSnapshot = "unfinished_snapshot"
	// RecoveryRefusalSnapshotExportRecord: a name, object or record in
	// snapshot-exports/ that is not exactly what BeginSnapshotExport and
	// ReleaseSnapshotExport leave, or an export not bound to a snapshot set
	// of the root and its seals.
	RecoveryRefusalSnapshotExportRecord = "snapshot_export_record"
	// RecoveryRefusalUnfinishedPublication: an export reference without its
	// released record (preparing, prepared or closing), or a record an
	// interrupted write left empty or torn.
	RecoveryRefusalUnfinishedPublication = "unfinished_publication"
	// RecoveryRefusalImportAbortRecord: a name, object or record in
	// publication-import-aborts/ that is not exactly what
	// AbortPublicationRestore leaves.
	RecoveryRefusalImportAbortRecord = "publication_import_abort_record"
	// RecoveryRefusalUnfinishedPublicationImport: an abort's closing record
	// without its receipt, or a record an interrupted write left empty or
	// torn. Only a live AbortPublicationRestore replay finishes it.
	RecoveryRefusalUnfinishedPublicationImport = "unfinished_publication_import"
)

// Refusal reasons of the owner-bound restore and import adapter
// (reboot_inventory_restore_linux.go, CKP-06 R1): the owner-root restore and
// import markers, the per-owner publication-import-allocation journal and
// the root snapshot-restores references.
const (
	// RecoveryRefusalRestoreRecord: a name, object or record that is not
	// exactly what RestoreSnapshot, BeginPublicationRestore,
	// allocatePublicationPair or SealPublicationRestore leaves, or a record
	// not bound to its owner's restore route, spec and prepared disks.
	RecoveryRefusalRestoreRecord = "restore_record"
	// RecoveryRefusalUnfinishedRestore: a restore or import the writer did
	// not finish: a restore route without restore.json, a marker without its
	// prepared marker, an allocation attempt that is not complete, a prepared
	// marker without the owner's prepared runtime, or a record an interrupted
	// exclusive write left empty or torn.
	RecoveryRefusalUnfinishedRestore = "unfinished_restore"
)

// A retained export hold, relinquished source or sealed import cannot be
// attributed to an ordinary old-boot owner. These identify unsupported
// history, without asserting that the record is valid or safe to remove.
const (
	RecoveryRefusalCheckpointExportHistory = "checkpoint_export_history"
	RecoveryRefusalCheckpointImportHistory = "checkpoint_import_history"
)
