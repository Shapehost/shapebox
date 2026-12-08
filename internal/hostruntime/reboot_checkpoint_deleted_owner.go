package hostruntime

// Checkpoint-deleted owners (CKP-102 remainder 2; design
// docs/design/reboot-checkpoint-deleted-owner.md, slices CD1 and CD2). A
// completed checkpoint delete (PersistentManager.CleanupCheckpoint) leaves
// the owner directory with checkpoint-deletions/{intent.json,completed.json},
// the store's retired ownership, collection intent and receipt and retained
// provenance of every checkpoint it pinned, the exact-inode removal plans of
// their captures and backings, and no runtime, capture or payload directory.
// The control plane deleted the machine and released every hold when it
// completed the delete. The inventory accepts exactly that closure
// (reboot_inventory_checkpoint_deletions_linux.go), the control plane binds it
// to the completed anchor checkpoint row (internal/machines
// reboot_checkpoint_deleted_owner.go), and a storage-only version 2
// collection variant removes the owner directory without releasing anything.

import "strings"

// checkpointCleanupFamily is the owner journal of a completed checkpoint
// delete (CheckpointCleanupCommand): intent.json and completed.json.
const checkpointCleanupFamily = "checkpoint-deletions"

// Typed refusals of the checkpoint-deleted owner adapter (design §3.5).
const (
	// RecoveryRefusalUnfinishedCheckpointDeletion: an empty
	// checkpoint-deletions directory, an intent without completed.json, or
	// an empty or torn record: a delete that crashed or failed before its
	// receipt was durable. Complete the delete before registering the root.
	RecoveryRefusalUnfinishedCheckpointDeletion = "unfinished_checkpoint_deletion"
	// RecoveryRefusalCheckpointDeletionRecord: any state the delete writer
	// cannot leave: completed.json without intent.json, records that differ
	// or are not the canonical encoding, an unknown name, nested entry,
	// owner, mode, link count or size, a command that names another owner,
	// machine, node, generation, profile or start, or that the inventoried
	// checkpoint history did not authorize, a pinned checkpoint whose store
	// collection is not exactly the one the command assigns it, or a
	// checkpoint delete beside another delete or cleanup authority.
	RecoveryRefusalCheckpointDeletionRecord = "checkpoint_deletion_record"
	// RecoveryRefusalCheckpointDeletedOwnerStorageRemains: a completed
	// checkpoint delete while a runtime, capture or published payload
	// directory of the owner remains.
	RecoveryRefusalCheckpointDeletedOwnerStorageRemains = "checkpoint_deleted_owner_storage_remains"
	// RecoveryRefusalCheckpointDeletedOwnerHistory: a completed checkpoint
	// delete beside history this class does not compose (version 1 scope,
	// design §2): resume retirement, ordinary resume recovery, settled
	// suspend, restricted-network resume, restore or import history, or
	// any family outside the allowlist.
	RecoveryRefusalCheckpointDeletedOwnerHistory = "checkpoint_deleted_owner_history"
)

// checkpointDeletionRecordBound is the writer's metadata bound
// (checkpointCleanupMetadataLimit).
const checkpointDeletionRecordBound = 512 << 10

// RebootCheckpointDeletedOwnerBinding names the exact completed checkpoint
// delete of a checkpoint-deleted owner. CleanupOperationID is the anchor
// checkpoint's cleanup_operation_id, CheckpointID that anchor.
// CommandSHA256 is the digest of the delete command (intent.json) and
// ResultSHA256 the raw digest of the helper's completed.json, both the
// canonical encodings the registered graph records at their paths.
type RebootCheckpointDeletedOwnerBinding struct {
	OwnerOperationID   string `json:"owner_operation_id"`
	CleanupOperationID string `json:"cleanup_operation_id"`
	CheckpointID       string `json:"checkpoint_id"`
	StartOperationID   string `json:"start_operation_id"`
	CommandSHA256      string `json:"command_sha256"`
	ResultSHA256       string `json:"result_sha256"`
}

func (b RebootCheckpointDeletedOwnerBinding) valid() bool {
	return operationPattern.MatchString(b.OwnerOperationID) && operationPattern.MatchString(b.CleanupOperationID) && operationPattern.MatchString(b.CheckpointID) && operationPattern.MatchString(b.StartOperationID) && b.CleanupOperationID != b.OwnerOperationID && b.CleanupOperationID != b.StartOperationID && digestPattern.MatchString(b.CommandSHA256) && digestPattern.MatchString(b.ResultSHA256)
}

// RebootCheckpointDeletedOwnerRecordPath is the root-relative path of a
// checkpoint delete record of owner; name is "intent.json" or
// "completed.json".
func RebootCheckpointDeletedOwnerRecordPath(owner, name string) string {
	return "fleet/" + owner + "/" + checkpointCleanupFamily + "/" + name
}

// RebootCheckpointDeletedOwnerHasRecords reports whether paths (graph node
// paths) hold any checkpoint-deletions record of owner.
func RebootCheckpointDeletedOwnerHasRecords[V any](owner string, paths map[string]V) bool {
	prefix := "fleet/" + owner + "/" + checkpointCleanupFamily + "/"
	for path := range paths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// RebootCheckpointDeletedOwnerBound reports whether g registers exactly the
// bound completed checkpoint delete: intent.json and completed.json as owner
// nodes of kinds intent and result with the bound digests, no other record
// of the family, no machine delete or ordinary cleanup record of the owner,
// and the start route owned by the owner.
func RebootCheckpointDeletedOwnerBound(g RecoveryGraph, b RebootCheckpointDeletedOwnerBinding) bool {
	if !b.valid() {
		return false
	}
	intent := RebootCheckpointDeletedOwnerRecordPath(b.OwnerOperationID, "intent.json")
	completed := RebootCheckpointDeletedOwnerRecordPath(b.OwnerOperationID, "completed.json")
	family := "fleet/" + b.OwnerOperationID + "/" + checkpointCleanupFamily + "/"
	others := []string{"fleet/" + b.OwnerOperationID + "/" + persistentDeletionFamily + "/", "fleet/" + b.OwnerOperationID + "/" + OrdinaryResumeCleanupFamily + "/"}
	found, routed := 0, false
	for _, n := range g.Nodes {
		switch {
		case n.Path == intent:
			if n.Kind != "intent" || n.OwnerOperationID != b.OwnerOperationID || n.ContentSHA256 != b.CommandSHA256 {
				return false
			}
			found++
		case n.Path == completed:
			if n.Kind != "result" || n.OwnerOperationID != b.OwnerOperationID || n.ContentSHA256 != b.ResultSHA256 {
				return false
			}
			found++
		case strings.HasPrefix(n.Path, family), strings.HasPrefix(n.Path, others[0]), strings.HasPrefix(n.Path, others[1]):
			return false
		}
		if n.Route != nil && n.Route.OperationID == b.StartOperationID {
			if n.Route.Owner != b.OwnerOperationID {
				return false
			}
			routed = true
		}
	}
	return found == 2 && routed
}
