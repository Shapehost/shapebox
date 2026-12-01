package hostruntime

// Deleted owners (CKP-99, CKP-06 slice D1; design
// docs/reboot-deleted-owner-registration.md). A completed machine delete
// (PersistentManager.Delete) leaves the owner directory with
// persistent-deletions/<head>.intent.json and <head>.receipt.json, byte-equal,
// and every persistent-disks/<member> tree removed. The control plane released
// the reservation when it completed the delete. The inventory accepts exactly
// that closure (reboot_inventory_deletions_linux.go), the control plane binds
// it to the completed machine_deletions row (internal/machines
// reboot_deleted_owner.go), and a storage-only version 2 collection variant
// removes the owner directory without releasing anything.

import "strings"

// persistentDeletionFamily is the owner family a completed delete writes.
const persistentDeletionFamily = "persistent-deletions"

// Typed refusals of the deleted-owner adapter (design §1.3).
const (
	// RecoveryRefusalUnfinishedDeletion: an empty persistent-deletions
	// directory, an intent without its receipt, or an empty or torn record:
	// a delete that crashed or failed before its receipt was durable.
	RecoveryRefusalUnfinishedDeletion = "unfinished_deletion"
	// RecoveryRefusalDeletionRecord: any state the delete writer cannot
	// leave: a receipt without an intent, an intent and receipt that differ,
	// more than one pair, an unknown name, ownership or mode, a receipt that
	// names another command, profile or owner, or a deletion beside
	// ordinary-cleanup records.
	RecoveryRefusalDeletionRecord = "deletion_record"
	// RecoveryRefusalDeletedOwnerStorageRemains: a completed delete pair
	// while a persistent-disks entry of the owner remains.
	RecoveryRefusalDeletedOwnerStorageRemains = "deleted_owner_storage_remains"
)

// RebootDeletedOwnerBinding names the exact completed delete of a deleted
// owner. HeadOperationID is machine_deletions.create_operation_id, the
// machine's current operation when the delete was admitted (not always the
// owner: a restarted machine is deleted through its newest start).
// ReceiptSHA256 is hex(machine_deletions.receipt_sha256): the raw digest of
// the helper's receipt bytes, which the registered graph records at both the
// intent and the receipt path.
type RebootDeletedOwnerBinding struct {
	OwnerOperationID  string `json:"owner_operation_id"`
	HeadOperationID   string `json:"head_operation_id"`
	DeleteOperationID string `json:"delete_operation_id"`
	CommandSHA256     string `json:"command_sha256"`
	ReceiptSHA256     string `json:"receipt_sha256"`
}

func (b RebootDeletedOwnerBinding) valid() bool {
	return operationPattern.MatchString(b.OwnerOperationID) && operationPattern.MatchString(b.HeadOperationID) && operationPattern.MatchString(b.DeleteOperationID) && b.DeleteOperationID != b.OwnerOperationID && b.DeleteOperationID != b.HeadOperationID && digestPattern.MatchString(b.CommandSHA256) && digestPattern.MatchString(b.ReceiptSHA256)
}

// RebootDeletedOwnerRecordPath is the root-relative path of a delete record
// of owner keyed by head; phase is "intent" or "receipt".
func RebootDeletedOwnerRecordPath(owner, head, phase string) string {
	return "fleet/" + owner + "/" + persistentDeletionFamily + "/" + head + "." + phase + ".json"
}

// RebootDeletedOwnerHasRecords reports whether paths (graph node paths)
// hold any persistent-deletions record of owner.
func RebootDeletedOwnerHasRecords[V any](owner string, paths map[string]V) bool {
	prefix := "fleet/" + owner + "/" + persistentDeletionFamily + "/"
	for path := range paths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// RebootDeletedOwnerBound reports whether g registers exactly the bound
// completed delete: the intent and the receipt as owner nodes of kinds intent
// and result with the bound raw digest, no other deletion record of the
// owner, no ordinary-cleanup record of the owner, and the head route owned by
// the owner with the bound command.
func RebootDeletedOwnerBound(g RecoveryGraph, b RebootDeletedOwnerBinding) bool {
	if !b.valid() {
		return false
	}
	intent := RebootDeletedOwnerRecordPath(b.OwnerOperationID, b.HeadOperationID, "intent")
	receipt := RebootDeletedOwnerRecordPath(b.OwnerOperationID, b.HeadOperationID, "receipt")
	family := "fleet/" + b.OwnerOperationID + "/" + persistentDeletionFamily + "/"
	cleanup := "fleet/" + b.OwnerOperationID + "/" + OrdinaryResumeCleanupFamily + "/"
	found, routed := 0, false
	for _, n := range g.Nodes {
		switch {
		case n.Path == intent:
			if n.Kind != "intent" || n.OwnerOperationID != b.OwnerOperationID || n.ContentSHA256 != b.ReceiptSHA256 {
				return false
			}
			found++
		case n.Path == receipt:
			if n.Kind != "result" || n.OwnerOperationID != b.OwnerOperationID || n.ContentSHA256 != b.ReceiptSHA256 {
				return false
			}
			found++
		case strings.HasPrefix(n.Path, family), strings.HasPrefix(n.Path, cleanup):
			return false
		}
		if n.Route != nil && n.Route.OperationID == b.HeadOperationID {
			if n.Route.Owner != b.OwnerOperationID || n.Route.CommandSHA256 != b.CommandSHA256 {
				return false
			}
			routed = true
		}
	}
	return found == 2 && routed
}
