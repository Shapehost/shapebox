package machines

// Control-plane class of a deleted owner (CKP-99, CKP-06 slice D1; design
// docs/reboot-deleted-owner-registration.md §2-§3). A completed machine
// delete releases the reservation, so the owner is not a held graph owner.
// The class accepts it only against the completed machine_deletions row of
// that machine on this node and old generation, bound to the helper's raw
// receipt digest the graph records. It releases nothing and is never
// retired. Its directory is collectable only by the version 2 DeletedOwner
// collection variant, which releases nothing either.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Typed control-plane refusals of the deleted-owner class (design §2.3).
// Each unwraps to ErrConflict, so the HTTP mapping stays 409.
const (
	// RebootRefusalDeletionPending: a held owner whose graph carries
	// persistent-deletions records, or a deletion that is not completed.
	RebootRefusalDeletionPending = "deletion_pending"
	// RebootRefusalDeletionReceiptMismatch: the graph's records, the stored
	// receipt or the head command differ from the completed deletion.
	RebootRefusalDeletionReceiptMismatch = "deletion_receipt_mismatch"
	// RebootRefusalDeletedOwnerScope: decision B, a deleted machine with any
	// checkpoint row, or an owner with both deletion and cleanup records.
	RebootRefusalDeletedOwnerScope = "deleted_owner_scope"
	// RebootRefusalDeletedOwnerCollected: the machine was reboot-retired,
	// collected or released by a reboot storage receipt.
	RebootRefusalDeletedOwnerCollected = "deleted_owner_collected"
	// RebootRefusalDeletedOwnerGeneration: the machine, its deletion or its
	// head command is not on this node and old generation.
	RebootRefusalDeletedOwnerGeneration = "deleted_owner_generation"
	// RebootRefusalDeletedOwnerExecRetirement: the deleted machine's guest
	// exec retirement row is not the acknowledged, completed batch of this
	// owner on this node whose committed state the graph records byte for
	// byte, or the graph records an exec-retirement state the control plane
	// holds no row for (CKP-06 D2).
	RebootRefusalDeletedOwnerExecRetirement = "deleted_owner_exec_retirement_binding"
	// RebootRefusalDeletedOwnerFileOutcome: a guest file operation of the
	// deleted machine whose machine_files row is pending or unknown, or a
	// file transfer not released, committed or canceled (CKP-06 D2).
	RebootRefusalDeletedOwnerFileOutcome = "deleted_owner_file_outcome"
)

// RebootDeletedOwnerRefusal is the typed refusal of the deleted-owner class.
type RebootDeletedOwnerRefusal struct{ Reason string }

func (e *RebootDeletedOwnerRefusal) Error() string {
	return "reboot deleted owner refused: " + e.Reason
}
func (e *RebootDeletedOwnerRefusal) Unwrap() error { return ErrConflict }

func deletedOwnerRefusal(reason string) error { return &RebootDeletedOwnerRefusal{Reason: reason} }

// RebootDeletedOwnerClosure is a registered owner whose machine a completed
// delete removed: storage history only, no reservation, no compute, never
// retired.
type RebootDeletedOwnerClosure struct {
	MachineID string                                `json:"machine_id"`
	ProjectID string                                `json:"project_id"`
	NodeID    string                                `json:"node_id"`
	Binding   hostruntime.RebootDeletedOwnerBinding `json:"binding"`
}

// rebootDeletedOwnerRow is the completed deletion of one machine, as
// rebootDeletedOwnerRead reads it under the machine's row lock.
type rebootDeletedOwnerRow struct {
	project, operation, node, desired, observed, current, reserved string
	released, unreceipted, incarnated, retired, collected, history bool
	deleteOperation, head, deleteNode, command                     string
	completed                                                      bool
	receiptSHA                                                     []byte
	runtimeReceipt                                                 []byte
	opStatus, opAction, opProject                                  string
}

// rebootDeletedOwnerRead reads the machine and its reservation FOR SHARE,
// then its deletion row and the delete operation FOR SHARE. Lock order:
// every writer of machine_deletions (Delete, CompleteDelete) and of the
// delete operation row (CompleteDelete, AuthorizeDelete) locks the machine
// FOR UPDATE first, and the reservation row is written only after it; the
// rows are read here in that order, after the node's held machines.
//
// history is checkpoint history (decision B), except a settled suspend abort
// (CKP-105 S4) or a disposed R4 suspend (S5b, suspend_disposed; CKP-118)
// whose checkpoint reservation is released: neither published anything, the
// delete's completion released the disposed hold, and the host side (S5a,
// S5b) admits both settled journals beside a completed delete. Migration
// 0096 applies the same rule to the deleted-owner collection trigger.
func rebootDeletedOwnerRead(ctx context.Context, tx *sql.Tx, machine, generation string) (rebootDeletedOwnerRow, error) {
	var r rebootDeletedOwnerRow
	e := tx.QueryRowContext(ctx, `SELECT m.project_id,m.operation_id,m.node_id,m.desired_state,m.observed_state,COALESCE(m.current_operation_id,''),r.node_id,r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL,r.reboot_storage_release_receipt IS NULL,
 EXISTS(SELECT 1 FROM machine_incarnations i WHERE i.machine_id=m.id AND i.node_generation_sha256=$2),
 EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=m.id),
 EXISTS(SELECT 1 FROM machine_reboot_collections c WHERE c.machine_id=m.id AND c.result IS NOT NULL),
 EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.machine_id=m.id AND (c.state NOT IN ('suspend_aborted','suspend_disposed') OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations h WHERE h.checkpoint_id=c.id AND h.released_at IS NULL)))
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1 FOR SHARE OF m,r`, machine, generation).Scan(&r.project, &r.operation, &r.node, &r.desired, &r.observed, &r.current, &r.reserved, &r.released, &r.unreceipted, &r.incarnated, &r.retired, &r.collected, &r.history)
	if errors.Is(e, sql.ErrNoRows) {
		return r, ErrConflict
	}
	if e != nil {
		return r, e
	}
	e = tx.QueryRowContext(ctx, `SELECT operation_id,create_operation_id,node_id,command_sha256,completed_at IS NOT NULL,receipt_sha256,runtime_receipt FROM machine_deletions WHERE machine_id=$1 FOR SHARE`, machine).Scan(&r.deleteOperation, &r.head, &r.deleteNode, &r.command, &r.completed, &r.receiptSHA, &r.runtimeReceipt)
	if errors.Is(e, sql.ErrNoRows) {
		return r, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	if e != nil {
		return r, e
	}
	e = tx.QueryRowContext(ctx, `SELECT status,action,project_id FROM operations WHERE id=$1 FOR SHARE`, r.deleteOperation).Scan(&r.opStatus, &r.opAction, &r.opProject)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return r, e
	}
	return r, nil
}

// rebootDeletedOwnerBinding checks a deletion row against design §2.2 items
// 1-3, 6 and 7 and derives the binding. The graph and head command checks
// are the callers'.
func rebootDeletedOwnerBinding(r rebootDeletedOwnerRow, owner, project, node string) (hostruntime.RebootDeletedOwnerBinding, hostruntime.DeleteReceipt, error) {
	var b hostruntime.RebootDeletedOwnerBinding
	var receipt hostruntime.DeleteReceipt
	if r.project != project || r.operation != owner {
		return b, receipt, ErrConflict
	}
	if !r.completed || r.desired != "deleted" || r.observed != "deleted" || !r.released {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletionPending)
	}
	if r.retired || r.collected || !r.unreceipted {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletedOwnerCollected)
	}
	if r.history {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletedOwnerScope)
	}
	if r.node != node || r.reserved != node || r.deleteNode != node || !r.incarnated {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletedOwnerGeneration)
	}
	// The deletion is keyed by the machine's current operation when it was
	// admitted, its head; never re-derived from the owner.
	if r.head != r.current || r.opStatus != "succeeded" || r.opAction != "machine.delete" || r.opProject != project || len(r.receiptSHA) != sha256.Size {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	// runtime_receipt is jsonb (keys reordered): decode it strictly and bind
	// its canonical re-encoding to the stored raw digest, never its bytes.
	if decodeDeleteReceipt(r.runtimeReceipt, &receipt) != nil || !receipt.Valid() || receipt.OriginalOperationID != r.head || receipt.DeleteOperationID != r.deleteOperation || receipt.CommandSHA256 != r.command {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	canonical, _ := json.Marshal(receipt)
	if sum := sha256.Sum256(canonical); hex.EncodeToString(sum[:]) != hex.EncodeToString(r.receiptSHA) {
		return b, receipt, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	b = hostruntime.RebootDeletedOwnerBinding{OwnerOperationID: owner, HeadOperationID: r.head, DeleteOperationID: r.deleteOperation, CommandSHA256: r.command, ReceiptSHA256: hex.EncodeToString(r.receiptSHA)}
	return b, receipt, nil
}

// rebootDeletedOwner is the registration rule for a graph owner without a
// held reservation whose graph carries persistent-deletions records (design
// §2.2). It accepts the owner only when the machine is deleted on this node,
// its reservation released and never reboot-released, its single deletion
// completed with a succeeded machine.delete operation, the deletion's head is
// the machine's current operation, the head command is on the old
// generation and routes to the owner, the machine has no checkpoint row
// (decision B) and was never reboot-retired or collected, and the graph
// records exactly the completed receipt's raw digest at both the intent and
// the receipt path. disk_released_at is not read (CKP-38).
func rebootDeletedOwner(ctx context.Context, tx *sql.Tx, registration hostruntime.RecoveryRootRegistration, o hostruntime.RecoveryOwnerProfile, g hostruntime.RecoveryGraph) (RebootDeletedOwnerClosure, error) {
	var empty RebootDeletedOwnerClosure
	r, e := rebootDeletedOwnerRead(ctx, tx, o.MachineID, registration.OldGenerationSHA256)
	if e != nil {
		return empty, e
	}
	b, receipt, e := rebootDeletedOwnerBinding(r, o.OwnerOperationID, o.ProjectID, registration.NodeID)
	if e != nil {
		return empty, e
	}
	if receipt.ProfileSHA256 != o.ProfileSHA256 {
		return empty, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	c, e := loadCommand(ctx, tx, registration.NodeID, b.HeadOperationID)
	if e != nil {
		return empty, deletedOwnerRefusal(RebootRefusalDeletedOwnerGeneration)
	}
	if c.MachineID != o.MachineID || c.NodeGeneration != registration.OldGenerationSHA256 || (b.HeadOperationID != o.OwnerOperationID && c.DiskOwnerOperationID != o.OwnerOperationID) {
		return empty, deletedOwnerRefusal(RebootRefusalDeletedOwnerGeneration)
	}
	if c.SHA256() != b.CommandSHA256 {
		return empty, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	if !hostruntime.RebootDeletedOwnerBound(g, b) {
		return empty, deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	if e = rebootDeletedOwnerFamilies(ctx, tx, o, registration.NodeID, g); e != nil {
		return empty, e
	}
	return RebootDeletedOwnerClosure{MachineID: o.MachineID, ProjectID: o.ProjectID, NodeID: registration.NodeID, Binding: b}, nil
}

// rebootDeletedOwnerFamilies binds the guest file and guest exec retention
// history of a deleted owner (CKP-06 D2), after rebootDeletedOwnerRead locked
// the machine.
//
// Guest files and file transfers: the control plane row is the authority on
// each outcome, so a machine_files row that is pending or unknown, or a file
// transfer that is not released, committed or canceled, refuses. For a deleted
// machine these rows only move towards closed (no file or transfer is
// admitted for a machine that is not running), so they are read without a
// lock, as rebootCollectionBusy reads them. The host's guest-files records
// are not bound row by row: they authorize nothing, and the host adapter
// accepts only their writer's closed output.
//
// Exec retirement: the host fence of a deleted owner is exactly the committed
// state of its last completed batch (the delete requires it, and migration
// 0046 refuses the delete while a batch is unacknowledged). The machine's
// exec_helper_retirements row, read FOR SHARE, must be that batch,
// acknowledged, of this owner on this node, and the graph must record the
// canonical state of its command and receipt byte for byte; a machine with no
// row must have no exec-retirement record. Lock order: NextExecRetirement
// locks the machine FOR UPDATE before the row; Authorize, Complete and Ack
// lock the row FOR UPDATE and take at most a FOR SHARE lock on the machine,
// which the registration's own FOR SHARE lock does not block.
func rebootDeletedOwnerFamilies(ctx context.Context, tx *sql.Tx, o hostruntime.RecoveryOwnerProfile, node string, g hostruntime.RecoveryGraph) error {
	var open bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_files WHERE machine_id=$1 AND status IN('pending','unknown')) OR EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, o.MachineID).Scan(&open); e != nil {
		return e
	}
	if open {
		return deletedOwnerRefusal(RebootRefusalDeletedOwnerFileOutcome)
	}
	rows, e := tx.QueryContext(ctx, `SELECT owner_operation_id,node_id,command,receipt,acknowledged FROM exec_helper_retirements WHERE machine_id=$1 ORDER BY owner_operation_id FOR SHARE`, o.MachineID)
	if e != nil {
		return e
	}
	defer rows.Close()
	// owner_operation_id is the key, so at most one row names this owner.
	digest := ""
	for rows.Next() {
		var owner, rowNode string
		var command, receipt []byte // a NULL receipt does not decode
		var acknowledged bool
		if e = rows.Scan(&owner, &rowNode, &command, &receipt, &acknowledged); e != nil {
			return e
		}
		var c guestexec.RetirementCommand
		var r guestexec.RetirementReceipt
		if owner != o.OwnerOperationID || rowNode != node || !acknowledged || json.Unmarshal(command, &c) != nil || json.Unmarshal(receipt, &r) != nil {
			return deletedOwnerRefusal(RebootRefusalDeletedOwnerExecRetirement)
		}
		digest = hostruntime.RebootDeletedExecRetirementSHA256(c, r)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if !hostruntime.RebootDeletedExecRetirementBound(g, o.OwnerOperationID, digest) {
		return deletedOwnerRefusal(RebootRefusalDeletedOwnerExecRetirement)
	}
	return nil
}

// rebootDeletedCollectionPreconditions re-runs the deleted-owner rule at
// admission, before every grant and at completion, under the machine's row
// lock FOR UPDATE, and requires the bound deletion unchanged, the machine
// idle apart from this collection's own operation, and unreferenced.
func rebootDeletedCollectionPreconditions(ctx context.Context, tx *sql.Tx, machine, project, node, generation string, b hostruntime.RebootDeletedOwnerBinding, exclude string) error {
	var locked string
	if e := tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project).Scan(&locked); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return e
	}
	r, e := rebootDeletedOwnerRead(ctx, tx, machine, generation)
	if e != nil {
		return e
	}
	bound, _, e := rebootDeletedOwnerBinding(r, b.OwnerOperationID, project, node)
	if e != nil {
		return e
	}
	if bound != b {
		return deletedOwnerRefusal(RebootRefusalDeletionReceiptMismatch)
	}
	busy, e := rebootCollectionBusy(ctx, tx, project, machine, exclude)
	if e != nil {
		return e
	}
	if busy {
		return ErrConflict
	}
	var referenced bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM disk_snapshots WHERE source_machine_id=$1 AND state<>'deleted')
 OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1)
 OR EXISTS(SELECT 1 FROM snapshot_restore_references WHERE machine_id=$1 AND released_at IS NULL)
 OR EXISTS(SELECT 1 FROM publication_restore_references WHERE machine_id=$1 AND released_at IS NULL)
 OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 AND h.released_at IS NULL)`, machine).Scan(&referenced); e != nil {
		return e
	}
	if referenced {
		return ErrConflict
	}
	return nil
}

// admitRebootDeletedCollection creates version 2 DeletedOwner collection
// authority for a deleted owner covered by a fresh, node-confirmed
// registration. It binds the completed deletion and no hold: the delete
// released every reservation, so the collection releases nothing.
func (s *Store) admitRebootDeletedCollection(ctx context.Context, tx *sql.Tx, actor, project, machine, registrationID, key string, in RebootRegistration, original RebootOwnershipClosure) (hostruntime.RebootCollectionCommand, error) {
	var empty hostruntime.RebootCollectionCommand
	r, g := in.Registration, in.Graph
	closure, e := validateRebootOwnership(ctx, tx, r, g)
	if e != nil {
		return empty, e
	}
	if e = validateRebootClosureProgress(ctx, tx, in, original, closure); e != nil {
		return empty, e
	}
	var deleted *RebootDeletedOwnerClosure
	for i := range closure.Deleted {
		if closure.Deleted[i].MachineID == machine && closure.Deleted[i].ProjectID == project {
			deleted = &closure.Deleted[i]
		}
	}
	if deleted == nil {
		return empty, ErrUnauthorized
	}
	if e = rebootDeletedCollectionPreconditions(ctx, tx, machine, project, r.NodeID, r.OldGenerationSHA256, deleted.Binding, ""); e != nil {
		return empty, e
	}
	var prior bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_collections WHERE machine_id=$1 OR deletion_operation_id=$2)`, machine, deleted.Binding.DeleteOperationID).Scan(&prior); e != nil || prior {
		return empty, ErrConflict
	}
	subgraph := hostruntime.RebootCollectionOwnerSubgraphSHA256(g, project, machine)
	if subgraph == "" {
		return empty, ErrConflict
	}
	var owners, operations []string
	for _, o := range g.Owners {
		if o.ProjectID == project && o.MachineID == machine {
			owners = append(owners, o.OwnerOperationID)
		}
	}
	for _, n := range g.Nodes {
		if n.Route != nil && n.Route.Owner == deleted.Binding.OwnerOperationID {
			operations = append(operations, n.Route.OperationID)
		}
	}
	sort.Strings(owners)
	sort.Strings(operations)
	op, e := id()
	if e != nil {
		return empty, e
	}
	binding := deleted.Binding
	c := hostruntime.RebootCollectionCommand{Version: 2, OperationID: op, ProjectID: project, MachineID: machine, SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: subgraph, Registration: r, RegistrationSHA256: r.SHA256(), Reservations: hostruntime.RebootCollectionReservations{Checkpoints: []hostruntime.RebootCollectionCheckpointHold{}, ResumeCopies: []hostruntime.RebootCollectionCopyHold{}}, IssuedAt: time.Now().UTC(), StorageLossAcknowledged: true, DeletedOwner: &binding}
	if !c.ValidFor(g) {
		return empty, ErrConflict
	}
	cr, _ := json.Marshal(c)
	desired, _ := json.Marshal(map[string]string{"machine_id": machine, "kind": "reboot_deleted_owner_collection", "deletion_operation_id": binding.DeleteOperationID})
	request := sha256.Sum256(cr)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,'machine.reboot.collect',$3,$4,$5,'running')`, op, project, key, request[:], string(desired)); e != nil {
		return empty, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collections(operation_id,deletion_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, op, binding.DeleteOperationID, registrationID, r.NodeID, machine, project, actor, key, c.SHA256For(g), string(cr)); e != nil {
		return empty, e
	}
	if e = audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "reboot.collect", "machine.reboot.collect", project, machine, op)); e != nil {
		return empty, e
	}
	return c, nil
}

// decodeDeleteReceipt decodes a stored runtime_receipt strictly: no unknown
// field and no trailing value.
func decodeDeleteReceipt(raw []byte, out *hostruntime.DeleteReceipt) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return ErrConflict
	}
	return nil
}
