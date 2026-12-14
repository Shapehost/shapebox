package machines

// Control-plane class of a checkpoint-deleted owner (CKP-102 remainder 2;
// design docs/design/reboot-checkpoint-deleted-owner.md §4 and §5, slices CD1
// and CD2). A completed checkpoint delete (machine.checkpoint.delete) deletes
// the machine and releases every hold, but writes no machine_deletions row:
// its authority is the anchor machine_checkpoints row whose
// cleanup_operation_id is the delete and whose cleanup_receipt is the
// completed helper receipt. The class accepts the owner only against that
// anchor on this node and old generation, bound to the canonical digests of
// the delete command and receipt the graph records. It releases nothing and
// is never retired. Its directory is collectable only by the version 2
// CheckpointDeletedOwner collection variant, which releases nothing either.
// Owner decision 2026-12-05 (#913 Q1, option a): an owner deleted after a D1
// integrity abort is collected like any other; the anchor's immutable abort
// and cleanup receipts (migration 0098) are the retained evidence.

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

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Typed control-plane refusals of the checkpoint-deleted owner class (design
// §4.2). Each is a RebootDeletedOwnerRefusal, so the HTTP mapping stays 409.
const (
	// RebootRefusalCheckpointDeletionPending: a held owner whose graph
	// carries checkpoint-deletions records (host complete, control plane
	// not), or a delete the control plane has not completed.
	RebootRefusalCheckpointDeletionPending = "checkpoint_deletion_pending"
	// RebootRefusalCheckpointDeletionReceiptMismatch: the anchor, its
	// command or receipt, a pinned checkpoint, its hold or the graph's
	// records differ from the completed checkpoint delete.
	RebootRefusalCheckpointDeletionReceiptMismatch = "checkpoint_deletion_receipt_mismatch"
	// RebootRefusalCheckpointDeletedOwnerScope: a second authority (a
	// machine delete, an ordinary cleanup, a cold recovery), a cold command,
	// or checkpoint history outside version 1.
	RebootRefusalCheckpointDeletedOwnerScope = "checkpoint_deleted_owner_scope"
)

// RebootCheckpointDeletedOwnerClosure is a registered owner whose machine a
// completed checkpoint delete removed: storage history only, no
// reservation, no compute, never retired.
type RebootCheckpointDeletedOwnerClosure struct {
	MachineID string                                          `json:"machine_id"`
	ProjectID string                                          `json:"project_id"`
	NodeID    string                                          `json:"node_id"`
	Binding   hostruntime.RebootCheckpointDeletedOwnerBinding `json:"binding"`
}

// rebootCheckpointDeletedRow is the completed checkpoint delete of one
// machine, as rebootCheckpointDeletedRead reads it.
type rebootCheckpointDeletedRow struct {
	project, operation, node, desired, observed, current, reserved string
	released, unreceipted, incarnated, retired, collected          bool
	deleted, cleaned, cold                                         bool
	checkpoints                                                    []CheckpointOperation
	holds                                                          map[string]rebootCheckpointDeletedHold
	anchor                                                         CheckpointOperation
	anchors                                                        int
	command                                                        hostruntime.CheckpointCleanupCommand
	result                                                         hostruntime.CheckpointCleanupResult
	decoded                                                        bool
	opStatus, opAction, opProject                                  string
}

type rebootCheckpointDeletedHold struct {
	released bool
	receipt  []byte
}

// rebootCheckpointDeletedRead reads the machine and its reservation FOR
// SHARE, then every checkpoint row of the machine FOR SHARE in id order,
// their holds, and the delete operation (design §4.3). Every writer of these
// rows (DeleteCheckpointMachine, CompleteCheckpointCleanup, checkpointNode)
// locks the machine FOR UPDATE first; a completed anchor and its released
// holds are immutable (migration 0098).
func rebootCheckpointDeletedRead(ctx context.Context, tx *sql.Tx, machine, generation string) (rebootCheckpointDeletedRow, error) {
	return checkpointDeletedRead(ctx, tx, machine, generation, true)
}

// A repeatable-read teardown preview cannot take row locks. Reboot
// registration still locks the machine and all its evidence in order.
func checkpointDeletedRead(ctx context.Context, tx *sql.Tx, machine, generation string, forShare bool) (rebootCheckpointDeletedRow, error) {
	machineLock, holdLock, lock := "", "", ""
	if forShare {
		machineLock, holdLock, lock = " FOR SHARE OF m,r", " FOR SHARE OF h", " FOR SHARE"
	}
	var r rebootCheckpointDeletedRow
	e := tx.QueryRowContext(ctx, `SELECT m.project_id,m.operation_id,m.node_id,m.desired_state,m.observed_state,COALESCE(m.current_operation_id,''),r.node_id,r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL,r.reboot_storage_release_receipt IS NULL,
 EXISTS(SELECT 1 FROM machine_incarnations i WHERE i.machine_id=m.id AND i.node_generation_sha256=$2),
 EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=m.id),
 EXISTS(SELECT 1 FROM machine_reboot_collections c WHERE c.machine_id=m.id AND c.result IS NOT NULL),
 EXISTS(SELECT 1 FROM machine_deletions d WHERE d.machine_id=m.id),
 EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups o JOIN machine_checkpoints c ON c.id=o.checkpoint_id WHERE c.machine_id=m.id),
 EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries k WHERE k.machine_id=m.id)
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`+machineLock, machine, generation).Scan(&r.project, &r.operation, &r.node, &r.desired, &r.observed, &r.current, &r.reserved, &r.released, &r.unreceipted, &r.incarnated, &r.retired, &r.collected, &r.deleted, &r.cleaned, &r.cold)
	if errors.Is(e, sql.ErrNoRows) {
		return r, ErrConflict
	}
	if e != nil {
		return r, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 ORDER BY id`+lock, machine)
	if e != nil {
		return r, e
	}
	for rows.Next() {
		c, err := scanCheckpoint(rows)
		if err != nil {
			rows.Close()
			return r, deletedOwnerRefusal(RebootRefusalCheckpointDeletionReceiptMismatch)
		}
		r.checkpoints = append(r.checkpoints, c)
		if c.CleanupCommand != nil {
			r.anchor = c
			r.anchors++
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return r, e
	}
	r.holds = map[string]rebootCheckpointDeletedHold{}
	rows, e = tx.QueryContext(ctx, `SELECT h.checkpoint_id,h.released_at IS NOT NULL,h.release_receipt FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 ORDER BY h.checkpoint_id`+holdLock, machine)
	if e != nil {
		return r, e
	}
	for rows.Next() {
		var id string
		var h rebootCheckpointDeletedHold
		if e = rows.Scan(&id, &h.released, &h.receipt); e != nil {
			rows.Close()
			return r, e
		}
		r.holds[id] = h
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return r, e
	}
	if r.anchors != 1 {
		return r, nil
	}
	// The anchor's command and receipt are jsonb (keys reordered): decode
	// them strictly; the binding uses their canonical re-encodings.
	var command, receipt []byte
	if e = tx.QueryRowContext(ctx, `SELECT cleanup_command,cleanup_receipt FROM machine_checkpoints WHERE id=$1`, r.anchor.ID).Scan(&command, &receipt); e != nil {
		return r, e
	}
	r.decoded = len(receipt) > 0 && decodeStrictJSON(command, &r.command) == nil && decodeStrictJSON(receipt, &r.result) == nil
	e = tx.QueryRowContext(ctx, `SELECT status,action,project_id FROM operations WHERE id=$1`+lock, r.command.OperationID).Scan(&r.opStatus, &r.opAction, &r.opProject)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return r, e
	}
	return r, nil
}

// rebootCheckpointDeletedBinding checks a read against design §4.1 rules 1-7
// and derives the binding. The start command (rule 8), graph (rule 9) and
// guest file and exec retirement (rule 10) checks are the callers'.
func rebootCheckpointDeletedBinding(r rebootCheckpointDeletedRow, owner, project, node, generation, profile string) (hostruntime.RebootCheckpointDeletedOwnerBinding, error) {
	return checkpointDeletedBinding(r, owner, project, node, generation, profile, "")
}

// Only a teardown preview may supply the independently verified final
// stopped resume operation. Reboot registration never has this exception.
func checkpointDeletedBinding(r rebootCheckpointDeletedRow, owner, project, node, generation, profile, stoppedResume string) (hostruntime.RebootCheckpointDeletedOwnerBinding, error) {
	var b hostruntime.RebootCheckpointDeletedOwnerBinding
	mismatch := deletedOwnerRefusal(RebootRefusalCheckpointDeletionReceiptMismatch)
	// Rule 1 and 2: the machine of this owner, deleted and released on this
	// node, never reboot-released or collected. disk_released_at is not read
	// (CKP-38).
	if r.project != project || r.operation != owner {
		return b, ErrConflict
	}
	if r.anchors != 1 || r.anchor.CleanupReceipt == nil || r.desired != "deleted" || r.observed != "deleted" || !r.released {
		return b, deletedOwnerRefusal(RebootRefusalCheckpointDeletionPending)
	}
	if r.retired || r.collected || !r.unreceipted {
		return b, deletedOwnerRefusal(RebootRefusalDeletedOwnerCollected)
	}
	// Rule 3: no other authority over the machine.
	if r.deleted || r.cleaned || r.cold {
		return b, deletedOwnerRefusal(RebootRefusalCheckpointDeletedOwnerScope)
	}
	if r.node != node || r.reserved != node || r.anchor.NodeID != node || !r.incarnated {
		return b, deletedOwnerRefusal(RebootRefusalDeletedOwnerGeneration)
	}
	// Rule 4 and 5: the anchor's completed delete, its succeeded operation,
	// and a receipt valid for its own command that names this machine,
	// node, old generation, owner and profile, with no cold field.
	c, z := r.command, r.result
	if !r.decoded || !z.ValidFor(c) || c.OperationID == "" || r.opStatus != "succeeded" || r.opAction != "machine.checkpoint.delete" || r.opProject != project {
		return b, mismatch
	}
	// Version 1 scope (design §10), as the host adapter: no cold field and
	// no resume disposals (the retryable variant's version 2 command).
	if c.Cold != nil || c.Disposal != nil || c.LaunchRecovery != nil || c.ContainedRecovery != nil || c.Version != 1 || len(c.ResumeDisposals) != 0 {
		return b, deletedOwnerRefusal(RebootRefusalCheckpointDeletedOwnerScope)
	}
	if c.MachineID != r.anchor.MachineID || c.NodeID != node || c.NodeGenerationSHA256 != generation || c.DiskOwnerOperationID != owner || c.ProfileSHA256 != profile || !sameCheckpointJSON(*r.anchor.CleanupCommand, c) || !sameCheckpointJSON(*r.anchor.CleanupReceipt, z) {
		return b, mismatch
	}
	// Rule 6: the completion bound the machine's current operation through
	// the anchor (CKP-112, CD0).
	if current, _ := checkpointCleanupMachineCommand(r.anchor, c); r.current != current {
		return b, deletedOwnerRefusal(RebootRefusalCheckpointDeletionPending)
	}
	// Rule 7: every checkpoint row retired with its hold released; the
	// command pins exactly the rows with a suspend receipt; each pin's hold
	// was released by this receipt or by its own earlier typed collect; the
	// abort is exactly the anchor's.
	pins := map[string]string{}
	for _, pin := range c.Checkpoints {
		pins[pin.CheckpointID] = pin.ManifestSHA256
	}
	seen := 0
	// sources are the runtimes a pinned suspend ended; resumed the runtimes
	// a completed resume started.
	sources, resumed := map[string]bool{}, []string{}
	for _, row := range r.checkpoints {
		if row.State != "retired" {
			return b, deletedOwnerRefusal(RebootRefusalCheckpointDeletedOwnerScope)
		}
		h, ok := r.holds[row.ID]
		if !ok || !h.released {
			return b, mismatch
		}
		if row.ID != r.anchor.ID && (row.CleanupCommand != nil || row.CleanupReceipt != nil) {
			return b, mismatch
		}
		if row.AbortReceipt != nil && (c.Abort == nil || row.ID != c.Abort.Command.Resume.Manifest.CheckpointID || !sameCheckpointJSON(*row.AbortReceipt, *c.Abort)) {
			return b, mismatch
		}
		if row.SuspendReceipt == nil {
			if _, pinned := pins[row.ID]; pinned {
				return b, mismatch
			}
			continue
		}
		if pins[row.ID] != row.SuspendReceipt.Manifest.SHA256() {
			return b, mismatch
		}
		sources[row.SuspendReceipt.Command.Source.StartOperationID] = true
		if row.ResumeReceipt != nil {
			resumed = append(resumed, row.ResumeReceipt.Command.Identity.OperationID)
		}
		seen++
		if row.CollectReceipt != nil {
			var recorded hostruntime.CheckpointCollectResult
			if row.CollectCommand == nil || !row.CollectReceipt.ValidFor(*row.CollectCommand) || json.Unmarshal(h.receipt, &recorded) != nil || !sameCheckpointJSON(recorded, *row.CollectReceipt) {
				return b, mismatch
			}
			continue
		}
		var released hostruntime.CheckpointCleanupResult
		if json.Unmarshal(h.receipt, &released) != nil || !sameCheckpointJSON(released, z) {
			return b, mismatch
		}
	}
	if seen != len(c.Checkpoints) {
		return b, mismatch
	}
	// Version 1 scope, as the host adapter's resume-exit rule: the delete
	// starts from a runtime a pinned suspend ended, and so does every
	// resumed runtime. A machine stopped after a resume, or the recovery
	// variant's resume exit, has no such successor.
	resumed = append(resumed, c.StartOperationID)
	for _, op := range resumed {
		if !sources[op] && (stoppedResume == "" || op != stoppedResume || op != c.StartOperationID) {
			return b, deletedOwnerRefusal(RebootRefusalCheckpointDeletedOwnerScope)
		}
	}
	if c.Abort != nil {
		found := false
		for _, row := range r.checkpoints {
			found = found || (row.AbortReceipt != nil && sameCheckpointJSON(*row.AbortReceipt, *c.Abort))
		}
		if !found {
			return b, mismatch
		}
	}
	// The graph records the helper's canonical encodings: c.SHA256() is
	// the digest of json.Marshal(c), and the receipt's is json.Marshal(z).
	encoded, _ := json.Marshal(z)
	sum := sha256.Sum256(encoded)
	b = hostruntime.RebootCheckpointDeletedOwnerBinding{OwnerOperationID: owner, CleanupOperationID: c.OperationID, CheckpointID: r.anchor.ID, StartOperationID: c.StartOperationID, CommandSHA256: c.SHA256(), ResultSHA256: hex.EncodeToString(sum[:])}
	return b, nil
}

// rebootCheckpointDeletedOwner is the registration rule for a graph owner
// without a held reservation whose graph carries checkpoint-deletions
// records (design §4.1).
func rebootCheckpointDeletedOwner(ctx context.Context, tx *sql.Tx, registration hostruntime.RecoveryRootRegistration, o hostruntime.RecoveryOwnerProfile, g hostruntime.RecoveryGraph) (RebootCheckpointDeletedOwnerClosure, error) {
	var empty RebootCheckpointDeletedOwnerClosure
	r, e := rebootCheckpointDeletedRead(ctx, tx, o.MachineID, registration.OldGenerationSHA256)
	if e != nil {
		return empty, e
	}
	b, e := rebootCheckpointDeletedBinding(r, o.OwnerOperationID, o.ProjectID, registration.NodeID, registration.OldGenerationSHA256, o.ProfileSHA256)
	if e != nil {
		return empty, e
	}
	if e = rebootCheckpointDeletedStart(ctx, tx, registration, o, r.command); e != nil {
		return empty, e
	}
	if !hostruntime.RebootCheckpointDeletedOwnerBound(g, b) {
		return empty, deletedOwnerRefusal(RebootRefusalCheckpointDeletionReceiptMismatch)
	}
	if e = rebootDeletedOwnerFamilies(ctx, tx, o, registration.NodeID, g); e != nil {
		return empty, e
	}
	return RebootCheckpointDeletedOwnerClosure{MachineID: o.MachineID, ProjectID: o.ProjectID, NodeID: registration.NodeID, Binding: b}, nil
}

// rebootCheckpointDeletedStart is rule 8: the delete's start command names
// the machine, hashes to the command's digest, is on the old generation,
// has no cold origin and routes to the owner.
func rebootCheckpointDeletedStart(ctx context.Context, tx *sql.Tx, registration hostruntime.RecoveryRootRegistration, o hostruntime.RecoveryOwnerProfile, c hostruntime.CheckpointCleanupCommand) error {
	start, e := loadCommand(ctx, tx, registration.NodeID, c.StartOperationID)
	if e != nil {
		return deletedOwnerRefusal(RebootRefusalDeletedOwnerGeneration)
	}
	if start.MachineID != o.MachineID || start.NodeGeneration != registration.OldGenerationSHA256 || start.ColdOrigin != nil || start.CheckpointColdRecovery != nil || (c.StartOperationID != o.OwnerOperationID && start.DiskOwnerOperationID != o.OwnerOperationID) {
		return deletedOwnerRefusal(RebootRefusalDeletedOwnerGeneration)
	}
	if start.SHA256() != c.StartCommandSHA256 {
		return deletedOwnerRefusal(RebootRefusalCheckpointDeletionReceiptMismatch)
	}
	return nil
}

// rebootCheckpointDeletedCollectionPreconditions re-runs the class at
// admission, before every grant and at completion, under the machine's row
// lock FOR UPDATE, and requires the bound delete unchanged, the machine idle
// apart from this collection's own operation, and unreferenced.
func rebootCheckpointDeletedCollectionPreconditions(ctx context.Context, tx *sql.Tx, machine, project, node, generation string, b hostruntime.RebootCheckpointDeletedOwnerBinding, profile, exclude string) error {
	var locked string
	if e := tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project).Scan(&locked); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return e
	}
	r, e := rebootCheckpointDeletedRead(ctx, tx, machine, generation)
	if e != nil {
		return e
	}
	bound, e := rebootCheckpointDeletedBinding(r, b.OwnerOperationID, project, node, generation, profile)
	if e != nil {
		return e
	}
	if bound != b {
		return deletedOwnerRefusal(RebootRefusalCheckpointDeletionReceiptMismatch)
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

// rebootCheckpointDeletedProfile is the registered profile digest of the
// owner bound by b: the class binds the delete command to it at
// registration, so every later recheck uses the same graph owner.
func rebootCheckpointDeletedProfile(g hostruntime.RecoveryGraph, owner string) string {
	for _, o := range g.Owners {
		if o.OwnerOperationID == owner {
			return o.ProfileSHA256
		}
	}
	return ""
}

// admitRebootCheckpointDeletedCollection creates version 2
// CheckpointDeletedOwner collection authority for a checkpoint-deleted owner
// covered by a fresh, node-confirmed registration (design §5). It binds the
// completed checkpoint delete and no hold: the delete released every
// reservation, so the collection releases nothing.
func (s *Store) admitRebootCheckpointDeletedCollection(ctx context.Context, tx *sql.Tx, actor, project, machine, registrationID, key string, in RebootRegistration, original RebootOwnershipClosure) (hostruntime.RebootCollectionCommand, error) {
	var empty hostruntime.RebootCollectionCommand
	r, g := in.Registration, in.Graph
	closure, e := validateRebootOwnership(ctx, tx, r, g)
	if e != nil {
		return empty, e
	}
	if e = validateRebootClosureProgress(ctx, tx, in, original, closure); e != nil {
		return empty, e
	}
	var deleted *RebootCheckpointDeletedOwnerClosure
	for i := range closure.CheckpointDeleted {
		if closure.CheckpointDeleted[i].MachineID == machine && closure.CheckpointDeleted[i].ProjectID == project {
			deleted = &closure.CheckpointDeleted[i]
		}
	}
	if deleted == nil {
		return empty, ErrUnauthorized
	}
	binding := deleted.Binding
	if e = rebootCheckpointDeletedCollectionPreconditions(ctx, tx, machine, project, r.NodeID, r.OldGenerationSHA256, binding, rebootCheckpointDeletedProfile(g, binding.OwnerOperationID), ""); e != nil {
		return empty, e
	}
	var prior bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_collections WHERE machine_id=$1 OR checkpoint_cleanup_operation_id=$2)`, machine, binding.CleanupOperationID).Scan(&prior); e != nil || prior {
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
		if n.Route != nil && n.Route.Owner == binding.OwnerOperationID {
			operations = append(operations, n.Route.OperationID)
		}
	}
	sort.Strings(owners)
	sort.Strings(operations)
	op, e := id()
	if e != nil {
		return empty, e
	}
	c := hostruntime.RebootCollectionCommand{Version: 2, OperationID: op, ProjectID: project, MachineID: machine, SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: subgraph, Registration: r, RegistrationSHA256: r.SHA256(), Reservations: hostruntime.RebootCollectionReservations{Checkpoints: []hostruntime.RebootCollectionCheckpointHold{}, ResumeCopies: []hostruntime.RebootCollectionCopyHold{}}, IssuedAt: time.Now().UTC(), StorageLossAcknowledged: true, CheckpointDeletedOwner: &binding}
	if !c.ValidFor(g) {
		return empty, ErrConflict
	}
	cr, _ := json.Marshal(c)
	desired, _ := json.Marshal(map[string]string{"machine_id": machine, "kind": "reboot_checkpoint_deleted_owner_collection", "checkpoint_cleanup_operation_id": binding.CleanupOperationID})
	request := sha256.Sum256(cr)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,'machine.reboot.collect',$3,$4,$5,'running')`, op, project, key, request[:], string(desired)); e != nil {
		return empty, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collections(operation_id,checkpoint_cleanup_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, op, binding.CleanupOperationID, registrationID, r.NodeID, machine, project, actor, key, c.SHA256For(g), string(cr)); e != nil {
		return empty, e
	}
	if e = audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "reboot.collect", "machine.reboot.collect", project, machine, op)); e != nil {
		return empty, e
	}
	return c, nil
}

// decodeStrictJSON decodes one stored jsonb value strictly: no unknown field
// and no trailing value.
func decodeStrictJSON(raw []byte, out any) error {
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
