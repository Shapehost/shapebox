package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// RebootCleanedOwnerClosure is a registered owner whose machine the control
// plane deleted by accepting an ordinary source cleanup. It is storage only:
// no reservation, no compute and no retirement. Its directory is collectable
// solely by a version 2 typed reboot collection bound to the same cleanup.
type RebootCleanedOwnerClosure struct {
	MachineID string                                `json:"machine_id"`
	ProjectID string                                `json:"project_id"`
	NodeID    string                                `json:"node_id"`
	Binding   hostruntime.RebootCleanedOwnerBinding `json:"binding"`
}

// rebootCleanedOwner is the typed registration rule for a graph owner without
// a live reservation. It accepts the owner only when the control plane holds
// the exact accepted cleanup of that owner's single failed ordinary resume,
// on this node and old generation, the machine is deleted with every hold
// released (and never reboot-fenced or reboot-collected), and the graph
// registers the helper's receipt of exactly that cleanup in the owner's
// directory with the raw digest of the control plane's own record. Anything
// else (an unknown owner, a released machine without an accepted cleanup, a
// pending cleanup, a different digest, another node or generation) refuses.
func rebootCleanedOwner(ctx context.Context, tx *sql.Tx, registration hostruntime.RecoveryRootRegistration, o hostruntime.RecoveryOwnerProfile, nodes map[string]hostruntime.RecoveryGraphNode) (RebootCleanedOwnerClosure, error) {
	var empty RebootCleanedOwnerClosure
	var project, operation, node, desired, observed, current, reserved string
	var released, unreceipted, incarnated, fenced, collected, held bool
	e := tx.QueryRowContext(ctx, `SELECT m.project_id,m.operation_id,m.node_id,m.desired_state,m.observed_state,COALESCE(m.current_operation_id,''),r.node_id,r.released_at IS NOT NULL AND r.disk_released_at IS NOT NULL AND r.compute_released_at IS NOT NULL,r.reboot_storage_release_receipt IS NULL,
 EXISTS(SELECT 1 FROM machine_incarnations i WHERE i.machine_id=m.id AND i.node_generation_sha256=$2),
 EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=m.id),
 EXISTS(SELECT 1 FROM machine_reboot_collections c WHERE c.machine_id=m.id AND c.result IS NOT NULL),
 EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.machine_id=m.id AND c.state NOT IN('retired','suspend_aborted')) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=m.id AND h.released_at IS NULL)
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1 FOR SHARE OF m,r`, o.MachineID, registration.OldGenerationSHA256).Scan(&project, &operation, &node, &desired, &observed, &current, &reserved, &released, &unreceipted, &incarnated, &fenced, &collected, &held)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if project != o.ProjectID || operation != o.OwnerOperationID || node != registration.NodeID || reserved != registration.NodeID || desired != "deleted" || observed != "deleted" || !released || !unreceipted || !incarnated || fenced || collected || held {
		return empty, ErrConflict
	}
	cleanup, e := rebootAcceptedCleanup(ctx, tx, o.MachineID)
	if e != nil {
		return empty, e
	}
	r := *cleanup.Result
	c := r.Command
	resume := c.Disposal.Command.Recovery.Command.Resume
	source := resume.Manifest.Source
	if c.DiskOwnerOperationID != o.OwnerOperationID || c.StartOperationID != o.OwnerOperationID || source.ProjectID != o.ProjectID || source.MachineID != o.MachineID || source.NodeID != registration.NodeID || source.NodeGenerationSHA256 != registration.OldGenerationSHA256 || resume.Identity.NodeGenerationSHA256 != registration.OldGenerationSHA256 || current != resume.Identity.OperationID {
		return empty, ErrConflict
	}
	b := hostruntime.RebootCleanedOwnerBinding{OwnerOperationID: o.OwnerOperationID, CleanupOperationID: c.OperationID, ResultSHA256: r.SHA256(), RecordSHA256: rebootRecordSHA256(r)}
	// An absent node is the zero node, which fails the kind check.
	if n := nodes[hostruntime.RebootCleanedOwnerRecordPath(b.OwnerOperationID, b.CleanupOperationID)]; n.Kind != "result" || n.OwnerOperationID != o.OwnerOperationID || n.ContentSHA256 != b.RecordSHA256 || b.ResultSHA256 == "" {
		return empty, ErrConflict
	}
	return RebootCleanedOwnerClosure{MachineID: o.MachineID, ProjectID: o.ProjectID, NodeID: registration.NodeID, Binding: b}, nil
}

// rebootAcceptedCleanup reads the single ordinary source cleanup of machine
// and requires its accepted result. A machine with no cleanup, more than one,
// or one still pending is refused.
func rebootAcceptedCleanup(ctx context.Context, tx *sql.Tx, machine string) (OrdinaryResumeCleanupOperation, error) {
	var empty OrdinaryResumeCleanupOperation
	rows, e := tx.QueryContext(ctx, `SELECT x.operation_id FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 ORDER BY x.operation_id LIMIT 2`, machine)
	if e != nil {
		return empty, e
	}
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return empty, e
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return empty, e
	}
	if len(ids) != 1 {
		return empty, ErrConflict
	}
	o, e := readOrdinaryResumeCleanup(ctx, tx, ids[0])
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if o.Result == nil || o.Command.OperationID != ids[0] {
		return empty, ErrConflict
	}
	return o, nil
}

// rebootCleanupNodes reports whether the graph registers any ordinary source
// cleanup record for owner. A live (reserved) owner holding one has a cleanup
// the control plane has not accepted: refuse rather than register it.
func rebootCleanupNodes(owner string, nodes map[string]hostruntime.RecoveryGraphNode) bool {
	prefix := "fleet/" + owner + "/" + hostruntime.OrdinaryResumeCleanupFamily + "/"
	for path := range nodes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// rebootCleanedCollectionPreconditions requires, at admission, before every
// grant and at completion, that the cleaned machine is still deleted, fully
// released, never fenced, idle and unreferenced, and that its single accepted
// cleanup is still exactly the bound one.
func rebootCleanedCollectionPreconditions(ctx context.Context, tx *sql.Tx, machine, project, node string, b hostruntime.RebootCleanedOwnerBinding, exclude string) error {
	var desired, observed, owner, operation string
	var released, unreceipted, fenced bool
	if e := tx.QueryRowContext(ctx, `SELECT m.desired_state,m.observed_state,m.node_id,m.operation_id,r.released_at IS NOT NULL AND r.disk_released_at IS NOT NULL AND r.compute_released_at IS NOT NULL,r.reboot_storage_release_receipt IS NULL,EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=m.id) FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1 AND m.project_id=$2 FOR UPDATE OF m`, machine, project).Scan(&desired, &observed, &owner, &operation, &released, &unreceipted, &fenced); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return e
	}
	if desired != "deleted" || observed != "deleted" || owner != node || operation != b.OwnerOperationID || !released || !unreceipted || fenced {
		return ErrConflict
	}
	cleanup, e := rebootAcceptedCleanup(ctx, tx, machine)
	if e != nil {
		return e
	}
	if cleanup.Command.OperationID != b.CleanupOperationID || cleanup.Command.DiskOwnerOperationID != b.OwnerOperationID || cleanup.Result.SHA256() != b.ResultSHA256 || rebootRecordSHA256(*cleanup.Result) != b.RecordSHA256 {
		return ErrConflict
	}
	// The failed launched resume stays a pending operation; the accepted
	// cleanup proves it terminal. Only that exact operation is ignored.
	failed := cleanup.Command.Disposal.Command.Recovery.Command.Resume.Identity.OperationID
	var action string
	if e = tx.QueryRowContext(ctx, `SELECT action FROM operations WHERE id=$1 AND project_id=$2`, failed, project).Scan(&action); e != nil || action != "machine.resume" {
		return ErrConflict
	}
	busy, e := rebootCollectionBusyExcept(ctx, tx, project, machine, exclude, failed)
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

// admitRebootCleanedCollection creates version 2 collection authority for a
// cleaned owner covered by a fresh, node-confirmed registration. It binds the
// accepted cleanup instead of a retirement and binds no hold: the cleanup
// released every reservation, so the collection releases nothing.
func (s *Store) admitRebootCleanedCollection(ctx context.Context, tx *sql.Tx, actor, project, machine, registrationID, key string, in RebootRegistration, original RebootOwnershipClosure) (hostruntime.RebootCollectionCommand, error) {
	var empty hostruntime.RebootCollectionCommand
	r, g := in.Registration, in.Graph
	closure, e := validateRebootOwnership(ctx, tx, r, g)
	if e != nil {
		return empty, e
	}
	if e = validateRebootClosureProgress(ctx, tx, in, original, closure); e != nil {
		return empty, e
	}
	var cleaned *RebootCleanedOwnerClosure
	for i := range closure.Cleaned {
		if closure.Cleaned[i].MachineID == machine && closure.Cleaned[i].ProjectID == project {
			cleaned = &closure.Cleaned[i]
		}
	}
	if cleaned == nil {
		return empty, ErrUnauthorized
	}
	if e = rebootCleanedCollectionPreconditions(ctx, tx, machine, project, r.NodeID, cleaned.Binding, ""); e != nil {
		return empty, e
	}
	var prior bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_collections WHERE machine_id=$1 OR cleanup_operation_id=$2)`, machine, cleaned.Binding.CleanupOperationID).Scan(&prior); e != nil || prior {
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
		if n.Route != nil && n.Route.Owner == cleaned.Binding.OwnerOperationID {
			operations = append(operations, n.Route.OperationID)
		}
	}
	op, e := id()
	if e != nil {
		return empty, e
	}
	binding := cleaned.Binding
	c := hostruntime.RebootCollectionCommand{Version: 2, OperationID: op, ProjectID: project, MachineID: machine, SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: subgraph, Registration: r, RegistrationSHA256: r.SHA256(), Reservations: hostruntime.RebootCollectionReservations{Checkpoints: []hostruntime.RebootCollectionCheckpointHold{}, ResumeCopies: []hostruntime.RebootCollectionCopyHold{}}, IssuedAt: time.Now().UTC(), StorageLossAcknowledged: true, CleanedOwner: &binding}
	if !c.ValidFor(g) {
		return empty, ErrConflict
	}
	cr, _ := json.Marshal(c)
	desired, _ := json.Marshal(map[string]string{"machine_id": machine, "kind": "reboot_cleaned_owner_collection", "cleanup_operation_id": binding.CleanupOperationID})
	request := sha256.Sum256(cr)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,'machine.reboot.collect',$3,$4,$5,'running')`, op, project, key, request[:], string(desired)); e != nil {
		return empty, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collections(operation_id,cleanup_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, op, binding.CleanupOperationID, registrationID, r.NodeID, machine, project, actor, key, c.SHA256For(g), string(cr)); e != nil {
		return empty, e
	}
	if e = audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "reboot.collect", "machine.reboot.collect", project, machine, op)); e != nil {
		return empty, e
	}
	return c, nil
}
