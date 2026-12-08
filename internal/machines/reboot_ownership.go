package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// RebootReservationBinding is the immutable pre-fence component snapshot. Disk
// and logical ownership are retained even when compute is already released.
type RebootReservationBinding struct {
	MachineID       string `json:"machine_id"`
	ProjectID       string `json:"project_id"`
	NodeID          string `json:"node_id"`
	VCPUs           int64  `json:"vcpus"`
	MemoryMiB       int64  `json:"memory_mib"`
	DiskMiB         int64  `json:"disk_mib"`
	ComputeReleased bool   `json:"compute_released"`
}
type RebootOwnershipClosure struct {
	Version             int                        `json:"version"`
	GraphSHA256         string                     `json:"graph_sha256"`
	OldGenerationSHA256 string                     `json:"old_generation_sha256"`
	Reservations        []RebootReservationBinding `json:"reservations"`
	// Cleaned lists owners whose machine an accepted ordinary source
	// cleanup deleted and released: storage only, never retired.
	Cleaned []RebootCleanedOwnerClosure `json:"cleaned,omitempty"`
	// Closure v2 fields (design §4.3, §5.2): the generation-set scope, each
	// owner's exact lineage, the classified transitions and the
	// transition-cleaned owners. Version 1 never carries them.
	OldGenerationsSHA256 string                           `json:"old_generations_sha256,omitempty"`
	Lineages             []RebootOwnerLineage             `json:"lineages,omitempty"`
	Transitions          []RebootTransitionClosure        `json:"transitions,omitempty"`
	CleanedTransitions   []RebootCleanedTransitionClosure `json:"cleaned_transitions,omitempty"`
	Snapshots            []RebootSnapshotBinding          `json:"snapshots,omitempty"` // closure v3, CKP-06 S1 (reboot_node_held.go)
	// Deleted lists owners whose machine a completed delete removed and
	// released: storage history only, never retired (CKP-99, CKP-06 D1,
	// reboot_deleted_owner.go). Like Cleaned it is omitempty and keeps the
	// closure version: an older control plane never registers such an owner.
	Deleted []RebootDeletedOwnerClosure `json:"deleted,omitempty"`
	// CheckpointDeleted lists owners whose machine a completed checkpoint
	// delete removed and released (CKP-102, design CD1,
	// reboot_checkpoint_deleted_owner.go). Like Deleted it is omitempty and
	// keeps the closure version.
	CheckpointDeleted []RebootCheckpointDeletedOwnerClosure `json:"checkpoint_deleted,omitempty"`
}

// validateRebootOwnership derives authority exclusively from the original CP
// rows. Graph consistency alone is never an ownership authorization.
func validateRebootOwnership(ctx context.Context, tx *sql.Tx, registration hostruntime.RecoveryRootRegistration, g hostruntime.RecoveryGraph) (RebootOwnershipClosure, error) {
	var empty RebootOwnershipClosure
	if !registration.ValidFor(g) {
		return empty, ErrInvalid
	}
	// The old boot's generation may have been compacted into the anchor
	// ledger (migration 0071); the pair reader reads both.
	oldRaw, _ := json.Marshal(registration.OldGeneration)
	accepted, e := acceptedQualificationPair(ctx, tx, registration.NodeID, registration.OldGenerationSHA256, oldRaw)
	if e != nil {
		return empty, e
	}
	if !accepted {
		return empty, ErrConflict
	}
	owners := map[string]hostruntime.RecoveryOwnerProfile{}
	machines := map[string]bool{}
	for _, o := range g.Owners {
		if machines[o.MachineID] {
			return empty, ErrConflict
		}
		owners[o.OwnerOperationID] = o
		machines[o.MachineID] = true
	}
	routes := map[string]hostruntime.RecoveryFleetRoute{}
	manifests := map[string]string{}
	paths := map[string]hostruntime.RecoveryGraphNode{}
	for _, n := range g.Nodes {
		paths[n.Path] = n
		if n.Route != nil {
			if _, ok := routes[n.Route.OperationID]; ok {
				return empty, ErrConflict
			}
			routes[n.Route.OperationID] = *n.Route
		}
		if n.Manifest != nil {
			id := n.Manifest.CheckpointID
			hash := n.Manifest.SHA256()
			if old, ok := manifests[id]; ok && old != hash {
				return empty, ErrConflict
			}
			manifests[id] = hash
		}
	}
	// Node-held artifacts (CKP-06 S1): every paired snapshot and export
	// reference of the node, bound one to one, read before the machine locks
	// (lock order: rebootNodeHeldScope).
	heldSnapshots, heldExports, heldAborts := hostruntime.RebootNodeHeldBindings(g)
	nodeHeld, readyRaw, e := rebootNodeHeldBound(ctx, tx, registration.NodeID, heldSnapshots, heldExports)
	if e != nil {
		return empty, e
	}
	// The original generation is a scope boundary: no held machine on that exact
	// authenticated generation may be silently omitted from the full fleet graph.
	rows, e := tx.QueryContext(ctx, `SELECT m.id,m.project_id,m.operation_id,r.node_id,r.vcpus,r.memory_mib,r.disk_mib,r.compute_released_at IS NOT NULL FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE r.node_id=$1 AND r.released_at IS NULL AND EXISTS(SELECT 1 FROM machine_incarnations i WHERE i.machine_id=m.id AND i.node_generation_sha256=$2) ORDER BY m.id FOR UPDATE OF m,r`, registration.NodeID, registration.OldGenerationSHA256)
	if e != nil {
		return empty, e
	}
	closure := RebootOwnershipClosure{Version: 1, GraphSHA256: g.SHA256(), OldGenerationSHA256: registration.OldGenerationSHA256}
	found := map[string]bool{}
	for rows.Next() {
		var r RebootReservationBinding
		var owner string
		if e = rows.Scan(&r.MachineID, &r.ProjectID, &owner, &r.NodeID, &r.VCPUs, &r.MemoryMiB, &r.DiskMiB, &r.ComputeReleased); e != nil {
			rows.Close()
			return empty, e
		}
		o, ok := owners[owner]
		if !ok || o.MachineID != r.MachineID || o.ProjectID != r.ProjectID {
			rows.Close()
			return empty, ErrConflict
		}
		found[owner] = true
		closure.Reservations = append(closure.Reservations, r)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return empty, e
	}
	// Every other owner must be a cleaned ordinary owner, bound to the exact
	// accepted cleanup, or a deleted owner, bound to the exact completed
	// deletion (CKP-99, CKP-06 D1); a live owner must hold neither a cleanup
	// nor a deletion record. The graph's records choose the one class.
	for _, o := range g.Owners {
		deletion := hostruntime.RebootDeletedOwnerHasRecords(o.OwnerOperationID, paths)
		checkpointDeletion := hostruntime.RebootCheckpointDeletedOwnerHasRecords(o.OwnerOperationID, paths)
		if found[o.OwnerOperationID] {
			if rebootCleanupNodes(o.OwnerOperationID, paths) {
				return empty, ErrConflict
			}
			if deletion {
				// The host receipt is durable but CompleteDelete never
				// committed: complete the delete before registering.
				return empty, deletedOwnerRefusal(RebootRefusalDeletionPending)
			}
			if checkpointDeletion {
				// Likewise for a checkpoint delete the control plane has
				// not completed (CKP-102 design §4.2).
				return empty, deletedOwnerRefusal(RebootRefusalCheckpointDeletionPending)
			}
			continue
		}
		if checkpointDeletion {
			if deletion || rebootCleanupNodes(o.OwnerOperationID, paths) {
				return empty, deletedOwnerRefusal(RebootRefusalCheckpointDeletedOwnerScope)
			}
			deleted, e := rebootCheckpointDeletedOwner(ctx, tx, registration, o, g)
			if e != nil {
				return empty, e
			}
			closure.CheckpointDeleted = append(closure.CheckpointDeleted, deleted)
			continue
		}
		if deletion {
			if rebootCleanupNodes(o.OwnerOperationID, paths) {
				return empty, deletedOwnerRefusal(RebootRefusalDeletedOwnerScope)
			}
			deleted, e := rebootDeletedOwner(ctx, tx, registration, o, g)
			if e != nil {
				return empty, e
			}
			closure.Deleted = append(closure.Deleted, deleted)
			continue
		}
		cleaned, e := rebootCleanedOwner(ctx, tx, registration, o, paths)
		if e != nil {
			return empty, e
		}
		closure.Cleaned = append(closure.Cleaned, cleaned)
	}
	// Read exact commands through the normal canonical decoder, including old
	// restart/warm routes, rather than trusting fields reconstructed from files.
	var operations []string
	for owner, o := range owners {
		rows, e = tx.QueryContext(ctx, `SELECT operation_id,node_generation_sha256 FROM machine_incarnations WHERE machine_id=$1 AND node_id=$2 ORDER BY generation`, o.MachineID, registration.NodeID)
		if e != nil {
			return empty, e
		}
		for rows.Next() {
			var op, generation string
			if e = rows.Scan(&op, &generation); e != nil {
				rows.Close()
				return empty, e
			}
			if generation != registration.OldGenerationSHA256 {
				rows.Close()
				return empty, ErrConflict
			}
			r, ok := routes[op]
			if !ok || r.Owner != owner {
				rows.Close()
				return empty, ErrConflict
			}
			operations = append(operations, op)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return empty, e
		}
	}
	if len(operations) != len(routes) {
		return empty, ErrConflict
	}
	// Owner-bound restore and import records (CKP-06 R1), checked against
	// each owner's start command and restore reference rows. The rows are read
	// here, after the machine locks (lock order: rebootRestoreBound).
	restores := hostruntime.RebootRestoreBindings(g)
	for _, op := range operations {
		c, e := loadCommand(ctx, tx, registration.NodeID, op)
		if e != nil {
			return empty, e
		}
		r := routes[op]
		o := owners[r.Owner]
		if c.MachineID != o.MachineID || c.SHA256() != r.CommandSHA256 || c.NodeGeneration != registration.OldGenerationSHA256 || c.ColdOrigin != nil || c.CheckpointColdRecovery != nil {
			return empty, ErrConflict
		}
		if op != r.Owner && c.DiskOwnerOperationID != r.Owner {
			return empty, ErrConflict
		}
		if op == r.Owner {
			b, bound := restores[op]
			if e = rebootRestoreBound(ctx, tx, registration.NodeID, o.MachineID, c, b, bound); e != nil {
				return empty, e
			}
		}
	}
	// Node-held import aborts (CKP-06 S1), after the machine locks.
	if e = rebootNodeHeldAborts(ctx, tx, registration.NodeID, heldAborts); e != nil {
		return empty, e
	}
	closure.Snapshots = nodeHeld
	if len(closure.Snapshots) != 0 {
		closure.Version = rebootClosureVersionNodeHeld
	}
	seen := map[string]bool{}
	for machine := range machines {
		var unsupported bool
		// A live snapshot refuses its source machine unless this
		// registration binds it ready on this node.
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM disk_snapshots WHERE source_machine_id=$1 AND state<>'deleted' AND NOT(node_id=$2 AND state='ready' AND id IN (SELECT jsonb_array_elements_text($3::jsonb)))) OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1) OR EXISTS(SELECT 1 FROM exec_helper_retirements WHERE machine_id=$1 AND NOT acknowledged) OR EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled')) OR EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND completed_at IS NULL) OR EXISTS(SELECT 1 FROM machine_deletions WHERE machine_id=$1 AND completed_at IS NULL) OR EXISTS(SELECT 1 FROM machine_execs WHERE machine_id=$1 AND status IN('pending','unknown')) OR EXISTS(SELECT 1 FROM machine_files WHERE machine_id=$1 AND status IN('pending','unknown')) OR EXISTS(SELECT 1 FROM terminal_sessions WHERE machine_id=$1 AND phase<>'closed' AND expires_at>clock_timestamp()) OR EXISTS(SELECT 1 FROM desktop_sessions WHERE machine_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()) OR EXISTS(SELECT 1 FROM preview_routes WHERE machine_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp())`, machine, registration.NodeID, readyRaw).Scan(&unsupported); e != nil {
			return empty, e
		}
		if unsupported {
			return empty, ErrConflict
		}
		if e = rebootCollectedDisposalsBound(ctx, tx, machine, paths); e != nil {
			return empty, e
		}

		// A settled suspend abort or a disposed R4 suspend (CKP-105 S4,
		// S5b; CKP-118) published nothing: it has no suspend receipt and no
		// manifest in the graph.
		rows, e = tx.QueryContext(ctx, `SELECT id,suspend_receipt FROM machine_checkpoints WHERE machine_id=$1 AND state NOT IN ('suspend_aborted','suspend_disposed') ORDER BY id`, machine)
		if e != nil {
			return empty, e
		}
		for rows.Next() {
			var id string
			var raw []byte
			if e = rows.Scan(&id, &raw); e != nil {
				rows.Close()
				return empty, e
			}
			var receipt hostruntime.SuspendResult
			if json.Unmarshal(raw, &receipt) != nil || !receipt.ValidFor(receipt.Command) || manifests[id] != receipt.Manifest.SHA256() {
				rows.Close()
				return empty, ErrConflict
			}
			seen[id] = true
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return empty, e
		}
	}
	if len(seen) != len(manifests) {
		return empty, ErrConflict
	}
	sort.Slice(closure.Reservations, func(i, j int) bool { return closure.Reservations[i].MachineID < closure.Reservations[j].MachineID })
	sort.Slice(closure.Cleaned, func(i, j int) bool { return closure.Cleaned[i].MachineID < closure.Cleaned[j].MachineID })
	sort.Slice(closure.Deleted, func(i, j int) bool { return closure.Deleted[i].MachineID < closure.Deleted[j].MachineID })
	sort.Slice(closure.CheckpointDeleted, func(i, j int) bool {
		return closure.CheckpointDeleted[i].MachineID < closure.CheckpointDeleted[j].MachineID
	})
	return closure, nil
}

// validateRebootClosureProgress allows only receipt-proven compute retirement
// within this registration. A root can own multiple machines; retiring one must
// not invalidate the original closure for the next, or bless unrelated changes.
func validateRebootClosureProgress(ctx context.Context, tx *sql.Tx, in RebootRegistration, original, current RebootOwnershipClosure) error {
	if original.Version != current.Version || original.GraphSHA256 != current.GraphSHA256 || original.OldGenerationSHA256 != current.OldGenerationSHA256 || len(original.Reservations) != len(current.Reservations) {
		return ErrConflict
	}
	// A cleaned owner has no progress to make within a registration: its
	// accepted cleanup binding must be exactly the registered one.
	before, _ := json.Marshal(original.Cleaned)
	after, _ := json.Marshal(current.Cleaned)
	if string(before) != string(after) {
		return ErrConflict
	}
	// A deleted owner makes no progress either: its completed deletion
	// binding must be exactly the registered one (CKP-06 D1).
	before, _ = json.Marshal(original.Deleted)
	after, _ = json.Marshal(current.Deleted)
	if string(before) != string(after) {
		return ErrConflict
	}
	// Nor does a checkpoint-deleted owner: its completed checkpoint delete
	// binding must be exactly the registered one (CKP-102 CD1).
	before, _ = json.Marshal(original.CheckpointDeleted)
	after, _ = json.Marshal(current.CheckpointDeleted)
	if string(before) != string(after) {
		return ErrConflict
	}
	// Node-held snapshots make no progress either: registration only
	// preserves them (CKP-06 S1).
	before, _ = json.Marshal(original.Snapshots)
	after, _ = json.Marshal(current.Snapshots)
	if string(before) != string(after) {
		return ErrConflict
	}
	for i, before := range original.Reservations {
		after := current.Reservations[i]
		if before == after {
			continue
		}
		if before.ComputeReleased || !after.ComputeReleased {
			return ErrConflict
		}
		after.ComputeReleased = false
		if before != after {
			return ErrConflict
		}
		var commandRaw, fenceRaw, resultRaw, receiptRaw []byte
		e := tx.QueryRowContext(ctx, `SELECT t.command,t.fence,t.result,r.reboot_compute_release_receipt FROM machine_reboot_retirements t JOIN machine_reservations r ON r.machine_id=t.machine_id WHERE t.machine_id=$1 AND t.registration_id=$2 AND t.completed_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND r.released_at IS NULL AND r.disk_released_at IS NULL`, before.MachineID, in.Registration.RegistrationID).Scan(&commandRaw, &fenceRaw, &resultRaw, &receiptRaw)
		if e != nil {
			if e == sql.ErrNoRows {
				return ErrConflict
			}
			return e
		}
		var command hostruntime.RebootRetirementCommand
		var fence RebootFence
		var result, receipt hostruntime.RebootRetirementResult
		if json.Unmarshal(commandRaw, &command) != nil || json.Unmarshal(fenceRaw, &fence) != nil || json.Unmarshal(resultRaw, &result) != nil || json.Unmarshal(receiptRaw, &receipt) != nil {
			return ErrConflict
		}
		if command.RegistrationSHA256 != in.Registration.SHA256() || command.MachineID != before.MachineID || command.ProjectID != before.ProjectID || command.FenceSHA256 != rebootFenceHash(fence) || fence.Reservation != before || !result.ValidFor(command, in.Graph) || !receipt.ValidFor(command, in.Graph) {
			return ErrConflict
		}
		resultCanonical, _ := json.Marshal(result)
		receiptCanonical, _ := json.Marshal(receipt)
		if string(resultCanonical) != string(receiptCanonical) {
			return ErrConflict
		}
	}
	return nil
}
