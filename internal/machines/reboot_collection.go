package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RebootStorageReleaseReceipt is recorded on every hold the collection
// releases. It names the typed operation and the exact helper receipt.
type RebootStorageReleaseReceipt struct {
	Version       int    `json:"version"`
	Kind          string `json:"kind"`
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	ResultSHA256  string `json:"result_sha256"`
}

func rebootCollectionResultSHA256(r hostruntime.RebootCollectionResult) string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(append([]byte("agents-cloud-reboot-collection-result-v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

// rebootCollectionHolds reads the machine's currently unreleased storage
// holds. Admission binds them into the command; completion requires the exact
// same set, so any drift refuses release and keeps every hold.
func rebootCollectionHolds(ctx context.Context, tx *sql.Tx, machine, project, node string, retired rebootRetirementRecord) (hostruntime.RebootCollectionReservations, error) {
	out := hostruntime.RebootCollectionReservations{Checkpoints: []hostruntime.RebootCollectionCheckpointHold{}, ResumeCopies: []hostruntime.RebootCollectionCopyHold{}}
	var computeReleased bool
	var receipt []byte
	if e := tx.QueryRowContext(ctx, `SELECT disk_mib,compute_released_at IS NOT NULL,reboot_compute_release_receipt FROM machine_reservations WHERE machine_id=$1 AND project_id=$2 AND node_id=$3 AND released_at IS NULL AND disk_released_at IS NULL FOR UPDATE`, machine, project, node).Scan(&out.MachineDiskMiB, &computeReleased, &receipt); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrConflict
		}
		return out, e
	}
	// Compute must have been released by exactly this retirement receipt, or
	// (suspended machine) before the fence, as the immutable fence recorded.
	if !computeReleased {
		return out, ErrConflict
	}
	if len(receipt) == 0 {
		if !retired.fence.Reservation.ComputeReleased {
			return out, ErrConflict
		}
	} else {
		var released hostruntime.RebootRetirementResult
		if retired.fence.Reservation.ComputeReleased || json.Unmarshal(receipt, &released) != nil || hostruntime.RebootRetirementResultSHA256(released) != hostruntime.RebootRetirementResultSHA256(retired.result) {
			return out, ErrConflict
		}
	}
	if out.MachineDiskMiB != retired.fence.Reservation.DiskMiB {
		return out, ErrConflict
	}
	// Never filter a foreign-scoped row out of the set: it would stay held
	// forever unnoticed. Any scope mismatch refuses instead.
	rows, e := tx.QueryContext(ctx, `SELECT r.checkpoint_id,r.disk_mib,r.project_id=$2 AND r.node_id=$3 FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL ORDER BY r.checkpoint_id FOR UPDATE OF r`, machine, project, node)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var h hostruntime.RebootCollectionCheckpointHold
		var scoped bool
		if e = rows.Scan(&h.CheckpointID, &h.DiskMiB, &scoped); e != nil {
			rows.Close()
			return out, e
		}
		if !scoped {
			rows.Close()
			return out, ErrConflict
		}
		out.Checkpoints = append(out.Checkpoints, h)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return out, e
	}
	// A copy is excluded below as released only by its exact typed disposal.
	if e = rebootCollectionDisposedCopiesBound(ctx, tx, machine); e != nil {
		return out, e
	}
	rows, e = tx.QueryContext(ctx, `SELECT a.operation_id,a.checkpoint_id,a.additional_disk_mib,a.project_id=$2 AND a.node_id=$3 FROM checkpoint_resume_attempts a WHERE a.machine_id=$1 AND a.additional_disk_mib>0 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id) AND NOT EXISTS(SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id) ORDER BY a.operation_id FOR UPDATE OF a`, machine, project, node)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var h hostruntime.RebootCollectionCopyHold
		var scoped bool
		if e = rows.Scan(&h.ResumeOperationID, &h.CheckpointID, &h.DiskMiB, &scoped); e != nil {
			rows.Close()
			return out, e
		}
		if !scoped {
			rows.Close()
			return out, ErrConflict
		}
		out.ResumeCopies = append(out.ResumeCopies, h)
	}
	e = rows.Err()
	rows.Close()
	return out, e
}

// rebootCollectionPreconditions requires the exact fenced, retired, idle and
// unreferenced state. Snapshots, publications, unreleased snapshot or
// publication restore references, cold recoveries and any unfinished
// authority protect the storage: refuse.
func rebootCollectionPreconditions(ctx context.Context, tx *sql.Tx, machine, project, node, exclude string) error {
	var desired, observed, owner string
	if e := tx.QueryRowContext(ctx, `SELECT desired_state,observed_state,node_id FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project).Scan(&desired, &observed, &owner); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return e
	}
	if desired != "reboot_fenced" || observed != "reboot_retired" || owner != node {
		return ErrConflict
	}
	busy, e := rebootCollectionBusy(ctx, tx, project, machine, exclude)
	if e != nil {
		return e
	}
	if busy {
		return ErrConflict
	}
	var referenced bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM disk_snapshots WHERE source_machine_id=$1 AND state<>'deleted')
 OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1)
 OR EXISTS(SELECT 1 FROM snapshot_restore_references WHERE machine_id=$1 AND released_at IS NULL)
 OR EXISTS(SELECT 1 FROM publication_restore_references WHERE machine_id=$1 AND released_at IS NULL)`, machine).Scan(&referenced); e != nil {
		return e
	}
	if referenced {
		return ErrConflict
	}
	return nil
}

// rebootCollectionBusy is a superset of rebootRetirementBusy (apart from this
// collection's own running operation, exclude): any unfinished authority over
// the machine or its storage keeps every hold.
func rebootCollectionBusy(ctx context.Context, tx *sql.Tx, project, machine, exclude string) (bool, error) {
	return rebootCollectionBusyExcept(ctx, tx, project, machine, exclude, exclude)
}

// A helper needs the full registered graph before writing its first intent.
// Removing even one owner would strand another command for that graph.
// Match the helper's workspace key across registrations under the node lock.
func rebootCollectionRootBusy(ctx context.Context, tx *sql.Tx, node, workspace string) (bool, error) {
	var busy bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM machine_reboot_collections c
 JOIN node_recovery_registrations r ON r.id=c.registration_id
 WHERE c.node_id=$1 AND c.result IS NULL
 AND COALESCE(r.registration #>> '{root,components,-1,path}', $2)=$2
 )`, node, workspace).Scan(&busy)
	return busy, err
}

// rebootCollectionBusyExcept is rebootCollectionBusy that also ignores one
// further operation. A cleaned owner's failed launched resume operation is
// never finalized by the ordinary cleanup path (it stays pending), although
// the accepted cleanup proves it terminal: only that exact operation, bound by
// the accepted cleanup, may be ignored.
func rebootCollectionBusyExcept(ctx context.Context, tx *sql.Tx, project, machine, exclude, terminal string) (bool, error) {
	var busy bool
	// A disposed R4 suspend whose hold the machine's delete released is
	// terminal and holds nothing (CKP-118); while held it stays busy.
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.machine_id=$1 AND c.state NOT IN('running','suspended','retired','suspend_aborted') AND NOT (c.state='suspend_disposed' AND EXISTS(SELECT 1 FROM machine_checkpoint_reservations h WHERE h.checkpoint_id=c.id AND h.released_at IS NOT NULL)))
 OR EXISTS(SELECT 1 FROM operations WHERE project_id=$2 AND status IN('pending','running') AND desired_state->>'machine_id'=$1 AND id<>$3 AND id<>$4)
 OR EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=$1 AND superseded_at IS NULL AND result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_resume_retirements x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL AND x.refusal IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_recoveries x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND completed_at IS NULL)
 OR EXISTS(SELECT 1 FROM machine_deletions WHERE machine_id=$1 AND completed_at IS NULL)
 OR EXISTS(SELECT 1 FROM exec_helper_retirements WHERE machine_id=$1 AND NOT acknowledged)
 OR EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))
 OR EXISTS(SELECT 1 FROM snapshot_publication_tombstones t JOIN snapshot_publications p ON p.id=t.publication_id JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE d.source_machine_id=$1 AND t.revoked_at IS NULL AND t.collection_started_at IS NOT NULL AND t.collected_at IS NULL)`, machine, project, exclude, terminal).Scan(&busy)
	return busy, e
}

type rebootRetirementRecord struct {
	fence    RebootFence
	command  hostruntime.RebootRetirementCommand
	result   hostruntime.RebootRetirementResult
	graph    hostruntime.RecoveryGraph
	original RebootOwnershipClosure
}

func loadCompletedRebootRetirement(ctx context.Context, tx *sql.Tx, machine, project string) (rebootRetirementRecord, error) {
	var out rebootRetirementRecord
	var commandRaw, fenceRaw, resultRaw []byte
	var registration string
	if e := tx.QueryRowContext(ctx, `SELECT command,fence,result,registration_id FROM machine_reboot_retirements WHERE machine_id=$1 AND project_id=$2 AND superseded_at IS NULL AND completed_at IS NOT NULL FOR SHARE`, machine, project).Scan(&commandRaw, &fenceRaw, &resultRaw, &registration); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrConflict
		}
		return out, e
	}
	in, original, e := loadRebootRegistration(ctx, tx, registration)
	if e != nil {
		return out, e
	}
	if json.Unmarshal(commandRaw, &out.command) != nil || json.Unmarshal(fenceRaw, &out.fence) != nil || json.Unmarshal(resultRaw, &out.result) != nil || !out.result.ValidFor(out.command, in.Graph) || out.command.FenceSHA256 != rebootFenceHash(out.fence) || out.command.MachineID != machine || out.command.ProjectID != project || out.fence.Reservation.MachineID != machine || out.fence.Reservation.ProjectID != project {
		return out, ErrConflict
	}
	out.graph = in.Graph
	out.original = original
	return out, nil
}

// AdmitRebootCollection creates immutable project-scoped collection authority
// for an already reboot-retired machine. It requires a fresh node-confirmed
// registration of the same root and old boot whose selected owner subgraph is
// byte-identical to the retired one. It releases nothing.
func (s *Store) AdmitRebootCollection(ctx context.Context, actor, project, machine, registrationID, key string, acknowledged bool) (hostruntime.RebootCollectionCommand, error) {
	var empty hostruntime.RebootCollectionCommand
	if !acknowledged || !text(key, 256) || !commandID.MatchString(machine) || !commandID.MatchString(registrationID) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	if e = bodyRecordOwned(ctx, tx, ownedRebootCollectionRegistration, registrationID, machine, project); e != nil {
		return empty, e
	}
	in, original, e := loadRebootRegistration(ctx, tx, registrationID)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	r, g := in.Registration, in.Graph
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, r.NodeID).Scan(&node); e != nil {
		return empty, e
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT command FROM machine_reboot_collections WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&raw)
	if e == nil {
		var c hostruntime.RebootCollectionCommand
		if json.Unmarshal(raw, &c) != nil || c.MachineID != machine || c.Registration.RegistrationID != registrationID || !c.ValidFor(g) {
			return empty, ErrConflict
		}
		if e = tx.Commit(); e != nil {
			return empty, e
		}
		return c, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}
	var confirmed bool
	if e = tx.QueryRowContext(ctx, `SELECT node_confirmed_at>clock_timestamp()-interval '30 seconds' FROM node_recovery_registrations WHERE id=$1 AND node_confirmed_at IS NOT NULL`, registrationID).Scan(&confirmed); e != nil || !confirmed || !time.Now().UTC().Before(r.ExpiresAt) {
		return empty, ErrConflict
	}
	if busy, err := rebootCollectionRootBusy(ctx, tx, node, g.FleetProfile.Workspace); err != nil {
		return empty, err
	} else if busy {
		return empty, ErrConflict
	}
	for _, cleaned := range original.Cleaned {
		if cleaned.MachineID == machine && cleaned.ProjectID == project {
			// A cleaned owner was never retired: its authority is the
			// accepted ordinary cleanup, rechecked from the control plane.
			return s.admitRebootCleanedCollection(ctx, tx, actor, project, machine, registrationID, key, in, original)
		}
	}
	for _, deleted := range original.Deleted {
		if deleted.MachineID == machine && deleted.ProjectID == project {
			// A deleted owner was never retired: its authority is the
			// completed deletion, rechecked from the control plane.
			return s.admitRebootDeletedCollection(ctx, tx, actor, project, machine, registrationID, key, in, original)
		}
	}
	for _, deleted := range original.CheckpointDeleted {
		if deleted.MachineID == machine && deleted.ProjectID == project {
			// Nor was a checkpoint-deleted owner: its authority is the
			// completed checkpoint delete (CKP-102 CD2).
			return s.admitRebootCheckpointDeletedCollection(ctx, tx, actor, project, machine, registrationID, key, in, original)
		}
	}
	retired, e := loadCompletedRebootRetirement(ctx, tx, machine, project)
	if e != nil {
		return empty, e
	}
	rr := retired.command.Registration
	if rr.NodeID != r.NodeID || rr.RootDescriptorSHA256 != r.RootDescriptorSHA256 || rr.OldGenerationSHA256 != r.OldGenerationSHA256 {
		return empty, ErrConflict
	}
	// The fresh registration must still own the exact same closure: the
	// original CP rows, and only receipt-proven compute progress since.
	closure, e := validateRebootOwnership(ctx, tx, r, g)
	if e != nil {
		return empty, e
	}
	if e = validateRebootClosureProgress(ctx, tx, in, original, closure); e != nil {
		return empty, e
	}
	subgraph := hostruntime.RebootCollectionOwnerSubgraphSHA256(g, project, machine)
	if subgraph == "" || subgraph != hostruntime.RebootCollectionOwnerSubgraphSHA256(retired.graph, project, machine) {
		return empty, ErrConflict
	}
	if e = rebootCollectionPreconditions(ctx, tx, machine, project, r.NodeID, ""); e != nil {
		return empty, e
	}
	var prior bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_collections WHERE machine_id=$1)`, machine).Scan(&prior); e != nil || prior {
		return empty, ErrConflict
	}
	holds, e := rebootCollectionHolds(ctx, tx, machine, project, r.NodeID, retired)
	if e != nil {
		return empty, e
	}
	op, e := id()
	if e != nil {
		return empty, e
	}
	c := hostruntime.RebootCollectionCommand{Version: 1, OperationID: op, ProjectID: project, MachineID: machine, RetirementOperationID: retired.command.OperationID, RetirementCommandSHA256: hostruntime.RebootRetirementCommandSHA256(retired.command), RetirementResultSHA256: hostruntime.RebootRetirementResultSHA256(retired.result), SelectedOwnerIDs: retired.command.SelectedOwnerIDs, SelectedOperationIDs: retired.command.SelectedOperationIDs, OwnerSubgraphSHA256: subgraph, Registration: r, RegistrationSHA256: r.SHA256(), Reservations: holds, IssuedAt: time.Now().UTC(), StorageLossAcknowledged: true}
	if !c.ValidFor(g) || !c.MatchesRetirement(retired.command, retired.result) {
		return empty, ErrConflict
	}
	cr, _ := json.Marshal(c)
	desired, _ := json.Marshal(map[string]string{"machine_id": machine, "kind": "reboot_storage_collection", "retirement_operation_id": retired.command.OperationID})
	request := sha256.Sum256(cr)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,'machine.reboot.collect',$3,$4,$5,'running')`, op, project, key, request[:], string(desired)); e != nil {
		return empty, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collections(operation_id,retirement_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, op, retired.command.OperationID, registrationID, r.NodeID, machine, project, actor, key, c.SHA256For(g), string(cr)); e != nil {
		return empty, e
	}
	if e = audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "reboot.collect", "machine.reboot.collect", project, machine, op)); e != nil {
		return empty, e
	}
	return c, nil
}

type rebootCollectionRow struct {
	project, machine, node string
	command                hostruntime.RebootCollectionCommand
	graph                  hostruntime.RecoveryGraph
	result                 []byte
}

func loadRebootCollection(ctx context.Context, tx *sql.Tx, operation string) (rebootCollectionRow, error) {
	var out rebootCollectionRow
	var raw []byte
	var registration, hash string
	if e := tx.QueryRowContext(ctx, `SELECT project_id,machine_id,node_id,registration_id,command,command_sha256,result FROM machine_reboot_collections WHERE operation_id=$1 FOR UPDATE`, operation).Scan(&out.project, &out.machine, &out.node, &registration, &raw, &hash, &out.result); e != nil {
		return out, e
	}
	in, _, e := loadRebootRegistration(ctx, tx, registration)
	if e != nil {
		return out, e
	}
	out.graph = in.Graph
	if json.Unmarshal(raw, &out.command) != nil || out.command.OperationID != operation || out.command.SHA256For(out.graph) != hash || out.command.MachineID != out.machine || out.command.ProjectID != out.project {
		return out, ErrConflict
	}
	return out, nil
}

// AdmitRebootCollectionRepair is node-administrator recovery authority. It
// appends the next explicit generation only; replaying the same generation
// returns it, and no generation is created after completion.
func (s *Store) AdmitRebootCollectionRepair(ctx context.Context, actor, operation string, generation int) (hostruntime.RebootCollectionRepair, error) {
	var empty hostruntime.RebootCollectionRepair
	if !commandID.MatchString(operation) || generation < 1 || generation > hostruntime.MaxRebootCollectionRepairs {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, e
	}
	row, e := loadRebootCollection(ctx, tx, operation)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrInvalid
	}
	if e != nil {
		return empty, e
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT repair FROM machine_reboot_collection_repairs WHERE operation_id=$1 AND generation=$2`, operation, generation).Scan(&raw)
	if e == nil {
		var prior hostruntime.RebootCollectionRepair
		if json.Unmarshal(raw, &prior) != nil || !prior.ValidFor(row.command, row.graph) {
			return empty, ErrConflict
		}
		if e = tx.Commit(); e != nil {
			return empty, e
		}
		return prior, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}
	if len(row.result) > 0 {
		return empty, ErrConflict
	}
	var latest int
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(max(generation),0) FROM machine_reboot_collection_repairs WHERE operation_id=$1`, operation).Scan(&latest); e != nil {
		return empty, e
	}
	if generation != latest+1 {
		return empty, ErrConflict
	}
	now := time.Now().UTC()
	repair := hostruntime.RebootCollectionRepair{Version: 1, OperationID: operation, CommandSHA256: row.command.SHA256For(row.graph), Generation: generation, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	if !repair.ValidFor(row.command, row.graph) {
		return empty, ErrConflict
	}
	rr, _ := json.Marshal(repair)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collection_repairs(operation_id,generation,issuer_id,repair_sha256,repair) VALUES($1,$2,$3,$4,$5)`, operation, generation, actor, repair.SHA256(), string(rr)); e != nil {
		return empty, e
	}
	// SEC-07 (audit design §2.2, reboot.*): the administrator who opened the
	// repair window, linked to the collection operation; a replay of the same
	// generation returns above and records nothing.
	if e = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "reboot.collect.repair", audit.OutcomeAccepted).Target(row.project, row.machine).Operation(operation).With("generation", generation, "repair_sha256", repair.SHA256())); e != nil {
		return empty, e
	}
	return repair, nil
}

// AuthorizeRebootCollection signs a short helper grant for the original node
// only, bound to the node's current generation. The original window uses the
// registration's exact current generation; a repair window may follow a later
// reboot of the same machine identity.
func (s *Store) AuthorizeRebootCollection(ctx context.Context, leaf *x509.Certificate, operation string, current hostruntime.GenerationObservation) (hostruntime.RebootCollectionExecution, error) {
	var out hostruntime.RebootCollectionExecution
	if !commandID.MatchString(operation) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machine_reboot_collections WHERE operation_id=$1`, operation).Scan(&node); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrUnauthorized
		}
		return out, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return out, e
	}
	row, e := loadRebootCollection(ctx, tx, operation)
	if e != nil {
		return out, e
	}
	if len(row.result) > 0 {
		return out, ErrConflict
	}
	if s.signer == nil {
		return out, ErrNoCapacity
	}
	c, g := row.command, row.graph
	if !c.CurrentGenerationAllowed(current) {
		return out, ErrConflict
	}
	if e = rebootCollectionPreconditionsForGrant(ctx, tx, operation, c, g); e != nil {
		return out, e
	}
	now := time.Now().UTC()
	out.Command, out.Graph = c, g
	out.Authority = hostruntime.RebootCollectionAuthority{Version: 1, OperationID: operation, CommandSHA256: c.SHA256For(g)}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT repair FROM machine_reboot_collection_repairs WHERE operation_id=$1 ORDER BY generation DESC LIMIT 1`, operation).Scan(&raw)
	var window time.Time
	if errors.Is(e, sql.ErrNoRows) {
		if current.SHA256 != c.Registration.CurrentGenerationSHA256 {
			return hostruntime.RebootCollectionExecution{}, ErrConflict
		}
		window = c.Registration.ExpiresAt
	} else if e != nil {
		return hostruntime.RebootCollectionExecution{}, e
	} else {
		var repair hostruntime.RebootCollectionRepair
		if json.Unmarshal(raw, &repair) != nil || !repair.ValidFor(c, g) {
			return hostruntime.RebootCollectionExecution{}, ErrConflict
		}
		out.Repair = &repair
		out.Authority.Generation = repair.Generation
		out.Authority.RepairSHA256 = repair.SHA256()
		window = repair.ExpiresAt
	}
	if !now.Before(window) {
		return hostruntime.RebootCollectionExecution{}, ErrConflict
	}
	expires := now.Add(executiongrant.RebootCollectionMaxLifetime)
	if window.Before(expires) {
		expires = window
	}
	if !out.Valid() {
		return hostruntime.RebootCollectionExecution{}, ErrConflict
	}
	var sequence int
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(max(sequence),0)+1 FROM machine_reboot_collection_grants WHERE operation_id=$1`, operation).Scan(&sequence); e != nil {
		return hostruntime.RebootCollectionExecution{}, e
	}
	if sequence > 1024 {
		return hostruntime.RebootCollectionExecution{}, ErrConflict
	}
	out.Grant, e = s.signer.SignCheckpoint(executiongrant.RebootCollectionScope, out.Authority.SHA256(), node, current.SHA256, operation, now, expires)
	if e != nil {
		return hostruntime.RebootCollectionExecution{}, e
	}
	grant, _ := json.Marshal(out.Grant)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collection_grants(operation_id,sequence,generation,authority_sha256,current_generation_sha256,grant_body) VALUES($1,$2,$3,$4,$5,$6)`, operation, sequence, out.Authority.Generation, out.Authority.SHA256(), current.SHA256, string(grant)); e != nil {
		return hostruntime.RebootCollectionExecution{}, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.RebootCollectionExecution{}, e
	}
	return out, nil
}

// rebootCollectionPreconditionsForGrant rechecks, before every grant and at
// completion, that the machine is still fenced, retired, idle and unreferenced
// (apart from this collection's own running operation) and that its holds are
// exactly those bound at admission.
func rebootCollectionPreconditionsForGrant(ctx context.Context, tx *sql.Tx, operation string, c hostruntime.RebootCollectionCommand, g hostruntime.RecoveryGraph) error {
	var status string
	if e := tx.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1 AND project_id=$2 FOR UPDATE`, operation, c.ProjectID).Scan(&status); e != nil || status != "running" {
		return ErrConflict
	}
	if c.Version == 2 {
		// Branch on the variant, never on the version alone (CKP-06 D1).
		switch {
		case c.CleanedOwner != nil && c.DeletedOwner == nil && c.CheckpointDeletedOwner == nil:
			return rebootCleanedCollectionPreconditions(ctx, tx, c.MachineID, c.ProjectID, c.Registration.NodeID, *c.CleanedOwner, operation)
		case c.DeletedOwner != nil && c.CleanedOwner == nil && c.CheckpointDeletedOwner == nil:
			return rebootDeletedCollectionPreconditions(ctx, tx, c.MachineID, c.ProjectID, c.Registration.NodeID, c.Registration.OldGenerationSHA256, *c.DeletedOwner, operation)
		case c.CheckpointDeletedOwner != nil && c.CleanedOwner == nil && c.DeletedOwner == nil:
			b := *c.CheckpointDeletedOwner
			return rebootCheckpointDeletedCollectionPreconditions(ctx, tx, c.MachineID, c.ProjectID, c.Registration.NodeID, c.Registration.OldGenerationSHA256, b, rebootCheckpointDeletedProfile(g, b.OwnerOperationID), operation)
		}
		return ErrConflict
	}
	if e := rebootCollectionPreconditions(ctx, tx, c.MachineID, c.ProjectID, c.Registration.NodeID, operation); e != nil {
		return e
	}
	retired, e := loadCompletedRebootRetirement(ctx, tx, c.MachineID, c.ProjectID)
	if e != nil {
		return e
	}
	if !c.MatchesRetirement(retired.command, retired.result) {
		return ErrConflict
	}
	holds, e := rebootCollectionHolds(ctx, tx, c.MachineID, c.ProjectID, c.Registration.NodeID, retired)
	if e != nil {
		return e
	}
	bound, _ := json.Marshal(c.Reservations)
	observed, _ := json.Marshal(holds)
	if !bytes.Equal(bound, observed) {
		return ErrConflict
	}
	return nil
}

// CompleteRebootCollection accepts only the authenticated helper's exact
// deletion receipt and, in the same transaction, releases the machine disk and
// logical hold, every bound checkpoint hold and every bound resume copy exactly
// once. Replay of the identical receipt is a no-op; any other receipt refuses.
func (s *Store) CompleteRebootCollection(ctx context.Context, leaf *x509.Certificate, operation string, result hostruntime.RebootCollectionResult) error {
	if !commandID.MatchString(operation) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var node, project string
	if e = tx.QueryRowContext(ctx, `SELECT node_id,project_id FROM machine_reboot_collections WHERE operation_id=$1`, operation).Scan(&node, &project); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return e
	}
	var locked string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&locked); e != nil {
		return e
	}
	row, e := loadRebootCollection(ctx, tx, operation)
	if e != nil {
		return e
	}
	c, g := row.command, row.graph
	if !result.ValidFor(c, g) {
		return ErrConflict
	}
	raw, _ := json.Marshal(result)
	if len(row.result) > 0 {
		var prior hostruntime.RebootCollectionResult
		if json.Unmarshal(row.result, &prior) != nil {
			return ErrConflict
		}
		canonical, _ := json.Marshal(prior)
		if !bytes.Equal(canonical, raw) {
			return ErrConflict
		}
		return tx.Commit()
	}
	if e = rebootCollectionPreconditionsForGrant(ctx, tx, operation, c, g); e != nil {
		return e
	}
	// The helper signs nothing; its receipt names the generation it ran on.
	// Release only for a generation this CP actually granted collection to.
	var granted bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_collection_grants WHERE operation_id=$1 AND current_generation_sha256=$2)`, operation, result.CurrentGenerationSHA256()).Scan(&granted); e != nil {
		return e
	}
	if !granted {
		return ErrConflict
	}
	resultHash := rebootCollectionResultSHA256(result)
	if c.Version == 2 {
		// A cleaned or deleted owner's holds were all released by its
		// accepted cleanup or completed deletion: record the collection
		// receipt and release nothing. Branch on the variant: the
		// preconditions above refused any other version 2 command.
		kind, authority, guard := "reboot_cleaned_owner_collection", "", "cleanup_operation_id"
		switch {
		case c.CleanedOwner != nil && c.DeletedOwner == nil && c.CheckpointDeletedOwner == nil:
			authority = c.CleanedOwner.CleanupOperationID
		case c.DeletedOwner != nil && c.CleanedOwner == nil && c.CheckpointDeletedOwner == nil:
			kind, authority, guard = "reboot_deleted_owner_collection", c.DeletedOwner.DeleteOperationID, "deletion_operation_id"
		case c.CheckpointDeletedOwner != nil && c.CleanedOwner == nil && c.DeletedOwner == nil:
			kind, authority, guard = "reboot_checkpoint_deleted_owner_collection", c.CheckpointDeletedOwner.CleanupOperationID, "checkpoint_cleanup_operation_id"
		default:
			return ErrConflict
		}
		receipt, _ := json.Marshal(RebootStorageReleaseReceipt{Version: 1, Kind: kind, OperationID: operation, CommandSHA256: c.SHA256For(g), ResultSHA256: resultHash})
		for _, statement := range []struct {
			query string
			args  []any
		}{
			{`UPDATE machine_reboot_collections SET result=$2,result_sha256=$3,completed_at=clock_timestamp() WHERE operation_id=$1 AND result IS NULL AND ` + guard + `=$4`, []any{operation, string(raw), resultHash, authority}},
			{`UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 AND status='running'`, []any{operation, string(receipt)}},
		} {
			update, e := tx.ExecContext(ctx, statement.query, statement.args...)
			if e != nil {
				return e
			}
			if count, e := update.RowsAffected(); e != nil || count != 1 {
				return ErrConflict
			}
		}
		return tx.Commit()
	}
	receipt, _ := json.Marshal(RebootStorageReleaseReceipt{Version: 1, Kind: "reboot_storage_collection", OperationID: operation, CommandSHA256: c.SHA256For(g), ResultSHA256: resultHash})
	once := func(query string, args ...any) error {
		update, e := tx.ExecContext(ctx, query, args...)
		if e != nil {
			return e
		}
		if count, e := update.RowsAffected(); e != nil || count != 1 {
			return ErrConflict
		}
		return nil
	}
	if e = once(`UPDATE machine_reservations SET disk_released_at=clock_timestamp(),released_at=clock_timestamp(),reboot_storage_release_receipt=$2 WHERE machine_id=$1 AND released_at IS NULL AND disk_released_at IS NULL AND compute_released_at IS NOT NULL AND reboot_storage_release_receipt IS NULL AND disk_mib=$3`, c.MachineID, string(receipt), c.Reservations.MachineDiskMiB); e != nil {
		return e
	}
	for _, h := range c.Reservations.Checkpoints {
		if e = once(`UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL AND disk_mib=$3`, h.CheckpointID, string(receipt), h.DiskMiB); e != nil {
			return e
		}
	}
	for _, h := range c.Reservations.ResumeCopies {
		if e = once(`INSERT INTO machine_reboot_collection_copy_releases(resume_operation_id,checkpoint_id,collection_operation_id,copy_disk_mib,receipt) VALUES($1,$2,$3,$4,$5)`, h.ResumeOperationID, h.CheckpointID, operation, h.DiskMiB, string(receipt)); e != nil {
			return e
		}
	}
	if e = once(`UPDATE machine_reboot_collections SET result=$2,result_sha256=$3,completed_at=clock_timestamp() WHERE operation_id=$1 AND result IS NULL`, operation, string(raw), resultHash); e != nil {
		return e
	}
	if e = once(`UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 AND status='running'`, operation, string(receipt)); e != nil {
		return e
	}
	return tx.Commit()
}

// RebootCollectionReceipt returns committed evidence to the original node.
// It never signs a grant or changes accounting.
func (s *Store) RebootCollectionReceipt(ctx context.Context, leaf *x509.Certificate, operation string) (hostruntime.RebootCollectionResult, error) {
	var out hostruntime.RebootCollectionResult
	if !commandID.MatchString(operation) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machine_reboot_collections WHERE operation_id=$1`, operation).Scan(&node); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrUnauthorized
		}
		return out, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return out, e
	}
	row, e := loadRebootCollection(ctx, tx, operation)
	if e != nil {
		return out, e
	}
	if len(row.result) == 0 || json.Unmarshal(row.result, &out) != nil || !out.ValidFor(row.command, row.graph) {
		return hostruntime.RebootCollectionResult{}, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.RebootCollectionResult{}, e
	}
	return out, nil
}
