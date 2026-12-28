package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/audit"
)

// Start creates a new same-node incarnation; it never reopens an old command.
func (s *Store) Start(ctx context.Context, actor, project, machine, key string) (_ Machine, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty Machine
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-start:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var priorOp string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.start' AND idempotency_key=$2`, project, key).Scan(&priorOp, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return empty, false, ErrConflict
		}
		var result []byte
		if e = tx.QueryRowContext(ctx, `SELECT admission_result FROM machine_incarnations WHERE operation_id=$1 AND machine_id=$2`, priorOp, machine).Scan(&result); e != nil {
			return empty, false, e
		}
		if json.Unmarshal(result, &empty) != nil {
			return empty, false, ErrConflict
		}
		return confirmedAdmission(empty, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	// Admission lock order is project quota, node, capacity, then machine. Stop
	// completion only decreases usage and never waits for these admission locks.
	var q Quota
	if e = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&q.Machines, &q.VCPUs, &q.MemoryMiB, &q.DiskMiB, &q.Pool); e != nil {
		return empty, false, e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	var cap Capacity
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if e != nil {
		return empty, false, e
	}
	if e = snapshotCaptureAbsent(ctx, tx, m.ID); e != nil {
		return empty, false, e
	}
	if m.DesiredState != "stopped" || m.ObservedState != "stopped" || m.Generation >= 1024 || cap.Maintenance {
		return empty, false, ErrConflict
	}
	var checkpointsHeld bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL)`, m.ID).Scan(&checkpointsHeld); e != nil {
		return empty, false, e
	}
	if checkpointsHeld {
		return empty, false, ErrConflict
	}
	old, e := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if e != nil {
		return empty, false, e
	}
	if m.NodeID != node || old.MachineID != m.ID || old.AssignmentID != m.AssignmentID || old.Generation != m.Generation || old.Epoch != m.AssignmentEpoch || old.NodeGeneration != m.NodeGenerationSHA256 {
		return empty, false, ErrConflict
	}
	// Reactivate precisely the reservation charged for this stopped command.
	// A different shape cannot be repaired by checking available capacity.
	var held string
	e = tx.QueryRowContext(ctx, `SELECT r.machine_id FROM machine_reservations r
 JOIN machine_stops s ON s.machine_id=r.machine_id AND s.node_id=r.node_id
 WHERE r.machine_id=$1 AND r.node_id=$2 AND r.project_id=$3
 AND s.create_operation_id=$4 AND s.command_sha256=$5 AND s.completed_at IS NOT NULL
 AND r.released_at IS NULL AND r.compute_released_at IS NOT NULL AND r.disk_released_at IS NULL
 AND r.vcpus=$6 AND r.memory_mib=$7 AND r.disk_mib=$8
 FOR UPDATE OF r,s`, m.ID, node, project, old.OperationID, old.SHA256(), old.ReservedVCPUs, old.ReservedMemoryMiB, old.ReservedDiskMiB).Scan(&held)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	spec := old.Template
	if q.Pool != spec.Pool {
		return empty, false, ErrNoCapacity
	}
	var generation string
	e = tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_artifact_policies p ON p.id=$2 WHERE n.id=$1 AND n.pool=$3 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND p.revoked_at IS NULL AND p.manifest=$4::jsonb AND q.receipt->'host_generation'->'artifacts'=p.manifest FOR SHARE OF p`, node, spec.ArtifactPolicyID, spec.Pool, string(old.Artifacts)).Scan(&generation)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrNoCapacity
	}
	if e != nil {
		return empty, false, e
	}
	if e = authorizeRestartGeneration(ctx, tx, old, generation); e != nil {
		return empty, false, e
	}
	if e = qualifiedRuntimeProfile(ctx, tx, node, spec); e != nil {
		return empty, false, e
	}
	if e = qualifiedNetwork(ctx, tx, node, spec.NetworkMode); e != nil {
		return empty, false, e
	}
	pu, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	nu, e := usage(ctx, tx, "node_id", node)
	if e != nil {
		return empty, false, e
	}
	if old.ReservedVCPUs > q.VCPUs-pu.VCPUs || old.ReservedMemoryMiB > q.MemoryMiB-pu.MemoryMiB {
		return empty, false, ErrQuotaExceeded
	}
	if old.ReservedVCPUs > cap.VCPUs-nu.VCPUs || old.ReservedMemoryMiB > cap.MemoryMiB-nu.MemoryMiB {
		return empty, false, ErrNoCapacity
	}
	operation, e := id()
	if e != nil {
		return empty, false, e
	}
	assignment, e := id()
	if e != nil {
		return empty, false, e
	}
	origin, e := coldOriginForCommand(ctx, tx, old)
	if e != nil {
		return empty, false, e
	}
	command := old
	command.ColdOrigin = origin
	command.CheckpointColdRecovery = nil
	command.CheckpointResume = nil
	command.Version = 2
	command.Action = "machine.start"
	command.OperationID = operation
	command.AssignmentID = assignment
	command.Generation = m.Generation + 1
	command.NodeGeneration = generation
	command.PreviousOperationID = old.OperationID
	command.PreviousCommandSHA256 = old.SHA256()
	command.DiskOwnerOperationID = old.DiskOwnerOperationID
	if command.DiskOwnerOperationID == "" {
		command.DiskOwnerOperationID = old.OperationID
	}
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.start',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, operation, m.ID, node, assignment, command.Generation, generation, old.OperationID); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3,generation=$4,node_generation_sha256=$5,desired_state='running',desired_revision=desired_revision+1,observed_state='pending',observed_at=NULL,runtime_started_at=NULL,runtime_stopped_at=NULL WHERE id=$1`, m.ID, operation, assignment, command.Generation, generation); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1 AND released_at IS NULL`, m.ID); e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(command)
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, payload); e != nil {
		return empty, false, e
	}
	m, e = scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, m.ID))
	if e != nil {
		return empty, false, e
	}
	m, result, e := admissionResult(m)
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_incarnations SET admission_result=$2 WHERE operation_id=$1 AND admission_result IS NULL`, operation, result); e != nil {
		return empty, false, e
	}
	return confirmedAdmission(m, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "machine.start", audit.OutcomeAccepted).Target(project, m.ID).Operation(operation)))
}
