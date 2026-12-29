package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type StopRequest = Deletion
type StopAuthorization struct {
	Grant           executiongrant.Grant `json:"grant"`
	StopOperationID string               `json:"stop_operation_id"`
}
type StopCompletion struct {
	ComputeReleased   bool      `json:"compute_released,omitempty"`
	MachineID         string    `json:"machine_id"`
	OperationID       string    `json:"operation_id"`
	CreateOperationID string    `json:"create_operation_id"`
	NodeID            string    `json:"node_id"`
	CommandSHA256     string    `json:"command_sha256"`
	ObservedState     string    `json:"observed_state"`
	ReservationsHeld  bool      `json:"reservations_held"`
	CompletedAt       time.Time `json:"completed_at"`
}
type StopResult struct {
	StopOperationID string                       `json:"stop_operation_id"`
	CommandSHA256   string                       `json:"command_sha256"`
	Status          hostruntime.PersistentStatus `json:"status"`
}

const stopColumns = deletionColumns

func scanStop(row scanner) (StopRequest, error) { return scanDeletion(row) }
func stopRequestBytes(machine string) []byte {
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	return raw
}

func (s *Store) Stop(ctx context.Context, actor, project, machine, key string) (result StopRequest, replay bool, admissionErr error) {
	var empty StopRequest
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer func() { admissionErr = rollbackAdmission(tx, admissionErr) }()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw := stopRequestBytes(machine)
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-stop:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var op string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.stop' AND idempotency_key=$2`, project, key).Scan(&op, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return empty, false, ErrConflict
		}
		d, e := scanStop(tx.QueryRowContext(ctx, `SELECT `+stopColumns+` FROM machine_stops WHERE operation_id=$1`, op))
		if e != nil {
			return empty, false, e
		}
		return confirmedAdmission(d, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	if e = checkpointCollectionPending(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if (m.ObservedState != "running" && m.ObservedState != "stopped") || m.DesiredState != "running" {
		return empty, false, ErrConflict
	}
	binding, e := loadRuntimeBinding(ctx, tx, m.NodeID, m.CurrentOperationID)
	if e != nil {
		return empty, false, e
	}
	if binding.startup != nil && !damageResumeAssigned(m, &binding.machine) {
		return empty, false, ErrConflict
	}
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL)`, machine).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held {
		return empty, false, ErrConflict
	}
	op, e = id()
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.stop',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	d, e := scanStop(tx.QueryRowContext(ctx, `INSERT INTO machine_stops(machine_id,operation_id,create_operation_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) RETURNING `+stopColumns, machine, op, m.CurrentOperationID, m.NodeID, binding.digest))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='stopped',desired_revision=desired_revision+1 WHERE id=$1`, machine); e != nil {
		return empty, false, e
	}
	// Stopping ends the guest: its long-running jobs end with it.
	if e = endExecJobs(ctx, tx, machine, guestexecjob.ErrorMachineStopped); e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(d)
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, payload); e != nil {
		return empty, false, e
	}
	return confirmedAdmission(d, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "machine.stop", audit.OutcomeAccepted).Target(project, machine).Operation(op)))
}
func (s *Store) AuthorizeStop(ctx context.Context, leaf *x509.Certificate, operation, hash string) (StopAuthorization, error) {
	var empty StopAuthorization
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return empty, ErrInvalid
	}
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	binding, e := loadRuntimeBinding(ctx, tx, node, operation)
	c := binding.machine
	if e != nil {
		return empty, e
	}
	if binding.digest != hash {
		return empty, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND node_id=$2 FOR UPDATE`, c.MachineID, node))
	if e != nil {
		return empty, e
	}
	if (binding.startup != nil && !damageResumeAssigned(m, &c)) || m.CurrentOperationID != operation || (m.DesiredState != "stopped" && m.DesiredState != "deleted") || (m.ObservedState != "running" && m.ObservedState != "stopped") {
		return empty, ErrConflict
	}
	d, e := scanStop(tx.QueryRowContext(ctx, `SELECT `+stopColumns+` FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2 AND node_id=$3`, m.ID, operation, node))
	if e != nil {
		return empty, e
	}
	if d.CommandSHA256 != hash {
		return empty, ErrConflict
	}
	var status string
	if e = tx.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1 FOR UPDATE`, d.OperationID).Scan(&status); e != nil {
		return empty, e
	}
	if status != "pending" && !(status == "succeeded" && m.ObservedState == "stopped") {
		return empty, ErrConflict
	}
	// Renewing authority after restart requires the current retained proof.
	// An exact replay of the historical completion never signs a new grant.
	if binding.startup != nil && status == "succeeded" {
		if e = verifyDamageStop(ctx, tx, m, binding, d.OperationID); e != nil {
			return empty, e
		}
	}
	if e := rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return empty, e
	}
	// Rotation overlap may expire while waiting for machine or operation locks.
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	g, e := s.signer.SignStop(hash, node, c.NodeGeneration, operation, d.OperationID, time.Now())
	if e != nil {
		return empty, e
	}
	return confirmedResult(StopAuthorization{Grant: g, StopOperationID: d.OperationID}, tx.Commit())
}
func (s *Store) CompleteStop(ctx context.Context, leaf *x509.Certificate, r StopResult) (StopCompletion, bool, error) {
	var empty StopCompletion
	if !commandID.MatchString(r.StopOperationID) || !commandHash.MatchString(r.CommandSHA256) || !r.Status.ValidObservation() || r.Status.State != "stopped" || r.Status.CommandSHA256 != r.CommandSHA256 || (r.Status.Shutdown != nil && r.Status.Shutdown.StopOperationID != r.StopOperationID) {
		return empty, false, ErrInvalid
	}
	raw, _ := json.Marshal(r)
	hash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, false, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, false, e
	}
	binding, e := loadRuntimeBinding(ctx, tx, node, r.Status.OperationID)
	c := binding.machine
	if e != nil {
		return empty, false, e
	}
	if binding.digest != r.CommandSHA256 || !binding.matchesStatus(r.Status, true) {
		return empty, false, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND node_id=$2 FOR UPDATE`, c.MachineID, node))
	if e != nil {
		return empty, false, e
	}
	d, e := scanStop(tx.QueryRowContext(ctx, `SELECT `+stopColumns+` FROM machine_stops WHERE machine_id=$1 AND operation_id=$2 AND create_operation_id=$3 AND node_id=$4 FOR UPDATE`, m.ID, r.StopOperationID, c.OperationID, node))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	if d.CommandSHA256 != r.CommandSHA256 {
		return empty, false, ErrConflict
	}
	var previousHash, previousCompletion []byte
	if e = tx.QueryRowContext(ctx, `SELECT receipt_sha256,completion FROM machine_stops WHERE operation_id=$1`, r.StopOperationID).Scan(&previousHash, &previousCompletion); e != nil {
		return empty, false, e
	}
	if previousHash != nil {
		if !bytes.Equal(previousHash, hash[:]) || json.Unmarshal(previousCompletion, &empty) != nil {
			return StopCompletion{}, false, ErrConflict
		}
		return confirmedRelease(empty, true, tx.Commit())
	}
	if (binding.startup != nil && !damageResumeAssigned(m, &c)) || m.CurrentOperationID != c.OperationID || (m.DesiredState != "stopped" && m.DesiredState != "deleted") || m.ObservedState != "stopped" {
		return empty, false, ErrConflict
	}
	var priorJSON []byte
	if e = tx.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=$2`, m.ID, m.ObservedRevision).Scan(&priorJSON); e != nil {
		return empty, false, e
	}
	var prior RuntimeObservation
	if json.Unmarshal(priorJSON, &prior) != nil {
		return empty, false, ErrConflict
	}
	a, _ := json.Marshal(prior.Status)
	b, _ := json.Marshal(r.Status)
	if !bytes.Equal(a, b) || (binding.startup != nil && !damageStopReport(prior, r.StopOperationID)) {
		return empty, false, ErrConflict
	}
	// Only the original pending operation can emit revisions one and two.
	// Delete may have reused a user stop or admitted its own stop.
	request := stopRequestBytes(m.ID)
	digest := sha256.Sum256(request)
	var deleteID string
	if m.DesiredState == "deleted" {
		e = tx.QueryRowContext(ctx, `SELECT operation_id FROM machine_deletions
 WHERE machine_id=$1 AND create_operation_id=$2 AND node_id=$3 AND command_sha256=$4 AND completed_at IS NULL FOR UPDATE`,
			m.ID, c.OperationID, node, r.CommandSHA256).Scan(&deleteID)
		if errors.Is(e, sql.ErrNoRows) {
			return empty, false, ErrConflict
		}
		if e != nil {
			return empty, false, e
		}
	}
	implicit := deleteStopRequestBytes(m.ID, deleteID)
	implicitDigest := sha256.Sum256(implicit)
	var revision int64
	var computeReleased bool
	e = tx.QueryRowContext(ctx, `SELECT o.revision, r.compute_released_at IS NOT NULL FROM operations o
 JOIN machine_reservations r ON r.project_id=o.project_id
 WHERE o.id=$1 AND o.action='machine.stop' AND o.status='pending' AND o.revision=0 AND o.observed_state IS NULL
 AND r.machine_id=$2 AND r.node_id=$3 AND r.released_at IS NULL AND r.disk_released_at IS NULL
 AND r.vcpus=$4 AND r.memory_mib=$5 AND r.disk_mib=$6
 AND ((o.desired_state=$7::jsonb AND o.request_sha256=$8)
 OR ($9::text<>'' AND o.idempotency_key='delete:'||$9 AND o.desired_state=$10::jsonb AND o.request_sha256=$11))
 FOR UPDATE OF o,r`, d.OperationID, m.ID, node, c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB,
		string(request), digest[:], deleteID, string(implicit), implicitDigest[:]).Scan(&revision, &computeReleased)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	// A stopped observation releases compute only after a failed startup.
	// A successful boot must still hold compute until this first completion.
	if computeReleased && prior.Status.StartedSuccessfully() {
		return empty, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	for _, target := range []string{"running", "succeeded"} {
		next := revision + 1
		if _, e = tx.ExecContext(ctx, `UPDATE operations SET status=$2,revision=$3,observed_state=$4 WHERE id=$1`, d.OperationID, target, next, string(raw)); e != nil {
			return empty, false, e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,$2,$3,$4,$5,$6,$7)`, d.OperationID, "stop:"+target, hash[:], revision, next, target, string(raw)); e != nil {
			return empty, false, e
		}
		payload, _ := json.Marshal(map[string]any{"operation_id": d.OperationID, "revision": next, "status": target})
		if e = observationEvent(ctx, tx, d.OperationID, "operation.transitioned", next, payload); e != nil {
			return empty, false, e
		}
		revision = next
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=COALESCE(compute_released_at,$2) WHERE machine_id=$1 AND released_at IS NULL`, m.ID, now); e != nil {
		return empty, false, e
	}
	result := StopCompletion{ComputeReleased: true, MachineID: m.ID, OperationID: d.OperationID, CreateOperationID: c.OperationID, NodeID: node, CommandSHA256: r.CommandSHA256, ObservedState: "stopped", ReservationsHeld: true, CompletedAt: now}
	encoded, _ := json.Marshal(result)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_stops SET completed_at=$2,receipt_sha256=$3,runtime_receipt=$4,completion=$5 WHERE operation_id=$1`, d.OperationID, now, hash[:], string(raw), string(encoded)); e != nil {
		return empty, false, e
	}
	if binding.startup != nil {
		if e = verifyDamageStop(ctx, tx, m, binding, r.StopOperationID); e != nil {
			return empty, false, e
		}
	}
	return confirmedRelease(result, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, node, "machine.stop", m.ProjectID, m.ID, d.OperationID, hash[:])))
}
