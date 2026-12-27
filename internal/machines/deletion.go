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
	"github.com/shapehost/shapebox/internal/hostruntime"
	"math"
	"time"
)

type Deletion struct {
	MachineID         string    `json:"machine_id"`
	OperationID       string    `json:"operation_id"`
	CreateOperationID string    `json:"create_operation_id"`
	NodeID            string    `json:"node_id"`
	CommandSHA256     string    `json:"command_sha256"`
	RequestedAt       time.Time `json:"requested_at"`
}
type DeleteAuthorization struct {
	Grant             executiongrant.Grant `json:"grant"`
	DeleteOperationID string               `json:"delete_operation_id"`
}
type DeletionCompletion struct {
	MachineID         string    `json:"machine_id"`
	OperationID       string    `json:"operation_id"`
	CreateOperationID string    `json:"create_operation_id"`
	NodeID            string    `json:"node_id"`
	CommandSHA256     string    `json:"command_sha256"`
	ObservedState     string    `json:"observed_state"`
	ResourcesReleased bool      `json:"resources_released"`
	CompletedAt       time.Time `json:"completed_at"`
}

const deletionColumns = "machine_id,operation_id,create_operation_id,node_id,command_sha256,requested_at"

func scanDeletion(row scanner) (Deletion, error) {
	var d Deletion
	e := row.Scan(&d.MachineID, &d.OperationID, &d.CreateOperationID, &d.NodeID, &d.CommandSHA256, &d.RequestedAt)
	d.RequestedAt = d.RequestedAt.UTC()
	return d, e
}
func (s *Store) Delete(ctx context.Context, actor, project, machine, key string) (result Deletion, replay bool, admissionErr error) {
	var empty Deletion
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
	raw := deleteRequestBytes(machine)
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-delete:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var op string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.delete' AND idempotency_key=$2`, project, key).Scan(&op, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return empty, false, ErrConflict
		}
		d, e := scanDeletion(tx.QueryRowContext(ctx, `SELECT `+deletionColumns+` FROM machine_deletions WHERE operation_id=$1`, op))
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
	// CKP-105 S5b (owner decision Q6): a machine whose R4 suspend residue
	// the platform operator disposed of is observed recovery_required and
	// leaves service by this delete only; its checkpoint hold is released at
	// the delete's completion.
	_, _, disposed, e := suspendDisposedHold(ctx, tx, m, "suspended")
	if e != nil {
		return empty, false, e
	}
	if !disposed {
		var checkpointHeld bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints c JOIN machine_checkpoint_reservations r ON r.checkpoint_id=c.id WHERE c.machine_id=$1 AND r.released_at IS NULL)`, m.ID).Scan(&checkpointHeld); e != nil {
			return empty, false, e
		}
		if checkpointHeld {
			return empty, false, ErrConflict
		}
	}
	if e = snapshotCaptureAbsent(ctx, tx, m.ID); e != nil {
		return empty, false, e
	}
	if !disposed && ((m.ObservedState != "running" && m.ObservedState != "stopped") || (m.DesiredState != "running" && m.DesiredState != "stopped")) {
		return empty, false, ErrConflict
	}
	c, e := loadCommand(ctx, tx, m.NodeID, m.CurrentOperationID)
	if e != nil {
		return empty, false, e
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
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.delete',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	// Serialize with user stop requests on the locked machine head. The stop
	// operation remains independently replayable while deletion owns desired state.
	var stopOperation string
	if m.ObservedState == "running" {
		var existing string
		e = tx.QueryRowContext(ctx, `SELECT operation_id FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2`, m.ID, m.CurrentOperationID).Scan(&existing)
		if errors.Is(e, sql.ErrNoRows) {
			stopID, err := id()
			if err != nil {
				return empty, false, err
			}
			stopRaw := deleteStopRequestBytes(machine, op)
			stopHash := sha256.Sum256(stopRaw)
			if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.stop',$3,$4,$5)`, stopID, project, "delete:"+op, stopHash[:], string(stopRaw)); e != nil {
				return empty, false, e
			}
			stop, e := scanStop(tx.QueryRowContext(ctx, `INSERT INTO machine_stops(machine_id,operation_id,create_operation_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) RETURNING `+stopColumns, m.ID, stopID, m.CurrentOperationID, m.NodeID, c.SHA256()))
			if e != nil {
				return empty, false, e
			}
			payload, _ := json.Marshal(stop)
			if e = observationEvent(ctx, tx, stopID, "operation.requested", 0, payload); e != nil {
				return empty, false, e
			}
			stopOperation = stopID
		} else if e != nil {
			return empty, false, e
		}
	}
	d, e := scanDeletion(tx.QueryRowContext(ctx, `INSERT INTO machine_deletions(machine_id,operation_id,create_operation_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) RETURNING `+deletionColumns, machine, op, m.CurrentOperationID, m.NodeID, c.SHA256()))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='deleted',desired_revision=desired_revision+1 WHERE id=$1`, machine); e != nil {
		return empty, false, e
	}
	// Migration 0066's machines trigger ends every job of a deleted machine
	// and drops all retained job commands and output, on every delete path.
	payload, _ := json.Marshal(d)
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, payload); e != nil {
		return empty, false, e
	}
	ev := audit.User(actor, "machine.delete", audit.OutcomeAccepted).Target(project, machine).Operation(op)
	if stopOperation != "" {
		ev = ev.With("stop_operation_id", stopOperation)
	}
	return confirmedAdmission(d, false, audit.RecordAndCommit(ctx, tx, ev))
}
func (s *Store) AuthorizeDelete(ctx context.Context, leaf *x509.Certificate, operation, hash string) (DeleteAuthorization, error) {
	var empty DeleteAuthorization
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
	c, e := loadCommand(ctx, tx, node, operation)
	if e != nil {
		return empty, e
	}
	if c.SHA256() != hash {
		return empty, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND node_id=$2 FOR UPDATE`, c.MachineID, node))
	if e != nil {
		return empty, e
	}
	_, _, disposed, e := suspendDisposedHold(ctx, tx, m, "deleted")
	if e != nil {
		return empty, e
	}
	if m.CurrentOperationID != operation || m.DesiredState != "deleted" || (m.ObservedState != "stopped" && m.ObservedState != "deleted" && !disposed) {
		return empty, ErrConflict
	}
	var unfinished bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2 AND completed_at IS NULL)`, m.ID, operation).Scan(&unfinished); e != nil {
		return empty, e
	}
	if unfinished {
		return empty, ErrConflict
	}
	d, e := scanDeletion(tx.QueryRowContext(ctx, `SELECT `+deletionColumns+` FROM machine_deletions WHERE machine_id=$1 AND create_operation_id=$2 AND node_id=$3`, m.ID, operation, node))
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
	if status != "pending" && !(status == "succeeded" && m.ObservedState == "deleted") {
		return empty, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return empty, e
	}
	// Rotation overlap may expire while waiting for machine or operation locks.
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	g, e := s.signer.SignDelete(hash, node, c.NodeGeneration, operation, d.OperationID, time.Now())
	if e != nil {
		return empty, e
	}
	return confirmedResult(DeleteAuthorization{Grant: g, DeleteOperationID: d.OperationID}, tx.Commit())
}
func (s *Store) CompleteDelete(ctx context.Context, leaf *x509.Certificate, r hostruntime.DeleteReceipt) (DeletionCompletion, bool, error) {
	var empty DeletionCompletion
	if !r.Valid() {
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
	c, e := loadCommand(ctx, tx, node, r.OriginalOperationID)
	if e != nil {
		return empty, false, e
	}
	if c.SHA256() != r.CommandSHA256 {
		return empty, false, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND node_id=$2 FOR UPDATE`, c.MachineID, node))
	if e != nil {
		return empty, false, e
	}
	d, e := scanDeletion(tx.QueryRowContext(ctx, `SELECT `+deletionColumns+` FROM machine_deletions WHERE machine_id=$1 AND operation_id=$2 AND create_operation_id=$3 AND node_id=$4`, m.ID, r.DeleteOperationID, r.OriginalOperationID, node))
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
	if e = tx.QueryRowContext(ctx, `SELECT receipt_sha256,completion FROM machine_deletions WHERE machine_id=$1`, m.ID).Scan(&previousHash, &previousCompletion); e != nil {
		return empty, false, e
	}
	if previousHash != nil {
		if !bytes.Equal(previousHash, hash[:]) {
			return empty, false, ErrConflict
		}
		var previous DeletionCompletion
		if json.Unmarshal(previousCompletion, &previous) != nil {
			return empty, false, ErrConflict
		}
		if e = tx.Commit(); e != nil {
			return empty, false, e
		}
		return previous, true, nil
	}
	disposedCheckpoint, disposal, disposed, e := suspendDisposedHold(ctx, tx, m, "deleted")
	if e != nil {
		return empty, false, e
	}
	if m.CurrentOperationID != c.OperationID || m.DesiredState != "deleted" || (!disposed && (m.ObservedState != "stopped" || m.RuntimeStoppedAt == nil)) || m.ObservedRevision == math.MaxInt64 {
		return empty, false, ErrConflict
	}
	var unfinished bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2 AND completed_at IS NULL)`, m.ID, c.OperationID).Scan(&unfinished); e != nil {
		return empty, false, e
	}
	if unfinished {
		return empty, false, ErrConflict
	}
	if disposed {
		// The disposed owner never reported a stop (it was lost): the
		// receipt binds the suspend source's profile and follows the
		// disposal.
		if r.ProfileSHA256 != disposedCheckpoint.SuspendCommand.Source.ProfileSHA256 || disposal.CompletedAt == nil || r.DeletedAt.Before(disposal.Receipt.CompletedAt) {
			return empty, false, ErrConflict
		}
	} else {
		var priorJSON []byte
		if e = tx.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=$2`, m.ID, m.ObservedRevision).Scan(&priorJSON); e != nil {
			return empty, false, e
		}
		var prior RuntimeObservation
		if json.Unmarshal(priorJSON, &prior) != nil || prior.Status.ProfileSHA256 != r.ProfileSHA256 || prior.Status.StoppedAt == nil || r.DeletedAt.Before(*prior.Status.StoppedAt) {
			return empty, false, ErrConflict
		}
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if r.DeletedAt.After(now.Add(5 * time.Second)) {
		return empty, false, ErrInvalid
	}
	// The implicit or reused stop has its own operation. Only the untouched
	// delete admission can publish both transitions and release the machine.
	request := deleteRequestBytes(m.ID)
	digest := sha256.Sum256(request)
	var revision int64
	e = tx.QueryRowContext(ctx, `SELECT revision FROM operations
 WHERE id=$1 AND project_id=$2 AND action='machine.delete'
 AND status='pending' AND revision=0 AND observed_state IS NULL
 AND desired_state=$3::jsonb AND request_sha256=$4 FOR UPDATE`,
		d.OperationID, m.ProjectID, string(request), digest[:]).Scan(&revision)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	for _, target := range []string{"running", "succeeded"} {
		next := revision + 1
		if _, e = tx.ExecContext(ctx, `UPDATE operations SET status=$2,revision=$3,observed_state=$4 WHERE id=$1`, d.OperationID, target, next, string(raw)); e != nil {
			return empty, false, e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,$2,$3,$4,$5,$6,$7)`, d.OperationID, "delete:"+target, hash[:], revision, next, target, string(raw)); e != nil {
			return empty, false, e
		}
		payload, _ := json.Marshal(map[string]any{"operation_id": d.OperationID, "revision": next, "status": target})
		if e = observationEvent(ctx, tx, d.OperationID, "operation.transitioned", next, payload); e != nil {
			return empty, false, e
		}
		revision = next
	}
	updated, e := tx.ExecContext(ctx, `UPDATE machine_reservations SET released_at=$2,compute_released_at=COALESCE(compute_released_at,$2) WHERE machine_id=$1 AND node_id=$3 AND released_at IS NULL`, m.ID, now, node)
	if e != nil {
		return empty, false, e
	}
	n, e := updated.RowsAffected()
	if e != nil || n != 1 {
		return empty, false, ErrConflict
	}
	if disposed {
		// The terminal receipt: the disposed checkpoint's hold goes with the
		// machine's (design §7 S5).
		if e = releaseSuspendDisposedHold(ctx, tx, disposedCheckpoint, disposal, d.OperationID); e != nil {
			return empty, false, e
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='deleted',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, r.DeletedAt); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_restore_references SET released_at=COALESCE(released_at,$2) WHERE machine_id=$1`, m.ID, now); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE publication_restore_references SET released_at=COALESCE(released_at,$2) WHERE machine_id=$1`, m.ID, now); e != nil {
		return empty, false, e
	}

	result := DeletionCompletion{MachineID: m.ID, OperationID: d.OperationID, CreateOperationID: r.OriginalOperationID, NodeID: node, CommandSHA256: r.CommandSHA256, ObservedState: "deleted", ResourcesReleased: true, CompletedAt: now}
	encoded, _ := json.Marshal(result)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_deletions SET completed_at=$2,receipt_sha256=$3,runtime_receipt=$4,completion=$5 WHERE machine_id=$1`, m.ID, now, hash[:], string(raw), string(encoded)); e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(map[string]any{"machine_id": m.ID, "operation_id": d.OperationID, "observed_state": "deleted", "observed_revision": m.ObservedRevision + 1, "reservations_held": false})
	if e = observationEvent(ctx, tx, d.OperationID, "machine.runtime_observed", m.ObservedRevision+1, payload); e != nil {
		return empty, false, e
	}
	// A release is only confirmed once the settlement and its audit event
	// commit together. On an uncertain commit the node can retry this receipt.
	if e = audit.RecordAndCommit(ctx, tx, completionEvent(leaf, node, "machine.delete", m.ProjectID, m.ID, d.OperationID, hash[:])); e != nil {
		return empty, false, e
	}
	return result, false, nil
}

func deleteRequestBytes(machine string) []byte {
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	return raw
}

func deleteStopRequestBytes(machine, operation string) []byte {
	raw, _ := json.Marshal(map[string]string{"machine_id": machine, "delete_operation_id": operation})
	return raw
}
