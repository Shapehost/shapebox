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
)

// CancelCheckpointDiscovery retires only an unmaterialized discovery. No helper
// mutation command exists in this state; an issued read-only discovery cannot
// publish a Suspend command after this transaction commits.
func (s *Store) CancelCheckpointDiscovery(ctx context.Context, actor, project, checkpointID, key string) (CheckpointOperation, bool, error) {
	var zero CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(checkpointID) || !text(key, 256) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, false, err
	}
	var machine, node string
	if err = tx.QueryRowContext(ctx, `SELECT machine_id,node_id FROM machine_checkpoints WHERE id=$1 AND project_id=$2`, checkpointID, project).Scan(&machine, &node); err != nil {
		return zero, false, ErrUnauthorized
	}
	if err = idleLock(ctx, tx, machine); err != nil {
		return zero, false, err
	}
	raw, _ := json.Marshal(map[string]string{"checkpoint_id": checkpointID})
	hash := sha256.Sum256(raw)
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-cancel:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var priorHash, priorResult []byte
	var priorID string
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256,observed_state FROM operations WHERE project_id=$1 AND action='machine.checkpoint.cancel' AND idempotency_key=$2`, project, key).Scan(&priorID, &priorHash, &priorResult)
	if err == nil {
		var prior CheckpointOperation
		if !bytes.Equal(priorHash, hash[:]) || json.Unmarshal(priorResult, &prior) != nil {
			return zero, false, ErrConflict
		}
		prior.AdmissionOperationID = priorID
		return confirmedRelease(prior, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	var pool string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return zero, false, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if err != nil {
		return zero, false, err
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, checkpointID))
	if err != nil {
		return zero, false, err
	}
	if r.State != "discovering" || r.SuspendCommand != nil || r.SuspendReceipt != nil || r.ResumeCommand != nil || r.ResumeReceipt != nil || r.CleanupCommand != nil || r.CleanupReceipt != nil || r.AbortCommand != nil || r.AbortReceipt != nil || m.CurrentOperationID != r.Discovery.Source.StartOperationID || m.Generation != r.Discovery.Source.Generation || m.AssignmentID != r.Discovery.Source.AssignmentID || m.AssignmentEpoch != r.Discovery.Source.AssignmentEpoch || m.NodeGenerationSHA256 != r.Discovery.Source.NodeGenerationSHA256 || m.DesiredState != "suspended" || (m.ObservedState != "running" && m.ObservedState != "stopped") {
		return zero, false, ErrConflict
	}
	c, err := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if err != nil {
		return zero, false, err
	}
	if c.SHA256() != r.Discovery.Source.StartCommandSHA256 {
		return zero, false, ErrConflict
	}
	operation, err := id()
	if err != nil {
		return zero, false, err
	}
	r.State = "retired"
	result, _ := json.Marshal(r)
	proof, _ := json.Marshal(map[string]any{"version": 1, "kind": "checkpoint_discovery_cancellation", "operation_id": operation, "checkpoint_id": r.ID, "discovery_sha256": r.Discovery.SHA256(), "source_operation_id": m.CurrentOperationID, "suspend_command_issued": false})
	updated, err := tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1 AND state='discovering' AND discovery_result IS NULL AND suspend_command IS NULL`, r.ID)
	if err != nil {
		return zero, false, err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return zero, false, ErrConflict
	}
	updated, err = tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, r.ID, string(proof))
	if err != nil {
		return zero, false, err
	}
	n, err = updated.RowsAffected()
	if err != nil || n != 1 {
		return zero, false, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machines SET desired_state='running',desired_revision=desired_revision+1 WHERE id=$1`, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET suspension_reason='',wake_checkpoint_id=NULL,wake_operation_id=NULL WHERE machine_id=$1`, machine); err != nil {
		return zero, false, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='canceled',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.Discovery.Source.SuspendOperationID, string(proof)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, r.Discovery.Source.SuspendOperationID, "operation.transitioned", revision, proof); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status,revision,observed_state) VALUES($1,$2,'machine.checkpoint.cancel',$3,$4,$5,'succeeded',1,$6)`, operation, project, key, hash[:], string(raw), string(result)); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.transitioned", 1, proof); err != nil {
		return zero, false, err
	}
	r.AdmissionOperationID = operation
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "checkpoint.discovery.cancel", audit.OutcomeSucceeded).Target(project, r.ID).Operation(operation).With("machine_id", machine, "suspend_operation_id", r.Discovery.Source.SuspendOperationID)))
}

// CheckpointDiscoveryCancellation covers all read-only challenges of this exact
// checkpoint/source. DiscoverySHA256 echoes the requested local journal binding;
// it does not assert that the server retained that historical challenge.
// This is authenticated metadata, not a host cleanup receipt.
type CheckpointDiscoveryCancellation struct {
	CheckpointID      string `json:"checkpoint_id"`
	NodeID            string `json:"node_id"`
	DiscoverySHA256   string `json:"discovery_sha256"`
	SourceOperationID string `json:"source_operation_id"`
	Canceled          bool   `json:"canceled"`
}

func (s *Store) CheckpointDiscoveryCancellation(ctx context.Context, leaf *x509.Certificate, id, hash string) (CheckpointDiscoveryCancellation, error) {
	var out CheckpointDiscoveryCancellation
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return out, e
	}
	out = CheckpointDiscoveryCancellation{CheckpointID: id, NodeID: r.NodeID, DiscoverySHA256: hash, SourceOperationID: r.Discovery.Source.StartOperationID}
	if r.State == "retired" && r.SuspendCommand == nil && r.SuspendReceipt == nil && r.ResumeCommand == nil && r.CleanupCommand == nil {
		e = tx.QueryRowContext(ctx, `SELECT released_at IS NOT NULL AND release_receipt->>'kind'='checkpoint_discovery_cancellation' AND release_receipt->>'checkpoint_id'=$1 AND release_receipt->>'discovery_sha256'=$2 AND release_receipt->>'source_operation_id'=$3 AND release_receipt->>'suspend_command_issued'='false' FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, id, r.Discovery.SHA256(), out.SourceOperationID).Scan(&out.Canceled)
		if e != nil {
			return CheckpointDiscoveryCancellation{}, e
		}
	}
	if e = tx.Commit(); e != nil {
		return CheckpointDiscoveryCancellation{}, e
	}
	return out, nil
}
