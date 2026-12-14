package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CollectCheckpoint retires one consumed historical generation. A later durable
// suspend receipt must prove the exact consumer exited; current machine state and
// its reservations are never changed by collection.
func (s *Store) CollectCheckpoint(ctx context.Context, actor, project, checkpointID, key string) (_ CheckpointOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(checkpointID) || !text(key, 256) {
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
	raw, _ := json.Marshal(map[string]string{"checkpoint_id": checkpointID})
	hash := sha256.Sum256(raw)
	if e = checkpointInProject(ctx, tx, project, checkpointID); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-collect:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var operation string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.collect' AND idempotency_key=$2`, project, key).Scan(&operation, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE collect_operation_id=$1`, operation))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var pool, node, machine string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id,machine_id FROM machine_checkpoints WHERE id=$1 AND project_id=$2`, checkpointID, project).Scan(&node, &machine); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	if !((m.DesiredState == "running" && m.ObservedState == "running") || (m.DesiredState == "suspended" && m.ObservedState == "suspended")) {
		return empty, false, ErrConflict
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, checkpointID))
	if e != nil {
		return empty, false, e
	}
	if r.State != "running" || r.SuspendReceipt == nil || r.ResumeReceipt == nil || r.ResumeCommand == nil || r.CollectCommand != nil || r.CleanupCommand != nil {
		return empty, false, ErrConflict
	}
	if r.ResumeCommand.CheckpointResume == nil || !r.ResumeCommand.Valid() || !r.ResumeReceipt.ValidFor(*r.ResumeCommand.CheckpointResume) {
		return empty, false, ErrConflict
	}
	disposals, e := checkpointDisposalReferences(ctx, tx, r)
	if e != nil {
		return empty, false, e
	}
	var busy bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints WHERE machine_id=$1 AND state IN ('discovering','suspending','suspend_recovery_required','suspend_disposed','suspend_aborting','damage_fencing','damage_fenced','resuming','cleaning','aborting','collecting','resume_retiring','resume_retryable'))`, machine).Scan(&busy); e != nil {
		return empty, false, e
	}
	if busy {
		return empty, false, ErrConflict
	}
	successor, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND source_operation_id=$2 AND suspend_receipt IS NOT NULL AND state IN ('suspended','running') FOR UPDATE`, machine, r.ResumeCommand.OperationID))
	if e != nil {
		return empty, false, ErrConflict
	}
	if successor.SuspendReceipt == nil || successor.ID == r.ID {
		return empty, false, ErrConflict
	}
	currentMatches := m.DesiredState == "suspended" && successor.Discovery.Source.StartOperationID == m.CurrentOperationID
	if m.DesiredState == "running" && successor.ResumeCommand != nil && successor.ResumeCommand.CheckpointResume != nil && successor.ResumeCommand.Valid() && successor.ResumeReceipt != nil && successor.ResumeCommand.OperationID == m.CurrentOperationID && successor.ResumeReceipt.ValidFor(*successor.ResumeCommand.CheckpointResume) {
		currentMatches = true
	}
	if !currentMatches {
		return empty, false, ErrConflict
	}
	operation, e = id()
	if e != nil {
		return empty, false, e
	}
	source := successor.SuspendReceipt.Manifest.Source
	command := hostruntime.CheckpointCollectCommand{Version: 1, OperationID: operation, NodeGenerationSHA256: source.NodeGenerationSHA256, MachineID: machine, NodeID: node, DiskOwnerOperationID: r.Discovery.Source.DiskOwnerOperationID, ProfileSHA256: r.Discovery.Source.ProfileSHA256, Target: *r.SuspendReceipt, Resume: *r.ResumeReceipt, Successor: *successor.SuspendReceipt}
	if len(disposals) > 0 {
		command.Version = 2
		command.ResumeDisposals = disposals
	}
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NULL)`, r.ID).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.collect',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	body, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='collecting',collect_operation_id=$2,collect_command=$3 WHERE id=$1`, r.ID, operation, string(body)); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, body); e != nil {
		return empty, false, e
	}
	r.State = "collecting"
	r.CollectCommand = &command
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "checkpoint.dispose", "machine.checkpoint.collect", project, machine, operation)))
}

func (s *Store) AuthorizeCheckpointCollect(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return empty, e
	}
	if r.CollectCommand == nil || r.CollectCommand.SHA256() != hash || (r.State != "collecting" && r.CollectReceipt == nil) {
		return empty, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	c := r.CollectCommand
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointCollectScope, hash, c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return g, nil
}

func (s *Store) CompleteCheckpointCollect(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointCollectResult) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !input.ValidFor(input.Command) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Target.Manifest.CheckpointID)
	if e != nil {
		return empty, false, e
	}
	if r.CollectCommand == nil || !input.ValidFor(*r.CollectCommand) {
		return empty, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if r.CollectReceipt != nil {
		if !sameCheckpointJSON(r.CollectReceipt, input) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if r.State != "collecting" {
		return empty, false, ErrConflict
	}
	if e = releaseSuccessfulResumeCopy(ctx, tx, r, input); e != nil {
		return empty, false, e
	}
	changed, e := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, r.ID, string(raw))
	if e != nil {
		return empty, false, e
	}
	n, e := changed.RowsAffected()
	if e != nil || n != 1 {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired',collect_receipt=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		return empty, false, e
	}
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, input.Command.OperationID, string(raw)).Scan(&revision); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, input.Command.OperationID, "operation.transitioned", revision, raw); e != nil {
		return empty, false, e
	}
	r.State = "retired"
	r.CollectReceipt = &input
	return confirmedRelease(r, false, tx.Commit())
}

func checkpointCollectionPending(ctx context.Context, tx *sql.Tx, machine string) error {
	var busy bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints WHERE machine_id=$1 AND state='collecting')`, machine).Scan(&busy); e != nil {
		return e
	}
	if busy {
		return ErrConflict
	}
	return nil
}
