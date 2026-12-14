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
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RetireCheckpointResume fences a specific claimed attempt. Expected ownership
// is only a comparison constraint: the privileged executor must independently
// establish the protected ownership, provenance, inventory and no-launch proof.
func (s *Store) RetireCheckpointResume(ctx context.Context, actor, project, machine, key string, expected checkpoint.Ownership, helperSHA256, provenanceSHA256 string) (_ CheckpointOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || !commandHash.MatchString(helperSHA256) || !commandHash.MatchString(provenanceSHA256) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return zero, false, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return zero, false, e
	}
	raw, _ := json.Marshal(struct {
		Machine          string               `json:"machine_id"`
		Expected         checkpoint.Ownership `json:"expected_ownership"`
		HelperSHA256     string               `json:"historical_helper_sha256"`
		ProvenanceSHA256 string               `json:"historical_provenance_sha256"`
	}{machine, expected, helperSHA256, provenanceSHA256})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-resume-retire:"+project+":"+key); e != nil {
		return zero, false, e
	}
	var operation string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.resume-retire' AND idempotency_key=$2`, project, key).Scan(&operation, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return zero, false, ErrConflict
		}
		r, e := retirementOperation(ctx, tx, operation)
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	var node, pool string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return zero, false, ErrUnauthorized
	}
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); e != nil {
		return zero, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='resuming' FOR UPDATE`, machine))
	if e != nil {
		return zero, false, e
	}
	if _, e = checkpointPrelaunchCurrent(ctx, tx, r); e != nil {
		return zero, false, e
	}
	if r.ResumeRetirementCommand != nil || expected.SourceExit == nil || *expected.SourceExit != r.SuspendReceipt.SourceExit {
		return zero, false, ErrConflict
	}
	// CKP-103: refused retirements of this attempt are immutable history; a
	// corrected retirement may follow, but the history stays bounded.
	var refused int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_retirements WHERE resume_operation_id=$1 AND refusal IS NOT NULL`, r.ResumeCommand.OperationID).Scan(&refused); e != nil {
		return zero, false, e
	}
	if refused >= maxRefusedResumeRetirements {
		return zero, false, ErrConflict
	}
	operation, e = id()
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	command := hostruntime.CheckpointResumeRetirementCommand{Version: 1, HistoricalHelperSHA256: helperSHA256, HistoricalProvenanceSHA256: provenanceSHA256, OperationID: operation, Resume: *r.ResumeCommand.CheckpointResume, ExpectedOwnership: expected, IssuedAt: now.UTC()}
	if !command.Valid() {
		return zero, false, ErrConflict
	}
	// A retry's entire prior history must equal the CP-completed history. User
	// supplied ownership cannot introduce a retirement or release any hold.
	if command.Resume.RetryOwnership != nil && !sameCheckpointJSON(command.Resume.RetryOwnership.RetiredAttempts, expected.RetiredAttempts) {
		return zero, false, ErrConflict
	}
	if command.Resume.RetryOwnership == nil && len(expected.RetiredAttempts) != 0 {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.resume-retire',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return zero, false, e
	}
	body, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) VALUES($1,$2,$3,$4,$5)`, operation, r.ResumeCommand.OperationID, r.ID, actor, string(body)); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='resume_retiring' WHERE id=$1`, r.ID); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, body); e != nil {
		return zero, false, e
	}
	r.State = "resume_retiring"
	r.ResumeRetirementCommand = &command
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.retire", "machine.checkpoint.resume-retire", project, machine, operation)))
}

// Historical replay returns the exact attempt, even after the current pointer
// advances to a later retry. It never borrows that retry's command or receipt.
func retirementOperation(ctx context.Context, tx *sql.Tx, operation string) (CheckpointOperation, error) {
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=(SELECT checkpoint_id FROM checkpoint_resume_retirements WHERE operation_id=$1)`, operation))
	if e != nil {
		return r, e
	}
	var command, result, ownership, resume, receipt, refusal []byte
	e = tx.QueryRowContext(ctx, `SELECT r.command,r.result,r.retry_ownership,a.command,a.resume_receipt,r.refusal FROM checkpoint_resume_retirements r JOIN checkpoint_resume_attempts a ON a.operation_id=r.resume_operation_id WHERE r.operation_id=$1`, operation).Scan(&command, &result, &ownership, &resume, &receipt, &refusal)
	if e != nil {
		return r, e
	}
	r.ResumeRetirementCommand = nil
	r.ResumeRetirementReceipt = nil
	r.ResumeRetirementRefusal = nil
	r.RetryOwnership = nil
	r.ResumeCommand = nil
	r.ResumeReceipt = nil
	for _, v := range []struct {
		raw []byte
		dst any
	}{{command, &r.ResumeRetirementCommand}, {result, &r.ResumeRetirementReceipt}, {ownership, &r.RetryOwnership}, {resume, &r.ResumeCommand}, {receipt, &r.ResumeReceipt}, {refusal, &r.ResumeRetirementRefusal}} {
		if len(v.raw) > 0 && json.Unmarshal(v.raw, v.dst) != nil {
			return r, ErrConflict
		}
	}
	r.State = "resume_retiring"
	if r.ResumeRetirementReceipt != nil {
		r.State = "resume_retryable"
	}
	// A refused retirement settled the attempt back to resuming; it never
	// carries a receipt or a retry ownership.
	if r.ResumeRetirementRefusal != nil {
		if r.ResumeRetirementReceipt != nil || r.RetryOwnership != nil {
			return r, ErrConflict
		}
		r.State = "resuming"
	}
	return r, nil
}

// maxRefusedResumeRetirements bounds the refused retirement history of one
// claimed attempt (CKP-103).
const maxRefusedResumeRetirements = 16

func retirementCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (Machine, error) {
	if r.State != "resume_retiring" || r.ResumeRetirementCommand == nil || r.ResumeRetirementReceipt != nil || !r.ResumeRetirementCommand.Valid() {
		return Machine{}, ErrConflict
	}
	copy := r
	copy.State = "resuming"
	return checkpointPrelaunchCurrent(ctx, tx, copy)
}

func (s *Store) CompleteCheckpointResumeRetirement(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointResumeRetirementResult) (CheckpointOperation, bool, error) {
	var zero CheckpointOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Resume.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	// Look up the immutable historical operation before checking current state.
	historical, e := retirementOperation(ctx, tx, input.Command.OperationID)
	if e != nil {
		return zero, false, e
	}
	if historical.ID != r.ID || historical.ResumeRetirementCommand == nil || !input.ValidFor(*historical.ResumeRetirementCommand) {
		return zero, false, ErrConflict
	}
	if historical.ResumeRetirementRefusal != nil {
		return zero, false, ErrConflict
	}
	if historical.ResumeRetirementReceipt != nil {
		if !sameCheckpointJSON(historical.ResumeRetirementReceipt, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(historical, true, tx.Commit())
	}
	m, e := retirementCurrent(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	if r.ResumeRetirementCommand.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	var requestRaw, executionRaw []byte
	if e = tx.QueryRowContext(ctx, `SELECT request,execution FROM checkpoint_resume_retirement_executions WHERE retirement_operation_id=$1 AND execution_sha256=$2`, input.Command.OperationID, (hostruntime.CheckpointResumeRetirementExecution{Command: input.Command, Preparation: input.Preparation}).SHA256()).Scan(&requestRaw, &executionRaw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return zero, false, ErrConflict
		}
		return zero, false, e
	}
	var request hostruntime.CheckpointResumeRetirementPreparationRequest
	if json.Unmarshal(requestRaw, &request) != nil || request.SHA256() != input.Preparation.RequestSHA256 || input.Preparation.PreparedAt.Before(request.IssuedAt) || input.Preparation.ExpiresAt.After(request.ExpiresAt) {
		return zero, false, ErrConflict
	}
	var execution hostruntime.CheckpointResumeRetirementExecution
	if json.Unmarshal(executionRaw, &execution) != nil || !execution.Valid() || execution.Command.SHA256() != input.Command.SHA256() || !sameCheckpointJSON(execution.Preparation, input.Preparation) {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	// Conservative full-copy hold is never reduced to an observed byte count.
	budget := r.ResumeCommand.Template.MemoryMiB + r.ResumeCommand.Template.DiskMiB + 64
	if input.RetainedDiskMiB > budget {
		return zero, false, ErrConflict
	}
	owner, e := input.Command.ExpectedOwnership.WithUnlaunchedRetirement(input.Command.Resume.Manifest, input.StoreRetirement())
	if e != nil {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	ownerRaw, _ := json.Marshal(owner)
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET result=$2,retry_ownership=$3,completed_at=$4 WHERE operation_id=$1`, input.Command.OperationID, string(body), string(ownerRaw), now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='resume_retryable' WHERE id=$1`, r.ID); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',desired_revision=desired_revision+1,observed_state='suspended',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=$2 WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL`, m.ID, now); e != nil {
		return zero, false, e
	}
	for _, v := range []struct{ id, status string }{{r.ResumeCommand.OperationID, "canceled"}, {input.Command.OperationID, "succeeded"}} {
		var revision int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, v.id, v.status, string(body)).Scan(&revision); e != nil {
			return zero, false, e
		}
		if e = observationEvent(ctx, tx, v.id, "operation.transitioned", revision, body); e != nil {
			return zero, false, e
		}
	}
	r.State = "resume_retryable"
	r.ResumeRetirementReceipt = &input
	r.RetryOwnership = &owner
	return confirmedRelease(r, false, tx.Commit())
}
