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

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type ResumeDisposalOperation struct {
	OperationID           string                                      `json:"operation_id"`
	CheckpointID          string                                      `json:"checkpoint_id"`
	RetirementOperationID string                                      `json:"retirement_operation_id"`
	ResumeOperationID     string                                      `json:"resume_operation_id"`
	IssuerID              string                                      `json:"-"`
	ReservationKind       string                                      `json:"reservation_kind"`
	CopyDiskMiB           int64                                       `json:"copy_disk_mib"`
	Command               hostruntime.CheckpointResumeDisposalCommand `json:"command"`
	Result                *hostruntime.CheckpointResumeDisposalResult `json:"result,omitempty"`
}

const disposalColumns = `operation_id,checkpoint_id,retirement_operation_id,resume_operation_id,issuer_id,reservation_kind,copy_disk_mib,command,result`

func scanResumeDisposal(row scanner) (ResumeDisposalOperation, error) {
	var r ResumeDisposalOperation
	var command, result []byte
	if e := row.Scan(&r.OperationID, &r.CheckpointID, &r.RetirementOperationID, &r.ResumeOperationID, &r.IssuerID, &r.ReservationKind, &r.CopyDiskMiB, &command, &result); e != nil {
		return r, e
	}
	if json.Unmarshal(command, &r.Command) != nil || !r.Command.Valid() || r.Command.OperationID != r.OperationID || r.Command.Retirement.Command.OperationID != r.RetirementOperationID || r.Command.Retirement.Command.Resume.Identity.OperationID != r.ResumeOperationID || r.Command.Retirement.Command.Resume.Manifest.CheckpointID != r.CheckpointID || r.CopyDiskMiB != r.Command.CopyBudgetMiB() {
		return r, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &r.Result) != nil || r.Result == nil || !r.Result.ValidFor(r.Command)) {
		return r, ErrConflict
	}
	return r, nil
}
func resumeDisposalAllocation(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, retirement hostruntime.CheckpointResumeRetirementResult) (string, int64, error) {
	var raw []byte
	var additional, held int64
	id := retirement.Command.Resume.Identity.OperationID
	e := tx.QueryRowContext(ctx, `SELECT command,additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2 AND project_id=$3 AND machine_id=$4 AND node_id=$5 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1)`, id, cp.ID, cp.ProjectID, cp.MachineID, cp.NodeID).Scan(&raw, &additional)
	if e != nil {
		return "", 0, e
	}
	var c Command
	if json.Unmarshal(raw, &c) != nil || !c.Valid() || c.CheckpointResume == nil || c.CheckpointResume.SHA256() != retirement.Command.Resume.SHA256() {
		return "", 0, ErrConflict
	}
	resources := c.CheckpointResume.Manifest.Resources
	budget := resources.MemoryMiB + resources.DiskMiB + 64
	if e = tx.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND project_id=$2 AND node_id=$3 AND released_at IS NULL`, cp.ID, cp.ProjectID, cp.NodeID).Scan(&held); e != nil {
		return "", 0, e
	}
	if c.CheckpointResume.Version == 1 && c.CheckpointResume.RetryOwnership == nil && c.Generation == c.CheckpointResume.Manifest.Source.Generation+1 && additional == 0 && held == 3*budget {
		return "checkpoint_initial", budget, nil
	}
	if c.CheckpointResume.Version == 2 && c.CheckpointResume.RetryOwnership != nil && len(c.CheckpointResume.RetryOwnership.RetiredAttempts) > 0 && additional == budget && (held == 2*budget || held == 3*budget) {
		return "attempt_additional", budget, nil
	}
	return "", 0, ErrConflict
}
func (s *Store) DisposeCheckpointResume(ctx context.Context, actor, project, machine, key, retirementID string) (_ ResumeDisposalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero ResumeDisposalOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(retirementID) || !text(key, 256) {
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
	raw, _ := json.Marshal(map[string]string{"machine_id": machine, "retirement_operation_id": retirementID})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-resume-dispose:"+project+":"+key); e != nil {
		return zero, false, e
	}
	var operation string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.resume-dispose' AND idempotency_key=$2`, project, key).Scan(&operation, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return zero, false, ErrConflict
		}
		r, e := scanResumeDisposal(tx.QueryRowContext(ctx, `SELECT `+disposalColumns+` FROM checkpoint_resume_disposals WHERE operation_id=$1`, operation))
		if e != nil {
			return zero, false, e
		}
		return r, true, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	var pool, node string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return zero, false, ErrUnauthorized
	}
	// A revoked node can deliver no receipt, so a disposal admitted for it
	// could never complete (CKP-104). The node row lock serializes with
	// Revoke; an already admitted disposal still replays above.
	var revoked bool
	if e = tx.QueryRowContext(ctx, `SELECT id,revoked_at IS NOT NULL FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node, &revoked); e != nil {
		return zero, false, e
	}
	if revoked {
		return zero, false, ErrConflict
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 AND desired_state<>'reboot_fenced' FOR UPDATE`, machine).Scan(&machine); e != nil {
		return zero, false, ErrConflict
	}
	if e = bodyRecordOwned(ctx, tx, ownedResumeRetirement, retirementID, machine, project); e != nil {
		return zero, false, e
	}
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT checkpoint_id FROM checkpoint_resume_retirements WHERE operation_id=$1 AND result IS NOT NULL`, retirementID).Scan(&checkpointID); e != nil {
		return zero, false, ErrConflict
	}
	cp, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, checkpointID, machine, project))
	if e != nil {
		return zero, false, ErrUnauthorized
	}
	if cp.State == "cleaning" || cp.State == "collecting" || cp.State == "retired" {
		return zero, false, ErrConflict
	}
	historical, e := retirementOperation(ctx, tx, retirementID)
	if e != nil || historical.ResumeRetirementReceipt == nil {
		return zero, false, ErrConflict
	}
	retirement := *historical.ResumeRetirementReceipt
	kind, budget, e := resumeDisposalAllocation(ctx, tx, cp, retirement)
	if e != nil {
		return zero, false, e
	}
	var busy bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_resume_disposals WHERE retirement_operation_id=$1 OR (checkpoint_id=$2 AND result IS NULL))`, retirementID, cp.ID).Scan(&busy); e != nil {
		return zero, false, e
	}
	if busy {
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
	command := hostruntime.CheckpointResumeDisposalCommand{Version: 1, OperationID: operation, Retirement: retirement, IssuedAt: now.UTC()}
	if !command.Valid() || command.CopyBudgetMiB() != budget {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.resume-dispose',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return zero, false, e
	}
	body, _ := json.Marshal(command)
	r, e := scanResumeDisposal(tx.QueryRowContext(ctx, `INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+disposalColumns, operation, retirementID, retirement.Command.Resume.Identity.OperationID, cp.ID, actor, kind, budget, string(body)))
	if e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, body); e != nil {
		return zero, false, e
	}
	return r, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.dispose", "machine.checkpoint.resume-dispose", project, machine, operation))
}

func disposalNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (CheckpointOperation, ResumeDisposalOperation, error) {
	var cp CheckpointOperation
	var r ResumeDisposalOperation
	var id string
	if e := tx.QueryRowContext(ctx, `SELECT checkpoint_id FROM checkpoint_resume_disposals WHERE operation_id=$1`, operation).Scan(&id); e != nil {
		return cp, r, ErrUnauthorized
	}
	cp, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return cp, r, e
	}
	r, e = scanResumeDisposal(tx.QueryRowContext(ctx, `SELECT `+disposalColumns+` FROM checkpoint_resume_disposals WHERE operation_id=$1 FOR UPDATE`, operation))
	return cp, r, e
}
func (s *Store) CompleteCheckpointResumeDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointResumeDisposalResult) (ResumeDisposalOperation, bool, error) {
	var zero ResumeDisposalOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	cp, r, e := disposalNode(ctx, tx, leaf, input.Command.OperationID)
	if e != nil {
		return zero, false, e
	}
	if !input.ValidFor(r.Command) {
		return zero, false, ErrConflict
	}
	if r.Result != nil {
		if !sameCheckpointJSON(r.Result, input) {
			return zero, false, ErrConflict
		}
		return r, true, tx.Commit()
	}
	var rawExecution []byte
	execution := hostruntime.CheckpointResumeDisposalExecution{Command: input.Command, Preparation: input.Preparation}
	if e = tx.QueryRowContext(ctx, `SELECT execution FROM checkpoint_resume_disposal_executions WHERE disposal_operation_id=$1 AND execution_sha256=$2`, r.OperationID, execution.SHA256()).Scan(&rawExecution); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return zero, false, ErrConflict
		}
		return zero, false, e
	}
	var authorized hostruntime.CheckpointResumeDisposalExecution
	if json.Unmarshal(rawExecution, &authorized) != nil || authorized.SHA256() != execution.SHA256() {
		return zero, false, ErrConflict
	}
	kind, budget, e := resumeDisposalAllocation(ctx, tx, cp, r.Command.Retirement)
	if e != nil {
		return zero, false, e
	}
	if kind != r.ReservationKind || budget != r.CopyDiskMiB || input.ReleasedCopyDiskMiB != budget {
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
	if kind == "checkpoint_initial" {
		changed, e := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib-$2 WHERE checkpoint_id=$1 AND released_at IS NULL AND disk_mib=3*$2`, cp.ID, budget)
		if e != nil {
			return zero, false, e
		}
		n, e := changed.RowsAffected()
		if e != nil || n != 1 {
			return zero, false, ErrConflict
		}
	}
	body, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_disposals SET result=$2,completed_at=$3 WHERE operation_id=$1`, r.OperationID, string(body), now); e != nil {
		return zero, false, e
	}
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.OperationID, string(body)).Scan(&revision); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, r.OperationID, "operation.transitioned", revision, body); e != nil {
		return zero, false, e
	}
	r.Result = &input
	return r, false, tx.Commit()
}
func (s *Store) GetCheckpointResumeDisposal(ctx context.Context, actor, project, machine, operation string) (_ ResumeDisposalOperation, err error) {
	defer unknownIsUnauthorized(&err)
	var zero ResumeDisposalOperation
	if !commandID.MatchString(machine) || !commandID.MatchString(operation) {
		return zero, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return zero, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return zero, e
	}
	r, e := scanResumeDisposal(tx.QueryRowContext(ctx, `SELECT `+disposalColumns+` FROM checkpoint_resume_disposals WHERE operation_id=$1 AND checkpoint_id IN(SELECT id FROM machine_checkpoints WHERE project_id=$2 AND machine_id=$3)`, operation, project, machine))
	if e != nil {
		return zero, e
	}
	return r, tx.Commit()
}
func (s *Store) NextCheckpointResumeDisposal(ctx context.Context, leaf *x509.Certificate) (*ResumeDisposalOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	var operation string
	e = tx.QueryRowContext(ctx, `SELECT d.operation_id FROM checkpoint_resume_disposals d JOIN machine_checkpoints c ON c.id=d.checkpoint_id WHERE c.node_id=$1 AND d.result IS NULL ORDER BY d.operation_id LIMIT 1`, node).Scan(&operation)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	r, e := scanResumeDisposal(tx.QueryRowContext(ctx, `SELECT `+disposalColumns+` FROM checkpoint_resume_disposals WHERE operation_id=$1`, operation))
	if e != nil {
		return nil, e
	}
	return &r, tx.Commit()
}
