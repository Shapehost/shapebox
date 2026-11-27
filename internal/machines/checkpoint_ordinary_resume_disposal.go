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

type OrdinaryResumeDisposalAdmission struct {
	RecoveryOperationID string `json:"recovery_operation_id"`
	HelperSHA256        string `json:"helper_sha256"`
}

type OrdinaryResumeDisposalOperation struct {
	LastIssuedExecutionSHA256 string                                    `json:"last_issued_execution_sha256,omitempty"`
	CheckpointID              string                                    `json:"checkpoint_id"`
	IssuerID                  string                                    `json:"-"`
	CopyDiskMiB               int64                                     `json:"copy_disk_mib"`
	Command                   hostruntime.OrdinaryResumeDisposalCommand `json:"command"`
	Result                    *hostruntime.OrdinaryResumeDisposalResult `json:"result,omitempty"`
}

func readOrdinaryResumeDisposal(ctx context.Context, tx *sql.Tx, operation string) (OrdinaryResumeDisposalOperation, error) {
	var o OrdinaryResumeDisposalOperation
	var raw, result []byte
	var recoveryID, resumeID string
	err := tx.QueryRowContext(ctx, `SELECT checkpoint_id,issuer_id,copy_disk_mib,command,result,recovery_operation_id,resume_operation_id,COALESCE((SELECT execution_sha256 FROM checkpoint_ordinary_disposal_grants g WHERE g.operation_id=checkpoint_ordinary_resume_disposals.operation_id ORDER BY sequence DESC LIMIT 1),'') FROM checkpoint_ordinary_resume_disposals WHERE operation_id=$1`, operation).Scan(&o.CheckpointID, &o.IssuerID, &o.CopyDiskMiB, &raw, &result, &recoveryID, &resumeID, &o.LastIssuedExecutionSHA256)
	if err != nil {
		return o, err
	}
	if json.Unmarshal(raw, &o.Command) != nil || !o.Command.Valid() || o.Command.OperationID != operation || o.Command.Recovery.Command.OperationID != recoveryID || o.Command.Recovery.Command.Resume.Identity.OperationID != resumeID || o.Command.Recovery.Command.Resume.Manifest.CheckpointID != o.CheckpointID || o.CopyDiskMiB != o.Command.CopyBudgetMiB() {
		return o, ErrConflict
	}
	recovery, err := readOrdinaryResumeRecovery(ctx, tx, recoveryID)
	if err != nil {
		return o, err
	}
	if recovery.Result == nil || recovery.Result.SHA256() != o.Command.Recovery.SHA256() {
		return o, ErrConflict
	}
	if len(result) > 0 {
		var r hostruntime.OrdinaryResumeDisposalResult
		if json.Unmarshal(result, &r) != nil || !r.ValidFor(o.Command) {
			return o, ErrConflict
		}
		o.Result = &r
	}
	return o, nil
}
func ordinaryDisposalNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (OrdinaryResumeDisposalOperation, CheckpointOperation, error) {
	o, err := readOrdinaryResumeDisposal(ctx, tx, operation)
	if err != nil {
		return o, CheckpointOperation{}, nodeRecord(err)
	}
	cp, err := checkpointNode(ctx, tx, leaf, o.CheckpointID)
	return o, cp, err
}
func ordinaryDisposalCurrent(ctx context.Context, tx *sql.Tx, o OrdinaryResumeDisposalOperation, cp CheckpointOperation) error {
	if o.Result != nil || cp.State != "resume_recovering" || cp.ResumeCommand == nil || !sameCheckpointJSON(cp.ResumeCommand.CheckpointResume, o.Command.Recovery.Command.Resume) {
		return ErrConflict
	}
	check := cp
	check.State = "resuming"
	if _, err := checkpointPrelaunchCurrent(ctx, tx, check); err != nil {
		return err
	}
	recovery, err := readOrdinaryResumeRecovery(ctx, tx, o.Command.Recovery.Command.OperationID)
	if err != nil {
		return err
	}
	budget, err := ordinaryRecoveryCopyAllocation(ctx, tx, cp, recovery)
	if err != nil {
		return err
	}
	if budget != o.CopyDiskMiB {
		return ErrConflict
	}
	return nil
}
func ordinaryDisposalIssuer(ctx context.Context, tx *sql.Tx, o OrdinaryResumeDisposalOperation, cp CheckpointOperation) error {
	if err := admin(ctx, tx, o.IssuerID); err != nil {
		return err
	}
	return member(ctx, tx, o.IssuerID, cp.ProjectID, true)
}

func (s *Store) DisposeOrdinaryResume(ctx context.Context, actor, project, machine, key, recoveryID, helperSHA string) (_ OrdinaryResumeDisposalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero OrdinaryResumeDisposalOperation
	if !text(actor, 128) || !text(project, 128) || !text(key, 256) || !commandID.MatchString(machine) || !commandID.MatchString(recoveryID) || !commandHash.MatchString(helperSHA) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return zero, false, err
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, false, err
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine, "recovery_operation_id": recoveryID, "helper_sha256": helperSHA})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "ordinary-resume-disposal:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var existing string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.ordinary-resume-dispose' AND idempotency_key=$2`, project, key).Scan(&existing, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		o, e := readOrdinaryResumeDisposal(ctx, tx, existing)
		if e != nil {
			return zero, false, e
		}
		return o, true, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	var pool, node string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, false, ErrUnauthorized
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return zero, false, err
	}
	if err = bodyRecordOwned(ctx, tx, ownedOrdinaryRecovery, recoveryID, machine, project); err != nil {
		return zero, false, err
	}
	recovery, err := readOrdinaryResumeRecovery(ctx, tx, recoveryID)
	if err != nil {
		return zero, false, err
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, recovery.CheckpointID, machine, project))
	if err != nil {
		return zero, false, ErrConflict
	}
	budget, err := ordinaryRecoveryCopyAllocation(ctx, tx, cp, recovery)
	if err != nil {
		return zero, false, err
	}
	var busy bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_disposals WHERE recovery_operation_id=$1 OR resume_operation_id=$2)`, recoveryID, recovery.Command.Resume.Identity.OperationID).Scan(&busy); err != nil {
		return zero, false, err
	}
	if busy {
		return zero, false, ErrConflict
	}
	operation, err := id()
	if err != nil {
		return zero, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	c := hostruntime.OrdinaryResumeDisposalCommand{Version: 1, OperationID: operation, Recovery: *recovery.Result, HelperSHA256: helperSHA, IssuedAt: now.UTC()}
	if !c.Valid() || c.CopyBudgetMiB() != budget {
		return zero, false, ErrConflict
	}
	o := OrdinaryResumeDisposalOperation{CheckpointID: cp.ID, IssuerID: actor, CopyDiskMiB: budget, Command: c}
	if err = ordinaryDisposalCurrent(ctx, tx, o, cp); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.ordinary-resume-dispose',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	body, _ := json.Marshal(c)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_resume_disposals(operation_id,recovery_operation_id,resume_operation_id,checkpoint_id,issuer_id,copy_disk_mib,command) VALUES($1,$2,$3,$4,$5,$6,$7)`, operation, recoveryID, recovery.Command.Resume.Identity.OperationID, cp.ID, actor, budget, string(body)); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, body); err != nil {
		return zero, false, err
	}
	return o, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.dispose", "machine.checkpoint.ordinary-resume-dispose", project, machine, operation))
}
