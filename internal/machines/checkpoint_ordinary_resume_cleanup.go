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

type OrdinaryResumeCleanupAdmission struct {
	DisposalOperationID string `json:"disposal_operation_id"`
	HelperSHA256        string `json:"helper_sha256"`
}

type OrdinaryResumeCleanupOperation struct {
	LastIssuedExecutionSHA256 string                                   `json:"last_issued_execution_sha256,omitempty"`
	CheckpointID              string                                   `json:"checkpoint_id"`
	IssuerID                  string                                   `json:"-"`
	Amounts                   hostruntime.OrdinaryResumeCleanupAmounts `json:"amounts"`
	Command                   hostruntime.OrdinaryResumeCleanupCommand `json:"command"`
	Result                    *hostruntime.OrdinaryResumeCleanupResult `json:"result,omitempty"`
}

func readOrdinaryResumeCleanup(ctx context.Context, tx *sql.Tx, operation string) (OrdinaryResumeCleanupOperation, error) {
	var o OrdinaryResumeCleanupOperation
	var raw, result, amounts []byte
	var disposalID, resumeID string
	err := tx.QueryRowContext(ctx, `SELECT checkpoint_id,issuer_id,amounts,command,result,disposal_operation_id,resume_operation_id,COALESCE((SELECT execution_sha256 FROM checkpoint_ordinary_cleanup_grants g WHERE g.operation_id=checkpoint_ordinary_resume_cleanups.operation_id ORDER BY sequence DESC LIMIT 1),'') FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, operation).Scan(&o.CheckpointID, &o.IssuerID, &amounts, &raw, &result, &disposalID, &resumeID, &o.LastIssuedExecutionSHA256)
	if err != nil {
		return o, err
	}
	if json.Unmarshal(raw, &o.Command) != nil || !o.Command.Valid() || o.Command.OperationID != operation || o.Command.Disposal.Command.OperationID != disposalID || o.Command.Disposal.Command.Recovery.Command.Resume.Identity.OperationID != resumeID || o.Command.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID != o.CheckpointID || json.Unmarshal(amounts, &o.Amounts) != nil || !o.Amounts.ValidFor(o.Command) {
		return o, ErrConflict
	}
	d, err := readOrdinaryResumeDisposal(ctx, tx, disposalID)
	if err != nil {
		return o, err
	}
	if d.Result == nil || d.Result.SHA256() != o.Command.Disposal.SHA256() {
		return o, ErrConflict
	}
	if len(result) > 0 {
		var r hostruntime.OrdinaryResumeCleanupResult
		if json.Unmarshal(result, &r) != nil || !r.ValidFor(o.Command) || r.Removed != o.Amounts {
			return o, ErrConflict
		}
		o.Result = &r
	}
	return o, nil
}
func ordinaryCleanupNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (OrdinaryResumeCleanupOperation, CheckpointOperation, error) {
	o, err := readOrdinaryResumeCleanup(ctx, tx, operation)
	if err != nil {
		return o, CheckpointOperation{}, nodeRecord(err)
	}
	cp, err := checkpointNode(ctx, tx, leaf, o.CheckpointID)
	return o, cp, err
}
func ordinaryCleanupCurrent(ctx context.Context, tx *sql.Tx, o OrdinaryResumeCleanupOperation, cp CheckpointOperation) error {
	if o.Result != nil {
		return ErrConflict
	}
	chain, amounts, err := ordinaryCleanupAllocation(ctx, tx, cp, o.Command.Disposal)
	if err != nil {
		return err
	}
	pins, hash, err := ordinaryCleanupChainPins(chain)
	if err != nil {
		return err
	}
	if !sameCheckpointJSON(pins, o.Command.Checkpoints) || hash != o.Command.ChainSHA256 || amounts != o.Amounts || chain.Source.OperationID != o.Command.StartOperationID || chain.Source.SHA256() != o.Command.StartCommandSHA256 {
		return ErrConflict
	}
	return nil
}
func ordinaryCleanupIssuer(ctx context.Context, tx *sql.Tx, o OrdinaryResumeCleanupOperation, cp CheckpointOperation) error {
	if err := admin(ctx, tx, o.IssuerID); err != nil {
		return err
	}
	return member(ctx, tx, o.IssuerID, cp.ProjectID, true)
}

func (s *Store) CleanupOrdinaryResume(ctx context.Context, actor, project, machine, key, disposalID, helperSHA string) (_ OrdinaryResumeCleanupOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero OrdinaryResumeCleanupOperation
	if !text(actor, 128) || !text(project, 128) || !text(key, 256) || !commandID.MatchString(machine) || !commandID.MatchString(disposalID) || !commandHash.MatchString(helperSHA) {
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
	raw, _ := json.Marshal(map[string]string{"machine_id": machine, "disposal_operation_id": disposalID, "helper_sha256": helperSHA})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "ordinary-resume-cleanup:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var existing string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.ordinary-resume-cleanup' AND idempotency_key=$2`, project, key).Scan(&existing, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		o, e := readOrdinaryResumeCleanup(ctx, tx, existing)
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
	if err = bodyRecordOwned(ctx, tx, ownedOrdinaryDisposal, disposalID, machine, project); err != nil {
		return zero, false, err
	}
	disposal, err := readOrdinaryResumeDisposal(ctx, tx, disposalID)
	if err != nil {
		return zero, false, err
	}
	if disposal.Result == nil {
		return zero, false, ErrConflict
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, disposal.CheckpointID, machine, project))
	if err != nil {
		return zero, false, ErrConflict
	}
	chain, amounts, err := ordinaryCleanupAllocation(ctx, tx, cp, *disposal.Result)
	if err != nil {
		return zero, false, err
	}
	pins, chainHash, err := ordinaryCleanupChainPins(chain)
	if err != nil {
		return zero, false, err
	}
	var busy bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups WHERE disposal_operation_id=$1 OR resume_operation_id=$2)`, disposalID, disposal.Command.Recovery.Command.Resume.Identity.OperationID).Scan(&busy); err != nil {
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
	c := hostruntime.OrdinaryResumeCleanupCommand{Version: 1, OperationID: operation, Disposal: *disposal.Result, HelperSHA256: helperSHA, IssuedAt: now.UTC(), StartOperationID: chain.Source.OperationID, StartCommandSHA256: chain.Source.SHA256(), DiskOwnerOperationID: disposal.Command.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: disposal.Command.Recovery.Command.Resume.Manifest.Source.ProfileSHA256, Checkpoints: pins, ChainSHA256: chainHash}
	if !c.Valid() || !amounts.ValidFor(c) {
		return zero, false, ErrConflict
	}
	o := OrdinaryResumeCleanupOperation{CheckpointID: cp.ID, IssuerID: actor, Amounts: amounts, Command: c}
	if err = ordinaryCleanupCurrent(ctx, tx, o, cp); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.ordinary-resume-cleanup',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	body, _ := json.Marshal(c)
	amountBody, _ := json.Marshal(amounts)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_resume_cleanups(operation_id,disposal_operation_id,resume_operation_id,checkpoint_id,issuer_id,amounts,command) VALUES($1,$2,$3,$4,$5,$6,$7)`, operation, disposalID, disposal.Command.Recovery.Command.Resume.Identity.OperationID, cp.ID, actor, string(amountBody), string(body)); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, body); err != nil {
		return zero, false, err
	}
	return o, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.dispose", "machine.checkpoint.ordinary-resume-cleanup", project, machine, operation))
}
