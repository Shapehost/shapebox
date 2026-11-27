package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// OrdinaryResumeRecoveryAdmission contains comparisons, not proof that a process
// exited. The helper must independently validate the protected signed source
// provenance and every ownership/resource record before any terminal action.
type OrdinaryResumeRecoveryAdmission struct {
	ResumeOperationID          string                          `json:"resume_operation_id"`
	ResumeCommandSHA256        string                          `json:"resume_command_sha256"`
	ExpectedOwnership          checkpoint.Ownership            `json:"expected_ownership"`
	Prepared                   hostruntime.PersistentOwnership `json:"prepared"`
	Launched                   hostruntime.LaunchedOwnership   `json:"launched"`
	HistoricalHelperSHA256     string                          `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string                          `json:"historical_provenance_sha256"`
	RecoveryHelperSHA256       string                          `json:"recovery_helper_sha256"`
}

type OrdinaryResumeRecoveryOperation struct {
	Result       *hostruntime.OrdinaryResumeRecoveryResult `json:"result,omitempty"`
	CheckpointID string                                    `json:"checkpoint_id"`
	IssuerID     string                                    `json:"-"`
	Command      hostruntime.OrdinaryResumeRecoveryCommand `json:"command"`
}

func readOrdinaryResumeRecovery(ctx context.Context, tx *sql.Tx, operation string) (OrdinaryResumeRecoveryOperation, error) {
	var out OrdinaryResumeRecoveryOperation
	var raw, attempt, terminal []byte
	var commandSHA, resumeID string
	err := tx.QueryRowContext(ctx, `SELECT r.checkpoint_id,r.issuer_id,r.command,r.command_sha256,r.resume_operation_id,a.command,r.result FROM checkpoint_ordinary_resume_recoveries r JOIN checkpoint_resume_attempts a ON a.operation_id=r.resume_operation_id AND a.checkpoint_id=r.checkpoint_id WHERE r.operation_id=$1`, operation).Scan(&out.CheckpointID, &out.IssuerID, &raw, &commandSHA, &resumeID, &attempt, &terminal)
	if err != nil {
		return out, err
	}
	var original Command
	if json.Unmarshal(raw, &out.Command) != nil || json.Unmarshal(attempt, &original) != nil || !out.Command.Valid() || !original.Valid() || original.Version != 5 || original.CheckpointResume == nil || out.Command.OperationID != operation || out.Command.SHA256() != commandSHA || out.Command.Resume.Identity.OperationID != resumeID || out.Command.Resume.Manifest.CheckpointID != out.CheckpointID || !sameCheckpointJSON(out.Command.Resume, original.CheckpointResume) {
		return out, ErrConflict
	}
	if len(terminal) > 0 {
		var result hostruntime.OrdinaryResumeRecoveryResult
		if json.Unmarshal(terminal, &result) != nil || !result.ValidFor(out.Command) {
			return out, ErrConflict
		}
		out.Result = &result
	}
	return out, nil
}

// Admission fences future original grants and late completion; it
// does not cancel already-running work, manufacture an exit, or release holds.
func (s *Store) requestOrdinaryResumeRecovery(ctx context.Context, actor, project, machine, key string, in OrdinaryResumeRecoveryAdmission) (OrdinaryResumeRecoveryOperation, bool, error) {
	var zero OrdinaryResumeRecoveryOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || !commandID.MatchString(in.ResumeOperationID) || !commandHash.MatchString(in.ResumeCommandSHA256) || !commandHash.MatchString(in.HistoricalHelperSHA256) || !commandHash.MatchString(in.HistoricalProvenanceSHA256) || !commandHash.MatchString(in.RecoveryHelperSHA256) || in.Prepared.Validate() != nil || in.Launched.Validate(in.Prepared) != nil {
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
	raw, err := json.Marshal(struct {
		Machine string `json:"machine_id"`
		OrdinaryResumeRecoveryAdmission
	}{machine, in})
	if err != nil || len(raw) > 65536 {
		return zero, false, ErrInvalid
	}
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "ordinary-resume-recovery:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.ordinary-resume-recovery' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := readOrdinaryResumeRecovery(ctx, tx, old)
		if e != nil {
			return zero, false, e
		}
		return out, true, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	// Match checkpointNode's lock order so admission and original completion
	// serialize on the same quota/node/machine/checkpoint rows.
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
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND resume_operation_id=$2 FOR UPDATE`, machine, in.ResumeOperationID))
	if err != nil {
		return zero, false, ErrConflict
	}
	if r.State != "resuming" || r.ProjectID != project || r.NodeID != node || r.RefusalObservation != nil || r.ResumeRetirementCommand != nil || r.AbortCommand != nil {
		return zero, false, ErrConflict
	}
	if _, err = checkpointPrelaunchCurrent(ctx, tx, r); err != nil {
		return zero, false, err
	}
	var attempt []byte
	var receipt []byte
	var additional int64
	if err = tx.QueryRowContext(ctx, `SELECT command,resume_receipt,additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2 AND project_id=$3 AND machine_id=$4 AND node_id=$5 FOR UPDATE`, in.ResumeOperationID, r.ID, project, machine, node).Scan(&attempt, &receipt, &additional); err != nil {
		return zero, false, err
	}
	var original Command
	var artifacts hostruntime.RuntimeArtifacts
	if json.Unmarshal(attempt, &original) != nil || !original.Valid() || !sameCheckpointJSON(original, r.ResumeCommand) || original.SHA256() != in.ResumeCommandSHA256 || original.CheckpointResume == nil || original.CheckpointResume.Version != 1 || len(receipt) != 0 || additional != 0 || json.Unmarshal(original.Artifacts, &artifacts) != nil || artifacts.Helper != in.HistoricalHelperSHA256 || in.ExpectedOwnership.SourceExit == nil || *in.ExpectedOwnership.SourceExit != r.SuspendReceipt.SourceExit {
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
	now = now.UTC()
	command := hostruntime.OrdinaryResumeRecoveryCommand{Version: 1, OperationID: operation, Resume: *original.CheckpointResume, ExpectedOwnership: in.ExpectedOwnership, Prepared: in.Prepared, Launched: in.Launched, HistoricalHelperSHA256: in.HistoricalHelperSHA256, HistoricalProvenanceSHA256: in.HistoricalProvenanceSHA256, RecoveryHelperSHA256: in.RecoveryHelperSHA256, IssuedAt: now, NotBefore: now.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
	if !command.Valid() {
		return zero, false, ErrConflict
	}
	body, err := json.Marshal(command)
	if err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.ordinary-resume-recovery',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_resume_recoveries(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,command) VALUES($1,$2,$3,$4,$5,$6)`, operation, in.ResumeOperationID, r.ID, actor, command.SHA256(), string(body)); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='resume_recovering' WHERE id=$1`, r.ID); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, body); err != nil {
		return zero, false, err
	}
	return OrdinaryResumeRecoveryOperation{CheckpointID: r.ID, IssuerID: actor, Command: command}, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.repair", "machine.checkpoint.ordinary-resume-recovery", project, machine, operation))
}

// RequestOrdinaryResumeRecovery admits only a fenced recovery operation; the
// signed prepare/execute delivery must independently establish terminal proof.
func (s *Store) RequestOrdinaryResumeRecovery(ctx context.Context, actor, project, machine, key string, in OrdinaryResumeRecoveryAdmission) (_ OrdinaryResumeRecoveryOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestOrdinaryResumeRecovery(ctx, actor, project, machine, key, in)
}
