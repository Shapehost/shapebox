package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type TransitionCleanupOperation struct {
	CheckpointID string                               `json:"checkpoint_id"`
	IssuerID     string                               `json:"-"`
	Command      hostruntime.TransitionCleanupCommand `json:"command"`
	Result       *hostruntime.TransitionCleanupResult `json:"result,omitempty"`
}

func readTransitionCleanup(ctx context.Context, tx *sql.Tx, operation string) (TransitionCleanupOperation, error) {
	var out TransitionCleanupOperation
	var raw, result []byte
	err := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,l.issuer_id,l.command,l.result FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=$1 AND l.kind='cleanup'`, operation).Scan(&out.CheckpointID, &out.IssuerID, &raw, &result)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.Valid() || out.Command.OperationID != operation {
		return out, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &out.Result) != nil || out.Result == nil || !out.Result.ValidFor(out.Command)) {
		return out, ErrConflict
	}
	return out, nil
}
func (s *Store) requestTransitionCleanup(ctx context.Context, actor, project, machine, key string) (TransitionCleanupOperation, bool, error) {
	var empty TransitionCleanupOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, false, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return empty, false, err
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return empty, false, err
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return empty, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-cleanup:"+project+":"+key); err != nil {
		return empty, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-cleanup' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(oldHash, hash[:]) {
			return empty, false, ErrConflict
		}
		out, err := readTransitionCleanup(ctx, tx, old)
		if err != nil {
			return empty, false, err
		}
		return confirmedRelease(out, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return empty, false, err
	}
	var pool, node string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return empty, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return empty, false, ErrUnauthorized
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return empty, false, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if err != nil {
		return empty, false, err
	}
	current, err := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if err != nil || !current.Valid() {
		return empty, false, ErrConflict
	}
	var authorized bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN project_quotas q ON q.project_id=$1 JOIN machine_reservations h ON h.machine_id=$4 WHERE n.id=$2 AND n.pool=q.pool AND n.reported_generation=$3 AND n.revoked_at IS NULL AND h.released_at IS NULL AND h.disk_released_at IS NULL AND EXISTS(SELECT 1 FROM machines m WHERE m.id=$4 AND m.node_generation_sha256=$3))`, project, node, current.NodeGeneration, machine).Scan(&authorized); err != nil || !authorized {
		return empty, false, ErrConflict
	}
	if m.AssignmentID != current.AssignmentID || m.Generation != current.Generation {
		return empty, false, ErrConflict
	}
	var files bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, machine).Scan(&files); err != nil {
		return empty, false, err
	}
	if files {
		return empty, false, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 ORDER BY id FOR UPDATE`, machine)
	if err != nil {
		return empty, false, err
	}
	var checkpoints []CheckpointOperation
	for rows.Next() {
		cp, err := scanCheckpoint(rows)
		if err != nil {
			rows.Close()
			return empty, false, err
		}
		checkpoints = append(checkpoints, cp)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return empty, false, err
	}
	command := hostruntime.TransitionCleanupCommand{Version: 1, MachineID: machine, NodeID: node, NodeGenerationSHA256: current.NodeGeneration, StartOperationID: current.OperationID, StartCommandSHA256: current.SHA256()}
	var anchor CheckpointOperation
	var latest int64
	currentTerminal := false
	for _, cp := range checkpoints {
		// CKP-105 S4: a settled suspend abort published nothing and holds
		// nothing; it pins no checkpoint.
		if cp.State == "suspend_aborted" {
			continue
		}
		if cp.SuspendReceipt == nil {
			return empty, false, ErrConflict
		}
		switch cp.State {
		case "suspended", "running", "retired", "resume_retryable", "transition_running", "transition_terminal":
		default:
			return empty, false, ErrConflict
		}
		source := cp.SuspendReceipt.Manifest.Source
		if command.ProfileSHA256 == "" {
			command.ProfileSHA256 = source.ProfileSHA256
			command.DiskOwnerOperationID = source.DiskOwnerOperationID
		}
		if command.ProfileSHA256 != source.ProfileSHA256 || command.DiskOwnerOperationID != source.DiskOwnerOperationID {
			return empty, false, ErrConflict
		}
		command.Checkpoints = append(command.Checkpoints, hostruntime.CheckpointPin{CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256()})
		refs, err := checkpointDisposalReferences(ctx, tx, cp)
		if err != nil {
			return empty, false, err
		}
		command.ResumeDisposals = append(command.ResumeDisposals, refs...)
		if cp.ResumeCommand != nil && cp.ResumeCommand.CheckpointTransition != nil {
			edge, err := transitionCleanupEdge(ctx, tx, cp)
			if err != nil {
				return empty, false, err
			}
			command.Transitions = append(command.Transitions, edge)
			if edge.Resume.Identity.MachineGeneration > latest {
				latest = edge.Resume.Identity.MachineGeneration
				anchor = cp
			}
			if cp.ResumeCommand.OperationID == current.OperationID {
				currentTerminal = true
				if edge.Ownership.ResumeExit == nil {
					command.StartOperationID = source.StartOperationID
					command.StartCommandSHA256 = source.StartCommandSHA256
				}
			}
		}
	}
	if anchor.ID == "" || anchor.ResumeCommand.NodeGeneration != current.NodeGeneration {
		return empty, false, ErrConflict
	}
	if !currentTerminal && !((m.DesiredState == "stopped" && m.ObservedState == "stopped") || (m.DesiredState == "suspended" && m.ObservedState == "suspended")) {
		return empty, false, ErrConflict
	}
	operation, err := id()
	if err != nil {
		return empty, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return empty, false, err
	}
	command.OperationID = operation
	command.IssuedAt = now.UTC()
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-cleanup',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return empty, false, err
	}
	body, _ := json.Marshal(command)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES($1,$2,'cleanup',$3,$4)`, operation, anchor.ResumeCommand.OperationID, actor, string(body)); err != nil {
		return empty, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='transition_cleaning' WHERE id=$1`, anchor.ID); err != nil {
		return empty, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machines SET desired_state='deleted',desired_revision=desired_revision+1 WHERE id=$1`, machine); err != nil {
		return empty, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, body); err != nil {
		return empty, false, err
	}
	return confirmedRelease(TransitionCleanupOperation{CheckpointID: anchor.ID, IssuerID: actor, Command: command}, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.transition", "machine.checkpoint-transition-cleanup", project, machine, operation)))
}
