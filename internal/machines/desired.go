package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type DesiredState struct {
	CurrentOperationID string `json:"current_operation_id,omitempty"`
	OperationID        string `json:"operation_id"`
	CommandSHA256      string `json:"command_sha256"`
	MachineID          string `json:"machine_id"`
	AssignmentID       string `json:"assignment_id"`
	NodeID             string `json:"node_id"`
	DesiredState       string `json:"desired_state"`
	DesiredRevision    int64  `json:"desired_revision"`
	StopOperationID    string `json:"stop_operation_id,omitempty"`
	DeleteOperationID  string `json:"delete_operation_id,omitempty"`
}

func (s *Store) Desired(ctx context.Context, leaf *x509.Certificate, operation, hash string) (DesiredState, error) {
	var out DesiredState
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return out, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return out, e
	}
	c, e := loadCommand(ctx, tx, node, operation)
	if e != nil {
		return out, e
	}
	if c.SHA256() != hash {
		return out, ErrConflict
	}
	e = tx.QueryRowContext(ctx, `SELECT i.operation_id,r.command_sha256,m.id,i.assignment_id,i.node_id,CASE WHEN i.operation_id=m.current_operation_id THEN m.desired_state ELSE 'superseded' END,m.desired_revision,COALESCE(s.operation_id,''),COALESCE(d.operation_id,''),m.current_operation_id FROM machine_incarnations i JOIN machines m ON m.id=i.machine_id JOIN machine_command_receipts r ON r.operation_id=i.operation_id AND r.node_id=i.node_id AND r.assignment_id=i.assignment_id LEFT JOIN machine_stops s ON s.create_operation_id=i.operation_id LEFT JOIN machine_deletions d ON d.create_operation_id=i.operation_id WHERE m.id=$1 AND i.node_id=$2 AND i.operation_id=$3`, c.MachineID, node, operation).Scan(&out.OperationID, &out.CommandSHA256, &out.MachineID, &out.AssignmentID, &out.NodeID, &out.DesiredState, &out.DesiredRevision, &out.StopOperationID, &out.DeleteOperationID, &out.CurrentOperationID)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrConflict
	}
	if e != nil {
		return out, e
	}
	if out.CommandSHA256 != hash || out.AssignmentID != c.AssignmentID {
		return out, ErrConflict
	}
	// Completed typed checkpoint deletion has no ordinary deletion operation.
	if out.DesiredState == "deleted" && out.DeleteOperationID == "" {
		var rawCommand, rawReceipt []byte
		var cleanupOperation, anchorID string
		e = tx.QueryRowContext(ctx, `SELECT k.cleanup_command,k.cleanup_receipt,k.cleanup_operation_id,k.id FROM machine_checkpoints k JOIN operations o ON o.id=k.cleanup_operation_id JOIN machines m ON m.id=k.machine_id WHERE k.machine_id=$1 AND k.node_id=$2 AND k.state='retired' AND k.cleanup_receipt IS NOT NULL AND o.status='succeeded' AND m.observed_state='deleted' AND m.current_operation_id=$3 AND NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=m.id AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations cr JOIN machine_checkpoints ck ON ck.id=cr.checkpoint_id WHERE ck.machine_id=m.id AND cr.released_at IS NULL)`, c.MachineID, node, c.OperationID).Scan(&rawCommand, &rawReceipt, &cleanupOperation, &anchorID)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return out, e
		}
		if e == nil {
			var command hostruntime.CheckpointCleanupCommand
			var receipt hostruntime.CheckpointCleanupResult
			if json.Unmarshal(rawCommand, &command) != nil || json.Unmarshal(rawReceipt, &receipt) != nil || !receipt.ValidFor(command) || command.OperationID != cleanupOperation || command.MachineID != c.MachineID || command.NodeID != node {
				return out, ErrConflict
			}
			anchor, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, anchorID))
			if err != nil {
				return out, err
			}
			if current, hash := checkpointCleanupMachineCommand(anchor, command); current != c.OperationID || hash != c.SHA256() {
				return out, ErrConflict
			}
			out.DesiredState = "superseded"
		}
	}
	if c.Version == 4 {
		var aborted bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM publication_restore_aborts WHERE operation_id=$1 AND machine_id=$2 AND released_at IS NOT NULL)`, c.OperationID, c.MachineID).Scan(&aborted); e != nil {
			return out, e
		}
		if aborted {
			out.DesiredState = "superseded"
		}
	}
	return out, tx.Commit()
}

// LifecyclePriority is a scheduling hint, never execution authority. Each selected
// assignment still needs its durable local receipt and fresh operation grant.
func (s *Store) LifecyclePriority(ctx context.Context, leaf *x509.Certificate, after string) ([]string, error) {
	if after != "" && !commandID.MatchString(after) {
		return nil, ErrInvalid
	}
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
	rows, e := tx.QueryContext(ctx, `SELECT i.operation_id FROM machines m JOIN machine_incarnations i ON i.operation_id=m.current_operation_id JOIN machine_command_receipts r ON r.operation_id=i.operation_id AND r.node_id=i.node_id AND r.assignment_id=i.assignment_id WHERE i.node_id=$1 AND ((m.desired_state='stopped' AND EXISTS(SELECT 1 FROM machine_stops s WHERE s.create_operation_id=i.operation_id AND s.completed_at IS NULL)) OR (m.desired_state='deleted' AND EXISTS(SELECT 1 FROM machine_deletions d WHERE d.create_operation_id=i.operation_id AND d.completed_at IS NULL))) ORDER BY (i.operation_id <= $2),i.operation_id LIMIT 32`, node, after)
	if e != nil {
		return nil, e
	}
	out := []string{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	return out, tx.Commit()
}

func checkpointCleanupCurrentHash(c hostruntime.CheckpointCleanupCommand) string {
	switch {
	case c.ContainedRecovery != nil:
		return c.ContainedRecovery.Command.Cold.SHA256()
	case c.LaunchRecovery != nil:
		return c.LaunchRecovery.Command.Cold.SHA256()
	case c.Disposal != nil:
		return c.Disposal.Command.Cold.SHA256()
	case c.Cold != nil:
		return c.Cold.Command.SHA256()
	case c.Abort != nil:
		return c.Abort.Command.Resume.SHA256()
	default:
		return c.StartCommandSHA256
	}
}
