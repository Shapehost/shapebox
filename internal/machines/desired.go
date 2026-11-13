package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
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
