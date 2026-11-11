package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
)

type DesiredState struct {
	OperationID       string `json:"operation_id"`
	CommandSHA256     string `json:"command_sha256"`
	MachineID         string `json:"machine_id"`
	AssignmentID      string `json:"assignment_id"`
	NodeID            string `json:"node_id"`
	DesiredState      string `json:"desired_state"`
	DesiredRevision   int64  `json:"desired_revision"`
	StopOperationID   string `json:"stop_operation_id,omitempty"`
	DeleteOperationID string `json:"delete_operation_id,omitempty"`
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
	e = tx.QueryRowContext(ctx, `SELECT m.operation_id,r.command_sha256,m.id,m.assignment_id,m.node_id,m.desired_state,m.desired_revision,COALESCE(s.operation_id,''),COALESCE(d.operation_id,'') FROM machines m JOIN machine_command_receipts r ON r.operation_id=m.operation_id AND r.node_id=m.node_id AND r.assignment_id=m.assignment_id LEFT JOIN machine_stops s ON s.machine_id=m.id LEFT JOIN machine_deletions d ON d.machine_id=m.id WHERE m.id=$1 AND m.node_id=$2 AND m.operation_id=$3`, c.MachineID, node, operation).Scan(&out.OperationID, &out.CommandSHA256, &out.MachineID, &out.AssignmentID, &out.NodeID, &out.DesiredState, &out.DesiredRevision, &out.StopOperationID, &out.DeleteOperationID)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrConflict
	}
	if e != nil {
		return out, e
	}
	if out.CommandSHA256 != hash || out.AssignmentID != c.AssignmentID {
		return out, ErrConflict
	}
	return out, tx.Commit()
}
