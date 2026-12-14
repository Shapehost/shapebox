package machines

import (
	"context"
	"database/sql"
	"errors"
)

// RebootCollectionStatus is the control plane's recorded outcome. It carries
// no helper command, registration, storage inventory or execution receipt.
type RebootCollectionStatus struct {
	ProjectID   string `json:"project_id"`
	MachineID   string `json:"machine_id"`
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

// RebootCollectionStatus reads one consistent snapshot while holding the
// caller's membership. The result is informational, never authority to retry.
func (s *Store) RebootCollectionStatus(ctx context.Context, actor, project, machine, operation string) (RebootCollectionStatus, error) {
	var empty RebootCollectionStatus
	if !commandID.MatchString(machine) || !commandID.MatchString(operation) {
		return empty, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if err := member(ctx, tx, actor, project, false); err != nil {
		return empty, err
	}
	var status string
	var completed, matched bool
	err = tx.QueryRowContext(ctx, `
 SELECT o.status,c.completed_at IS NOT NULL,
 COALESCE(o.observed_state->>'operation_id'=c.operation_id
 AND o.observed_state->>'command_sha256'=c.command_sha256
 AND o.observed_state->>'result_sha256'=c.result_sha256,false)
 FROM machine_reboot_collections c
 JOIN operations o ON o.id=c.operation_id AND o.project_id=c.project_id
 JOIN machines m ON m.id=c.machine_id AND m.project_id=c.project_id
 WHERE c.project_id=$1 AND c.machine_id=$2 AND c.operation_id=$3
 AND o.action='machine.reboot.collect' AND o.desired_state->>'machine_id'=c.machine_id`, project, machine, operation).Scan(&status, &completed, &matched)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if err != nil {
		return empty, err
	}
	if !(status == "running" && !completed || status == "succeeded" && completed && matched) {
		return empty, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	return RebootCollectionStatus{ProjectID: project, MachineID: machine, OperationID: operation, Status: status}, nil
}
