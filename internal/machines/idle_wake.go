package machines

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/auth"
)

func (s *Store) Wake(ctx context.Context, p auth.Principal, project, machine string) (WakeResult, error) {
	var z WakeResult
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	if e = idlePrincipal(ctx, tx, p, project); e != nil {
		return z, e
	}
	if e = idleLock(ctx, tx, machine); e != nil {
		return z, e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return z, e
	}
	z.Machine = m
	if m.DesiredState == "running" && m.ObservedState == "running" {
		z.Status = "running"
		return z, tx.Commit()
	}
	var reason string
	var cid, operation sql.NullString
	e = tx.QueryRowContext(ctx, `SELECT suspension_reason,wake_checkpoint_id,wake_operation_id FROM machine_idle_policies WHERE machine_id=$1`, machine).Scan(&reason, &cid, &operation)
	if e != nil && e != sql.ErrNoRows {
		return z, e
	}
	if m.DesiredState == "running" && m.ObservedState == "resuming" {
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND resume_operation_id=$2 AND state='resuming'`, machine, m.CurrentOperationID))
		if e != nil {
			return z, e
		}
		if r.ResumeCommand == nil || r.ResumeCommand.OperationID != m.CurrentOperationID || r.ResumeCommand.Generation != m.Generation {
			return z, ErrConflict
		}
		z.Status = "resuming"
		z.Checkpoint = &r
		return z, tx.Commit()
	}
	if reason != "idle" {
		z.Status = "resume_required"
		return z, tx.Commit()
	}
	if m.DesiredState != "suspended" || m.ObservedState != "suspended" {
		return z, ErrConflict
	}
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE machine_id=$1 AND state='suspended'`, machine).Scan(&checkpointID); e != nil {
		return z, e
	}
	r, replayed, e := s.resumeTx(ctx, tx, p.User.ID, project, machine, "idle-wake:"+checkpointID, false)
	if errors.Is(e, ErrNoCapacity) || errors.Is(e, ErrQuotaExceeded) {
		z.Status = "capacity_unavailable"
		return z, nil
	}
	if e != nil {
		return z, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET wake_checkpoint_id=$2,wake_operation_id=$3 WHERE machine_id=$1`, machine, checkpointID, r.ResumeCommand.OperationID); e != nil {
		return z, e
	}
	z.Machine, e = idleMachine(ctx, tx, project, machine)
	if e != nil {
		return z, e
	}
	z.Status = "resuming"
	z.Checkpoint = &r
	if replayed {
		return z, tx.Commit()
	}
	// SEC-07: the wake is a resume by the user whose access triggered it,
	// under the session that authorized the access.
	return z, audit.RecordAndCommit(ctx, tx, resumeEvent(p.User.ID, project, machine, r).Authn(audit.AuthnSession, p.SessionID).Reason("wake"))
}
