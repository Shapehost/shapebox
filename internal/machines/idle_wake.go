package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// A wake includes a provisional resume command until the transaction commits.
func confirmedWake(result WakeResult, err error) (WakeResult, error) {
	if err != nil {
		return WakeResult{}, err
	}
	return result, nil
}

func (s *Store) Wake(ctx context.Context, p auth.Principal, project, machine string) (WakeResult, error) {
	return s.wake(ctx, p, project, machine, nil)
}

func (s *Store) wake(ctx context.Context, p auth.Principal, project, machine string, preview *customerWake) (WakeResult, error) {
	var z WakeResult
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return WakeResult{}, e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return WakeResult{}, e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return WakeResult{}, e
	}
	var deadline time.Time
	if preview != nil {
		deadline, e = preview.validate(ctx, tx, p, project, machine, m.DesiredState == "running" && m.ObservedState == "running")
		if e != nil {
			return WakeResult{}, e
		}
	}
	check := func() (time.Time, time.Time, error) {
		checked, expires, err := idleSessionWindow(ctx, tx, p)
		if err == nil && preview != nil && !checked.Before(deadline) {
			err = ErrConflict
		}
		return checked, expires, err
	}
	finish := func() (WakeResult, error) {
		if preview != nil {
			if _, _, err := check(); err != nil {
				return WakeResult{}, err
			}
		}
		return confirmedWake(z, tx.Commit())
	}
	z.Machine = m
	if m.DesiredState == "running" && m.ObservedState == "running" {
		z.Status = "running"
		return finish()
	}
	var reason string
	var cid, operation sql.NullString
	e = tx.QueryRowContext(ctx, `SELECT suspension_reason,wake_checkpoint_id,wake_operation_id FROM machine_idle_policies WHERE machine_id=$1`, machine).Scan(&reason, &cid, &operation)
	if e != nil && e != sql.ErrNoRows {
		return WakeResult{}, e
	}
	if m.DesiredState == "running" && m.ObservedState == "resuming" {
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND resume_operation_id=$2 AND state='resuming'`, machine, m.CurrentOperationID))
		if e != nil {
			return WakeResult{}, e
		}
		if r.ResumeCommand == nil || r.ResumeCommand.OperationID != m.CurrentOperationID || r.ResumeCommand.Generation != m.Generation {
			return WakeResult{}, ErrConflict
		}
		z.Status = "resuming"
		z.Checkpoint = &r
		return finish()
	}
	if reason != "idle" {
		z.Status = "resume_required"
		return finish()
	}
	if m.DesiredState != "suspended" || m.ObservedState != "suspended" {
		return WakeResult{}, ErrConflict
	}
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE machine_id=$1 AND state='suspended'`, machine).Scan(&checkpointID); e != nil {
		return WakeResult{}, e
	}
	r, replayed, e := s.resumeTx(ctx, tx, p.User.ID, project, machine, "idle-wake:"+checkpointID, false)
	if errors.Is(e, ErrNoCapacity) || errors.Is(e, ErrQuotaExceeded) {
		// Even a refusal can have waited for a capacity row.
		if _, _, err := check(); err != nil {
			return WakeResult{}, err
		}
		z.Status = "capacity_unavailable"
		return z, nil
	}
	if e != nil {
		return WakeResult{}, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET wake_checkpoint_id=$2,wake_operation_id=$3 WHERE machine_id=$1`, machine, checkpointID, r.ResumeCommand.OperationID); e != nil {
		return WakeResult{}, e
	}
	z.Machine, e = idleMachine(ctx, tx, project, machine)
	if e != nil {
		return WakeResult{}, e
	}
	z.Status = "resuming"
	z.Checkpoint = &r
	// Resume admission can itself wait for quota, node and capacity locks.
	checked, expires, err := check()
	if err != nil {
		return WakeResult{}, err
	}
	if replayed {
		return finish()
	}
	// SEC-07: the wake is a resume by the user whose access triggered it,
	// under the session that authorized the access.
	// The audit head can block after admission. Preserve the reason for
	// the earliest deadline, giving session expiry precedence on ties.
	windowErr := ErrUnauthorized
	if preview != nil && deadline.Before(expires) {
		expires = deadline
		windowErr = ErrConflict
	}
	event := resumeEvent(p.User.ID, project, machine, r).Authn(audit.AuthnSession, p.SessionID).Reason("wake")
	err = audit.RecordAndCommit(ctx, tx, event.WithCommitWindow(checked, expires))
	if errors.Is(err, audit.ErrCommitWindow) {
		return WakeResult{}, windowErr
	}
	return confirmedWake(z, err)
}
