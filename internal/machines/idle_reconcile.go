package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// ReconcileIdle evaluates a bounded candidate page. Eligibility is rechecked in
// the same transaction as the existing checkpoint suspend admission.
func (s *Store) ReconcileIdle(ctx context.Context) error {
	rows, e := s.db.QueryContext(ctx, `SELECT p.machine_id,m.project_id FROM machine_idle_policies p JOIN machines m ON m.id=p.machine_id WHERE (p.idle_seconds>0 OR p.max_runtime_seconds>0) AND m.desired_state='running' AND m.observed_state='running' AND m.runtime_started_at IS NOT NULL ORDER BY p.updated_at,p.machine_id LIMIT 64`)
	if e != nil {
		return e
	}
	type candidate struct{ machine, project string }
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if e = rows.Scan(&c.machine, &c.project); e != nil {
			rows.Close()
			return e
		}
		candidates = append(candidates, c)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, c := range candidates {
		if e = ctx.Err(); e != nil {
			return e
		}
		decisionErr := s.reconcileIdleMachine(ctx, c.project, c.machine)
		// Fairness is independent of admission: a rolled-back capacity or
		// authorization refusal must not monopolize the next bounded page.
		if _, e = s.db.ExecContext(ctx, `UPDATE machine_idle_policies SET updated_at=clock_timestamp() WHERE machine_id=$1`, c.machine); e != nil {
			return e
		}
		if decisionErr != nil && decisionErr != ErrConflict && decisionErr != ErrUnauthorized && decisionErr != ErrNoCapacity && decisionErr != ErrQuotaExceeded {
			return decisionErr
		}
	}
	return nil
}
func (s *Store) reconcileIdleMachine(ctx context.Context, project, machine string) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = idleLock(ctx, tx, machine); e != nil {
		return e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return e
	}
	if m.DesiredState != "running" || m.ObservedState != "running" || m.RuntimeStartedAt == nil {
		return nil
	}
	state, e := idleState(ctx, tx, m)
	if e != nil {
		return e
	}
	var now time.Time
	var actor string
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),issuer_id FROM machine_idle_policies WHERE machine_id=$1`, machine).Scan(&now, &actor); e == sql.ErrNoRows {
		return nil
	}
	if e != nil {
		return e
	}
	// Rotate the bounded candidate scan without marking user activity.
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET updated_at=clock_timestamp() WHERE machine_id=$1`, machine); e != nil {
		return e
	}
	reason := ""
	if state.MaxRuntimeDeadline != nil && !now.Before(*state.MaxRuntimeDeadline) {
		reason = "max_runtime"
	} else if state.IdleDeadline != nil && !now.Before(*state.IdleDeadline) && len(state.Leases) == 0 {
		reason = "idle"
	}
	if reason == "" {
		return tx.Commit()
	}
	var stack *HostStackRefusal
	r, replayed, e := s.suspendTx(ctx, tx, actor, project, machine, "idle-suspend:"+m.CurrentOperationID)
	if errors.Is(e, ErrExecJobActive) || errors.As(e, &stack) {
		// A running guest exec job defers idle and max-runtime suspension
		// until it ends; its own runtime is bounded. An unsanctioned host
		// stack (CKP-22) defers it until the stack is restored or
		// re-qualified. Keep the scan rotation.
		return tx.Commit()
	} else if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET suspension_reason=$2 WHERE machine_id=$1`, machine, reason); e != nil {
		return e
	}
	if replayed {
		return tx.Commit()
	}
	// SEC-07: the controller suspends on the policy issuer's behalf, so the
	// actor is the controller and the issuer is named in the details. A held
	// chain head fails this machine's decision with nothing committed; the
	// next pass retries it.
	return audit.RecordAndCommit(ctx, tx, suspendEvent(audit.System(IdleController, "machine.suspend", audit.OutcomeAccepted).Reason(reason), project, machine, r).With("issuer_id", actor))
}

// IdleController is the system actor of the idle and maximum-runtime
// suspensions in the audit log.
const IdleController = "idle_controller"
