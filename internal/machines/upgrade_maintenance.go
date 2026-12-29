package machines

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// upgradeMaintenanceLock belongs to one caller-owned READ COMMITTED transaction.
// Read the actor's request key in a separate statement after taking the locks.
// A matching replay can return the committed result even if the node has since
// left maintenance. Only a new request needs the current drain assessment.
type upgradeMaintenanceLock struct {
	tx          *sql.Tx
	node        string
	actor       string
	hasCapacity bool
}

func lockUpgradeMaintenance(ctx context.Context, tx *sql.Tx, actor, node string) (upgradeMaintenanceLock, error) {
	var zero upgradeMaintenanceLock
	if !text(actor, 128) || !text(node, 128) {
		return zero, ErrInvalid
	}
	if err := admin(ctx, tx, actor); err != nil {
		return zero, err
	}
	var id string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&id); errors.Is(err, sql.ErrNoRows) {
		return zero, ErrInvalid
	} else if err != nil {
		return zero, err
	}
	err := tx.QueryRowContext(ctx, `SELECT node_id FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	return upgradeMaintenanceLock{tx: tx, node: node, actor: actor, hasCapacity: err == nil}, nil
}

// The session issuer rechecks enrollment, witness and administrator
// freshness before it can record this decision as a policy refusal.
var errUpgradeMaintenancePolicy = fmt.Errorf("maintenance policy: %w", ErrConflict)

// assessNew checks only the class (ii) maintenance prerequisite. The caller
// must separately bind installation, target policy and release evidence.
// Run this after other lock waits and before signing. Never reuse a plan
// returned by another transaction.
func (l upgradeMaintenanceLock) assessNew(ctx context.Context, generation string) (NodeMaintenancePlan, error) {
	var zero NodeMaintenancePlan
	if !l.hasCapacity {
		return zero, &NodeMaintenanceRefusal{Reason: NodeCapacityUnset}
	}
	p, err := readNodeMaintenancePlan(ctx, l.tx, l.node)
	if err != nil {
		return zero, err
	}
	if !p.HeartbeatCurrent || !commandHash.MatchString(generation) || p.ReportedGenerationSHA256 != generation {
		return zero, ErrConflict
	}
	// A blocked drain can also mean ambiguous runtime or checkpoint
	// state. Only classify the reviewed set of maintenance decisions.
	if len(p.Upgrade.Reasons) != 0 {
		for _, reason := range p.Upgrade.Reasons {
			if reason != UpgradeNodeNotCordoned && reason != UpgradeNodeDraining && reason != UpgradeRuntimeNotDrained {
				return zero, ErrConflict
			}
		}
		return zero, errUpgradeMaintenancePolicy
	}
	if !p.Cordoned || p.MaintenanceMode != NodeModeCordoned || !p.RuntimeDrained ||
		!p.Upgrade.Allowed || len(p.Upgrade.Blockers) != 0 {
		return zero, ErrConflict
	}
	// The multi-query assessment may itself have waited. Check the clock
	// again against the locked enrollment. Match the node verifier's
	// minimum certificate lifetime. Validating is the enrollment state,
	// distinct from the inventory's derived Ready and qualification verdict.
	if _, err := l.issueTime(ctx); err != nil {
		return zero, err
	}
	return p, nil
}

// issueTime returns the same server instant used to check liveness and
// certificate validity. Never sign a later timestamp after a lock wait.
func (l upgradeMaintenanceLock) issueTime(ctx context.Context) (time.Time, error) {
	now, _, err := l.issueWindow(ctx)
	return now, err
}

// The node row stays locked through commit, but its heartbeat and
// certificate still age while the issuer waits for the audit head.
// Use the database clock and the same locked row for both boundaries.
func (l upgradeMaintenanceLock) issueWindow(ctx context.Context) (time.Time, time.Time, error) {
	var checked, until time.Time
	err := l.tx.QueryRowContext(ctx, `WITH observed AS (SELECT clock_timestamp() AS checked_at)
		SELECT checked_at,LEAST(last_heartbeat_at+interval '2 minutes',cert_not_after-interval '30 minutes')
		FROM nodes CROSS JOIN observed WHERE id=$1 AND state='Validating' AND revoked_at IS NULL
		AND isfinite(cert_not_before) AND cert_not_before <= checked_at
		AND isfinite(cert_not_after) AND cert_not_after >= checked_at+interval '30 minutes'
		AND last_heartbeat_at <= checked_at
		AND last_heartbeat_at > checked_at-interval '2 minutes'`, l.node).Scan(&checked, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, time.Time{}, ErrConflict
	}
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return checked.UTC(), until.UTC(), nil
}
