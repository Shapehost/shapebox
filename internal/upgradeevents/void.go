// Package upgradeevents records upgrade invalidations within the triggering
// transaction. Callers hold the node row lock and commit the returned events
// together with the triggering action through audit.RecordAndCommit.
package upgradeevents

import (
	"context"
	"database/sql"

	"github.com/shapehost/shapebox/internal/audit"
)

// VoidCordonExit handles both reactivation and the move to drain-only mode.
func VoidCordonExit(ctx context.Context, tx *sql.Tx, node string) ([]audit.Event, error) {
	return invalidate(ctx, tx, node, "maintenance", "uncordoned", nil)
}

// VoidPlacement invalidates outstanding grants when the node receives work.
func VoidPlacement(ctx context.Context, tx *sql.Tx, node string) ([]audit.Event, error) {
	return invalidate(ctx, tx, node, "placement", "placement", nil)
}

// VoidGeneration keeps grants for the new generation. A missing generation
// cannot establish continuity, so it matches no grant.
func VoidGeneration(ctx context.Context, tx *sql.Tx, node string, generation *string) ([]audit.Event, error) {
	return invalidate(ctx, tx, node, "heartbeat", "generation_changed", generation)
}

func invalidate(ctx context.Context, tx *sql.Tx, node, component, reason string, generation *string) ([]audit.Event, error) {
	var events []audit.Event
	rows, err := tx.QueryContext(ctx, `WITH observed AS (SELECT clock_timestamp() AS at),
 invalidated AS (
 UPDATE node_upgrade_outcomes o SET voided_at=observed.at,void_reason=$2
 FROM node_service_upgrades u, observed
 WHERE u.node_id=$1 AND o.node_id=u.node_id AND o.install_receipt_sha256=u.install_receipt_sha256
 AND o.sequence=u.sequence AND o.voided_at IS NULL AND o.expired_at IS NULL AND o.reported_at IS NULL
 AND u.expires_at>observed.at
 AND encode(u.generation_sha256,'hex') IS DISTINCT FROM $3::text
 RETURNING u.envelope_sha256)
 SELECT encode(envelope_sha256,'hex') FROM invalidated ORDER BY envelope_sha256`, node, reason, generation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var digest string
		if err := rows.Scan(&digest); err != nil {
			return nil, err
		}
		events = append(events, audit.System(component, "node.upgrade.voided", audit.OutcomeSucceeded).Target("", node).Reason(reason).With("authorization_sha256", digest))
	}
	return events, rows.Err()
}
