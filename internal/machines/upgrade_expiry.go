package machines

import (
	"context"

	"github.com/shapehost/shapebox/internal/audit"
)

// ExpireUpgrades records elapsed, unused authorizations. The signed deadline
// is enforced by the node independently of this worker. Serialize with
// issuance and invalidations on the node, skipping busy nodes until next pass.
func (s *Store) ExpireUpgrades(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `WITH candidates AS MATERIALIZED (
 SELECT u.node_id,u.install_receipt_sha256,u.sequence,u.grant_id,u.expires_at,u.envelope_sha256
 FROM node_service_upgrades u
 JOIN node_upgrade_outcomes o USING(node_id,install_receipt_sha256,sequence)
 JOIN nodes n ON n.id=u.node_id
 WHERE u.expires_at<=statement_timestamp() AND o.expired_at IS NULL
 AND o.voided_at IS NULL AND o.reported_at IS NULL
 ORDER BY u.expires_at,u.grant_id LIMIT 64 FOR UPDATE OF n SKIP LOCKED
 ), recorded AS (
 UPDATE node_upgrade_outcomes o SET expired_at=statement_timestamp()
 FROM candidates c WHERE o.node_id=c.node_id AND o.install_receipt_sha256=c.install_receipt_sha256
 AND o.sequence=c.sequence AND o.expired_at IS NULL AND o.voided_at IS NULL AND o.reported_at IS NULL
 RETURNING c.node_id,c.envelope_sha256,c.expires_at,c.grant_id
 )
 SELECT node_id,encode(envelope_sha256,'hex') FROM recorded ORDER BY expires_at,grant_id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var events []audit.Event
	for rows.Next() {
		var node, digest string
		if err := rows.Scan(&node, &digest); err != nil {
			return 0, err
		}
		events = append(events, audit.System("upgrade_expiry", "node.upgrade.expired", audit.OutcomeSucceeded).Target("", node).With("authorization_sha256", digest))
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return 0, nil
	}
	if err := audit.RecordAndCommit(ctx, tx, events...); err != nil {
		return 0, err
	}
	return len(events), nil
}
