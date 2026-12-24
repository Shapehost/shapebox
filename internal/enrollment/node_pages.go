package enrollment

import (
	"context"
	"database/sql"
	"regexp"
)

// MaxNodePage bounds one inventory page and the legacy unpaginated listing.
const MaxNodePage = 1000

var nodeCursorPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

// ValidNodeCursor reports whether after is an acceptable keyset cursor: empty for
// the first page, otherwise a node ID shape.
func ValidNodeCursor(after string) bool { return after == "" || nodeCursorPattern.MatchString(after) }

// ListPage returns up to limit nodes whose IDs sort strictly after the cursor, in
// bytewise ID order, and the cursor for the next page ("" when this page is the last).
// Pages are independent reads: a node enrolled or revoked between pages appears
// according to its ID and the state at the time its page was read.
func (s *Store) ListPage(ctx context.Context, actor, after string, limit int) ([]Node, string, error) {
	if limit < 1 || limit > MaxNodePage || !ValidNodeCursor(after) {
		return nil, "", ErrInvalid
	}
	nodes, more, err := s.listNodes(ctx, actor, after, limit)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if more {
		next = nodes[len(nodes)-1].ID
	}
	return nodes, next, nil
}

// listNodes reads at most limit nodes after the cursor and reports whether more exist.
func (s *Store) listNodes(ctx context.Context, actor, after string, limit int) ([]Node, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return nil, false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,pool,state,last_sequence,capabilities,last_heartbeat_at,cert_not_after,linux_smoke_current,artifact_policy_approved,readiness_scope
 FROM node_inventory WHERE id COLLATE "C" > $1 ORDER BY id COLLATE "C" LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	nodes := []Node{}
	for rows.Next() {
		var n Node
		var caps []byte
		var heartbeat sql.NullTime
		if err = rows.Scan(&n.ID, &n.Pool, &n.State, &n.Sequence, &caps, &heartbeat, &n.ExpiresAt, &n.LinuxSmokeCurrent, &n.ArtifactPolicyApproved, &n.ReadinessScope); err != nil {
			rows.Close()
			return nil, false, err
		}
		n.Capabilities = caps
		if heartbeat.Valid {
			n.LastHeartbeat = &heartbeat.Time
		}
		nodes = append(nodes, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	if len(nodes) > limit {
		return nodes[:limit], true, nil
	}
	return nodes, false, nil
}
