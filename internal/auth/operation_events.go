package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrEventCursor = errors.New("event cursor is ahead of durable operation history")
var ErrEventHistory = errors.New("durable operation history is incomplete or exceeds bound")

// OperationNotification deliberately excludes the outbox payload: requested
// events contain privileged command/artifact information, not a user event API.
type OperationNotification struct {
	OperationID string    `json:"operation_id"`
	Type        string    `json:"type"`
	Revision    int64     `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
}
type OperationEventBatch struct {
	Events   []OperationNotification
	Revision int64
	Terminal bool
	// UserID is the authenticated principal, for per-user stream shares.
	UserID string
}

// OperationEvents reads only the operation revision domain. Runtime-observation
// events have a separate counter and MUST NOT be merged into this cursor.
// One statement binds authentication, operation head and history to one MVCC
// snapshot. It finishes and releases its rows before any HTTP streaming write.
func (s *Service) OperationEvents(ctx context.Context, token, project, operation string, after int64) (OperationEventBatch, error) {
	var batch OperationEventBatch
	if project == "" || len(project) > 128 || operation == "" || len(operation) > 128 || after < -1 {
		return batch, ErrNotFound
	}
	principal, e := s.Authenticate(ctx, token)
	if e != nil {
		return batch, e
	}
	batch.UserID = principal.User.ID
	hash, _ := tokenHash("session", token)
	rows, e := s.db.QueryContext(ctx, `WITH authorized AS (
 SELECT o.id,o.revision,o.status FROM operations o
 JOIN project_memberships m ON m.project_id=o.project_id
 JOIN auth_users u ON u.id=m.user_id JOIN auth_sessions s ON s.user_id=u.id
 WHERE o.id=$1 AND o.project_id=$2 AND s.token_hash=$3 AND s.revoked_at IS NULL
 AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL
 ) SELECT a.revision,a.status,e.event_type,e.operation_revision,e.created_at
 FROM authorized a LEFT JOIN LATERAL (
 SELECT event_type,operation_revision,created_at FROM outbox_events
 WHERE operation_id=a.id AND event_type IN ('operation.requested','operation.transitioned')
 ORDER BY operation_revision LIMIT 65
 ) e ON true ORDER BY e.operation_revision`, operation, project, hash)
	if e != nil {
		return batch, e
	}
	defer rows.Close()
	history := make([]OperationNotification, 0, 3)
	found := false
	for rows.Next() {
		var kind sql.NullString
		var revision sql.NullInt64
		var created sql.NullTime
		var status string
		if e = rows.Scan(&batch.Revision, &status, &kind, &revision, &created); e != nil {
			return batch, e
		}
		found = true
		batch.Terminal = status == "succeeded" || status == "failed" || status == "canceled"
		if !kind.Valid || !revision.Valid || !created.Valid || created.Time.IsZero() {
			return batch, ErrEventHistory
		}
		expected := int64(len(history))
		if revision.Int64 != expected || (expected == 0 && kind.String != "operation.requested") || (expected > 0 && kind.String != "operation.transitioned") || len(history) >= 64 {
			return batch, ErrEventHistory
		}
		history = append(history, OperationNotification{operation, kind.String, revision.Int64, created.Time.UTC()})
	}
	if e = rows.Err(); e != nil {
		return batch, e
	}
	if !found {
		return batch, ErrNotFound
	}
	if int64(len(history))-1 != batch.Revision {
		return batch, ErrEventHistory
	}
	if after > batch.Revision {
		return batch, ErrEventCursor
	}
	batch.Events = make([]OperationNotification, 0, len(history))
	for _, event := range history {
		if event.Revision > after {
			batch.Events = append(batch.Events, event)
		}
	}
	return batch, nil
}
