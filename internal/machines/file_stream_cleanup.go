package machines

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"time"
)

// FileTransferCleanup is system-owned historical cleanup, never fresh data
// authority. Selection is bounded and terminal guest receipts still release holds.
func (s *Store) FileTransferCleanup(ctx context.Context) (FileTransfer, executiongrant.Grant, error) {
	var empty FileTransfer
	var g executiongrant.Grant
	if s.signer == nil {
		return empty, g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, g, e
	}
	defer tx.Rollback()
	r, e := scanTransfer(tx.QueryRowContext(ctx, `SELECT body,user_id,auth_session_id FROM file_transfers f WHERE f.ended_at IS NULL AND body->>'phase' NOT IN('released','canceled','committed') AND (body->>'phase'='releasing' OR (body->>'expires_at')::timestamptz<=clock_timestamp() OR NOT EXISTS(SELECT 1 FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id JOIN project_memberships m ON m.user_id=s.user_id AND m.project_id=f.project_id WHERE s.id=f.auth_session_id AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND m.role IN('owner','admin','operator'))) ORDER BY cleanup_attempt_at NULLS FIRST,id LIMIT 1 FOR UPDATE SKIP LOCKED`))
	if e != nil {
		return empty, g, e
	}
	if r.Command == nil {
		r.Phase = "canceled"
	} else {
		r.Phase = "releasing"
	}
	if e = saveTransfer(ctx, tx, r); e != nil {
		return empty, g, e
	}
	_, e = tx.ExecContext(ctx, `UPDATE file_transfers SET cleanup_attempt_at=clock_timestamp(),ticket_hash=NULL,attachment_expires_at=NULL,authorized_ops=CASE WHEN $2=ANY(authorized_ops) THEN authorized_ops ELSE array_append(authorized_ops,$2) END WHERE id=$1`, r.ID, executiongrant.FileStreamReleaseScope)
	if e != nil {
		return empty, g, e
	}
	if r.Command != nil {
		var now time.Time
		if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
			return empty, g, e
		}
		g, e = s.signHistoricalFileTransfer(ctx, tx, &r, executiongrant.FileStreamReleaseScope, now, now.Add(30*time.Second))
		if e != nil {
			// Keep the hold and rotate this unavailable historical target so it
			// cannot monopolize cleanup of other transfers.
			if commitErr := tx.Commit(); commitErr != nil {
				return empty, executiongrant.Grant{}, commitErr
			}
			return empty, executiongrant.Grant{}, e
		}
	}
	if e = tx.Commit(); e != nil {
		return empty, executiongrant.Grant{}, e
	}
	return r, g, nil
}
