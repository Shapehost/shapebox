package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// ReviewUpgradeHeartbeatLogin pairs independent evidence with a reviewed
// login event. Neither the event ID nor the resulting review authenticates
// a request. Registration and consumption still require the same live
// administrator session and repeat authorization under lock.
func (s *Store) ReviewUpgradeHeartbeatLogin(observer context.Context, actor, eventID string, maxAge time.Duration, evidence UpgradeHeartbeatEvidence) (UpgradeHeartbeatReviewer, error) {
	var zero UpgradeHeartbeatReviewer
	if s == nil || s.db == nil || observer == nil || !commandID.MatchString(actor) || !commandID.MatchString(eventID) || maxAge < 0 {
		return zero, ErrInvalid
	}
	if err := observer.Err(); err != nil {
		return zero, err
	}
	now := time.Now().UTC()
	deadline, ok := observer.Deadline()
	until := evidence.ReviewUntil.UTC()
	if !ok || deadline.After(now.Add(180*time.Second)) || !until.After(now) || until.After(now.Add(30*time.Second)) || until.After(deadline) {
		return zero, ErrInvalid
	}

	// Bound all database waits by the original short review. The reviewer
	// itself retains the independent observation window through confirmation.
	ctx, cancel := context.WithDeadline(observer, until)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	session, at, err := audit.UpgradeLoginSession(ctx, tx, actor, eventID)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrUnauthorized
	}
	if err != nil {
		return zero, err
	}
	if !commandID.MatchString(session) {
		return zero, ErrUnauthorized
	}
	if err := admin(ctx, tx, actor); err != nil {
		return zero, err
	}
	var created, expires, checked time.Time
	err = tx.QueryRowContext(ctx, `SELECT created_at,expires_at FROM auth_sessions
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL FOR SHARE`, session, actor).Scan(&created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrUnauthorized
	}
	if err != nil {
		return zero, err
	}
	// An OIDC session can predate the login event. Its authentication
	// timestamp governs step-up even if the audit event is much newer.
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&checked); err != nil {
		return zero, err
	}
	if created.After(at) || at.After(checked) || !checked.Before(expires) ||
		maxAge > 0 && !created.After(checked.Add(-maxAge)) {
		return zero, ErrUnauthorized
	}
	if !checked.Before(until) {
		return zero, ErrInvalid
	}
	p := auth.Principal{User: auth.User{ID: actor, PlatformAdmin: true}, SessionID: session, ExpiresAt: expires}
	reviewer, err := s.ReviewUpgradeHeartbeat(observer, p, evidence)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	if err := reviewer.live(ctx); err != nil {
		return zero, err
	}
	return reviewer, nil
}
