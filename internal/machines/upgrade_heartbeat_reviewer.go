package machines

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeHeartbeatReviewer holds one independently verified installer
// snapshot for one operator session. Its zero value cannot register a
// heartbeat. Neither the wire request nor the agent supplies this evidence.
type UpgradeHeartbeatReviewer struct {
	db             *sql.DB
	actor, session string
	forward        *upgradeRegistrationReview
	rollback       *rollbackRegistrationReview
}

// Only the trusted installer review may construct the snapshot. Its caller
// must invalidate the review context if continuous observation lapses.
func reviewedUpgradeHeartbeat(db *sql.DB, p auth.Principal, forward *upgradeRegistrationReview, rollback *rollbackRegistrationReview) UpgradeHeartbeatReviewer {
	r := UpgradeHeartbeatReviewer{db: db, actor: p.User.ID, session: p.SessionID}
	if forward != nil {
		snapshot := *forward
		r.forward = &snapshot
	}
	if rollback != nil {
		snapshot := *rollback
		snapshot.Prior.Attempts = slices.Clone(rollback.Prior.Attempts)
		r.rollback = &snapshot
	}
	return r
}

// Recheck the same session using the database clock after every lock
// wait. Lock the administrator first, as in the grant issuer. Session
// expiry and step-up freshness can lapse even under shared row locks.
func heartbeatOperator(ctx context.Context, tx *sql.Tx, p auth.Principal, maxAge time.Duration) error {
	if !p.User.PlatformAdmin || !commandID.MatchString(p.User.ID) || !commandID.MatchString(p.SessionID) || p.ExpiresAt.IsZero() || maxAge < 0 {
		return ErrUnauthorized
	}
	if err := admin(ctx, tx, p.User.ID); err != nil {
		return err
	}
	var created, expires, now time.Time
	err := tx.QueryRowContext(ctx, `SELECT created_at,expires_at FROM auth_sessions
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL FOR SHARE`, p.SessionID, p.User.ID).Scan(&created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if !p.ExpiresAt.Equal(expires) || !now.Before(expires) || created.After(now) || maxAge > 0 && !created.After(now.Add(-maxAge)) {
		return ErrUnauthorized
	}
	return nil
}

// Register compares a proposal to the direction and pins of the trusted
// review. The caller must enforce the same authenticated session on each
// poll and assign the response ID only after successful consumption.
func (r UpgradeHeartbeatReviewer) Register(ctx context.Context, p auth.Principal, maxAge time.Duration, request upgradegrant.CoordinationRegistration) (func(context.Context, string) (upgradegrant.CoordinationResult, error), error) {
	if ctx == nil || r.db == nil || !request.Valid() || (r.forward != nil) != (request.Forward != nil) || (r.rollback != nil) != (request.Rollback != nil) {
		return nil, ErrInvalid
	}
	if p.User.ID != r.actor || p.SessionID != r.session {
		return nil, ErrUnauthorized
	}
	authorize := func(ctx context.Context, tx *sql.Tx) error { return heartbeatOperator(ctx, tx, p, maxAge) }
	var zero upgradegrant.CoordinationResult
	if r.forward != nil {
		wait, err := registerUpgradeHeartbeat(ctx, r.db, *r.forward, *request.Forward, authorize)
		if err != nil {
			return nil, err
		}
		return func(step context.Context, invocation string) (upgradegrant.CoordinationResult, error) {
			if invocation != "" {
				return zero, ErrInvalid
			}
			got, err := wait(step)
			if err != nil {
				return zero, err
			}
			return upgradegrant.CoordinationResult{Forward: &got}, nil
		}, nil
	}
	wait, err := registerRollbackHeartbeat(ctx, r.db, r.actor, *r.rollback, *request.Rollback, authorize)
	if err != nil {
		return nil, err
	}
	return func(step context.Context, invocation string) (upgradegrant.CoordinationResult, error) {
		if !upgradegrant.ValidServiceInvocation(invocation) {
			return zero, ErrInvalid
		}
		got, err := wait(step, invocation)
		if err != nil {
			return zero, err
		}
		return upgradegrant.CoordinationResult{Rollback: &got}, nil
	}, nil
}
