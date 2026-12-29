package machines

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeHeartbeatReviewer holds one independently verified installer
// snapshot for one operator session. Its zero value cannot register a
// heartbeat. Neither the wire request nor the agent supplies this evidence.
type UpgradeHeartbeatReviewer struct {
	observer       context.Context
	claimed        *atomic.Bool
	db             *sql.DB
	actor, session string
	forward        *upgradeRegistrationReview
	rollback       *rollbackRegistrationReview
}

// Only the trusted installer review may construct the snapshot. Its caller
// must invalidate the review context if continuous observation lapses.
func reviewedUpgradeHeartbeat(observer context.Context, db *sql.DB, p auth.Principal, forward *upgradeRegistrationReview, rollback *rollbackRegistrationReview) UpgradeHeartbeatReviewer {
	if observer == nil {
		return UpgradeHeartbeatReviewer{}
	}
	deadline, ok := observer.Deadline()
	if !ok || observer.Err() != nil || !time.Now().Before(deadline) || deadline.After(time.Now().Add(180*time.Second)) {
		return UpgradeHeartbeatReviewer{}
	}
	r := UpgradeHeartbeatReviewer{observer: observer, claimed: new(atomic.Bool), db: db, actor: p.User.ID, session: p.SessionID}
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

// A poll has its own HTTP request lifetime and values. The observation
// window is shared by the POST and every poll, including database waits.
func (r UpgradeHeartbeatReviewer) bind(step context.Context) (context.Context, context.CancelFunc) {
	deadline, _ := r.observer.Deadline()
	ctx, cancel := context.WithDeadline(step, deadline)
	stop := context.AfterFunc(r.observer, cancel)
	return ctx, func() { stop(); cancel() }
}

// AfterFunc dispatch is asynchronous. Check the observer directly before
// authorizing database work and before releasing any result.
func (r UpgradeHeartbeatReviewer) live(ctx context.Context) error {
	if err := r.observer.Err(); err != nil {
		return err
	}
	if deadline, _ := ctx.Deadline(); !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

// Recheck the same session using the database clock after every lock
// wait. Lock the administrator first, as in the grant issuer. Session
// expiry and step-up freshness can lapse even under shared row locks.
// Return the earlier of session expiry and the authentication age limit
// so later database waits cannot extend the authority to commit.
func heartbeatOperator(ctx context.Context, tx *sql.Tx, p auth.Principal, maxAge time.Duration) (time.Time, error) {
	if !p.User.PlatformAdmin || !commandID.MatchString(p.User.ID) || !commandID.MatchString(p.SessionID) || p.ExpiresAt.IsZero() || maxAge < 0 {
		return time.Time{}, ErrUnauthorized
	}
	if err := admin(ctx, tx, p.User.ID); err != nil {
		return time.Time{}, err
	}
	var created, expires, now time.Time
	err := tx.QueryRowContext(ctx, `SELECT created_at,expires_at FROM auth_sessions
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL FOR SHARE`, p.SessionID, p.User.ID).Scan(&created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrUnauthorized
	}
	if err != nil {
		return time.Time{}, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return time.Time{}, err
	}
	if !p.ExpiresAt.Equal(expires) || !now.Before(expires) || created.After(now) || maxAge > 0 && !created.After(now.Add(-maxAge)) {
		return time.Time{}, ErrUnauthorized
	}
	if maxAge > 0 && created.Add(maxAge).Before(expires) {
		expires = created.Add(maxAge)
	}
	return expires, nil
}

// Register compares a proposal to the direction and pins of the trusted
// review. The caller must enforce the same authenticated session on each
// poll and assign the response ID only after successful consumption.
func (r UpgradeHeartbeatReviewer) Register(ctx context.Context, p auth.Principal, maxAge time.Duration, request upgradegrant.CoordinationRegistration) (func(context.Context, string) (upgradegrant.CoordinationResult, error), error) {
	if ctx == nil || r.observer == nil || r.claimed == nil || r.db == nil || !request.Valid() || (r.forward != nil) != (request.Forward != nil) || (r.rollback != nil) != (request.Rollback != nil) {
		return nil, ErrInvalid
	}
	if p.User.ID != r.actor || p.SessionID != r.session {
		return nil, ErrUnauthorized
	}
	ctx, cancel := r.bind(ctx)
	defer cancel()
	if err := r.live(ctx); err != nil {
		return nil, err
	}
	// Claim once across copies after authenticating the operator. Subsequent
	// authorization checks belong to this same transaction or its waiter.
	claimed := false
	authorize := func(ctx context.Context, tx *sql.Tx) error {
		if err := r.live(ctx); err != nil {
			return err
		}
		if _, err := heartbeatOperator(ctx, tx, p, maxAge); err != nil {
			return err
		}
		if !claimed {
			if !r.claimed.CompareAndSwap(false, true) {
				return ErrConflict
			}
			claimed = true
		}
		return r.live(ctx)
	}
	// Snapshot the evidence before returning a waiter. Never retain the
	// request pointers across polls.
	direction := "forward"
	node := request.Node()
	var grant, plan, generation string
	var expiry time.Time
	if a := request.Forward; a != nil {
		grant, plan, generation, expiry = a.Pending.Authorization, a.Pending.Plan, a.Generation, a.Expires
	} else {
		a := request.Rollback
		direction = "rollback"
		grant, plan, generation, expiry = a.Binding.AuthorizationSHA256, a.Binding.PlanSHA256, a.Generation, a.Expires
	}
	record := func(ctx context.Context, tx *sql.Tx, observation enrollment.HeartbeatObservation, from, until time.Time) error {
		action := "node.upgrade.heartbeat.register"
		confirmed := !observation.AcceptedAt.IsZero()
		if confirmed {
			action = "node.upgrade.heartbeat.confirm"
		}
		for _, end := range []time.Time{expiry, p.ExpiresAt} {
			if end.Before(until) {
				until = end
			}
		}
		if maxAge > 0 {
			var created time.Time
			if err := tx.QueryRowContext(ctx, "SELECT created_at FROM auth_sessions WHERE id=$1", p.SessionID).Scan(&created); err != nil {
				return err
			}
			if end := created.Add(maxAge); end.Before(until) {
				until = end
			}
		}
		if end, ok := ctx.Deadline(); ok && end.Before(until) {
			until = end
		}
		event := audit.Admin(p.User.ID, action, audit.OutcomeSucceeded).Target("", node).Authn(audit.AuthnSession, p.SessionID).With(
			"direction", direction, "authorization_sha256", grant, "plan_sha256", plan, "generation_sha256", generation).WithCommitWindow(from, until)
		if confirmed && r.rollback != nil {
			// Commit to the reviewed registration and the exact accepted POST
			// before releasing the slot. Neither form of evidence is custody.
			c := upgradegrant.RollbackHeartbeatConfirmation{
				Registration: r.rollback.Registration, Invocation: observation.Invocation, AcceptedAt: observation.AcceptedAt,
			}
			raw, ok := c.OperatorArchive()
			if !ok {
				return ErrConflict
			}
			event = event.With("confirmation_sha256", upgradeHistoryHash(raw))
		} else if observation.Invocation != "" {
			return ErrConflict
		}
		if err := r.live(ctx); err != nil {
			return err
		}
		return audit.RecordAndCommit(ctx, tx, event)
	}
	var zero upgradegrant.CoordinationResult
	var poll func(context.Context, string) (upgradegrant.CoordinationResult, error)
	if r.forward != nil {
		wait, err := registerUpgradeHeartbeat(ctx, r.db, *r.forward, *request.Forward, record, authorize)
		if lost := r.live(ctx); lost != nil {
			return nil, lost
		}
		if err != nil {
			return nil, err
		}
		poll = func(step context.Context, invocation string) (upgradegrant.CoordinationResult, error) {
			if invocation != "" {
				return zero, ErrInvalid
			}
			got, err := wait(step)
			return upgradegrant.CoordinationResult{Forward: &got}, err
		}
	} else {
		wait, err := registerRollbackHeartbeat(ctx, r.db, r.actor, *r.rollback, *request.Rollback, record, authorize)
		if lost := r.live(ctx); lost != nil {
			return nil, lost
		}
		if err != nil {
			return nil, err
		}
		poll = func(step context.Context, invocation string) (upgradegrant.CoordinationResult, error) {
			if !upgradegrant.ValidServiceInvocation(invocation) {
				return zero, ErrInvalid
			}
			got, err := wait(step, invocation)
			return upgradegrant.CoordinationResult{Rollback: &got}, err
		}
	}
	if err := r.live(ctx); err != nil {
		return nil, err
	}
	return func(step context.Context, invocation string) (upgradegrant.CoordinationResult, error) {
		if step == nil {
			return zero, ErrInvalid
		}
		step, stop := r.bind(step)
		defer stop()
		if err := r.live(step); err != nil {
			return zero, err
		}
		got, err := poll(step, invocation)
		if lost := r.live(step); lost != nil {
			return zero, lost
		}
		if err != nil {
			return zero, err
		}
		return got, nil
	}, nil
}
