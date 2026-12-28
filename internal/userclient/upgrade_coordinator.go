package userclient

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// These adapters belong to the operator process. Only a trusted control-plane
// transport may supply them. Session checks here supplement the server's
// transaction and step-up checks. No session or transport crosses to the node.
type upgradeRegistration func(context.Context, upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error)
type rollbackRegistration func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error)

var errCoordinator = errors.New("upgrade heartbeat coordination failed")

// The caller owns the startup context and has exclusive use of the client
// through confirmation. A changed session cannot finish a previous attempt.
type operatorWindow struct {
	client  *Client
	start   context.Context
	session session
	until   time.Time
	used    atomic.Bool
}

func (c *Client) operatorReview(ctx context.Context, intent, expires time.Time) (*operatorWindow, context.Context, context.CancelFunc, error) {
	now := time.Now()
	if c == nil || ctx == nil || ctx.Err() != nil || intent.After(now) {
		return nil, nil, nil, errCoordinator
	}
	until := now.Add(180 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	for _, end := range []time.Time{expires, c.session.ExpiresAt} {
		if end.Before(until) {
			until = end
		}
	}
	w := &operatorWindow{client: c, start: ctx, session: c.session, until: until}
	reviewUntil := now.Add(30 * time.Second)
	if until.Before(reviewUntil) {
		reviewUntil = until
	}
	review, cancel := context.WithDeadline(ctx, reviewUntil)
	if !w.admin(review) {
		cancel()
		return nil, nil, nil, errCoordinator
	}
	return w, review, cancel, nil
}

func (w *operatorWindow) admin(ctx context.Context) bool {
	c := w.client
	if ctx.Err() != nil || w.start.Err() != nil || c.store == nil || c.session != w.session || c.cfg.Origin != w.session.Origin {
		return false
	}
	s, err := c.currentSession(ctx)
	return err == nil && s.User.PlatformAdmin && s.CSRF == w.session.CSRF && !s.ExpiresAt.Before(w.until) &&
		ctx.Err() == nil && w.start.Err() == nil && time.Now().Before(w.until)
}

// A canceled, failed or uncertain consume is terminal. A separate wait
// context can shorten the original deadline, never extend it.
func (w *operatorWindow) begin(step context.Context) (context.Context, context.CancelFunc, error) {
	if !w.used.CompareAndSwap(false, true) || step == nil {
		return nil, nil, errCoordinator
	}
	ctx, cancel := context.WithDeadline(step, w.until)
	stop := context.AfterFunc(w.start, cancel)
	done := func() { stop(); cancel() }
	if !w.admin(ctx) {
		done()
		return nil, nil, errCoordinator
	}
	return ctx, done, nil
}

// reviewed is independently established from operator evidence. request
// comes from the installer. Compare every pin before contacting the issuer.
func (c *Client) coordinateUpgrade(ctx context.Context, reviewed, request upgradegrant.HeartbeatRegistration, register upgradeRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
	reviewed.Intent, reviewed.Expires = reviewed.Intent.UTC(), reviewed.Expires.UTC()
	request.Intent, request.Expires = request.Intent.UTC(), request.Expires.UTC()
	if register == nil || !request.Valid() || request != reviewed {
		return nil, errCoordinator
	}
	w, review, cancel, err := c.operatorReview(ctx, request.Intent, request.Expires)
	if err != nil {
		return nil, err
	}
	defer cancel()
	registeredAfter := time.Now()
	wait, err := register(review, reviewed)
	if err != nil || wait == nil || !w.admin(review) {
		return nil, errCoordinator
	}
	return func(step context.Context) (upgradegrant.HeartbeatConfirmation, error) {
		var zero upgradegrant.HeartbeatConfirmation
		check, done, err := w.begin(step)
		if err != nil {
			return zero, err
		}
		defer done()
		got, err := wait(check)
		if err != nil || !got.Matches(reviewed.HeartbeatAttempt) || got.AcceptedAt.Before(registeredAfter) || got.AcceptedAt.After(time.Now()) || !w.admin(check) {
			return zero, errCoordinator
		}
		return got, nil
	}, nil
}

// observe must independently pin the restored process, generation and
// absence of the marker throughout the restart. Never derive invocation
// from the confirmation or the node's own report.
func (c *Client) coordinateRollback(ctx context.Context, reviewed, request upgradegrant.RollbackHeartbeatRegistration, register rollbackRegistration, observe func(context.Context) (string, error)) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
	reviewed.Intent, reviewed.RollbackIntent, reviewed.Expires = reviewed.Intent.UTC(), reviewed.RollbackIntent.UTC(), reviewed.Expires.UTC()
	request.Intent, request.RollbackIntent, request.Expires = request.Intent.UTC(), request.RollbackIntent.UTC(), request.Expires.UTC()
	if register == nil || observe == nil || !request.Valid() || request != reviewed {
		return nil, errCoordinator
	}
	w, review, cancel, err := c.operatorReview(ctx, request.RollbackIntent, request.Expires)
	if err != nil {
		return nil, err
	}
	defer cancel()
	registeredAfter := time.Now()
	wait, err := register(review, reviewed)
	if err != nil || wait == nil || !w.admin(review) {
		return nil, errCoordinator
	}
	return func(step context.Context, invocation string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		var zero upgradegrant.RollbackHeartbeatConfirmation
		check, done, err := w.begin(step)
		if err != nil {
			return zero, err
		}
		defer done()
		pinned := func() bool {
			id, err := observe(check)
			return err == nil && id == invocation && check.Err() == nil && w.start.Err() == nil
		}
		if !upgradegrant.ValidServiceInvocation(invocation) || !pinned() {
			return zero, errCoordinator
		}
		got, err := wait(check, invocation)
		if err != nil || !got.Matches(reviewed, invocation) || got.AcceptedAt.Before(registeredAfter) || got.AcceptedAt.After(time.Now()) || !w.admin(check) || !pinned() {
			return zero, errCoordinator
		}
		return got, nil
	}, nil
}
