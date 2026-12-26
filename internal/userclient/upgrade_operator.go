package userclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// ServeUpgradeOperator owns one authenticated installer stream and the
// operator's client for a single startup. reviewed and observe must come
// from independent operator evidence. retain must durably commit the exact
// confirmation and its independent pin before returning success.
func (c *Client) ServeUpgradeOperator(ctx context.Context, stream *upgradegrant.OperatorStream, reviewed upgradegrant.CoordinationRegistration, observe func(context.Context) (string, error), retain func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error) error {
	if !stream.ReserveRegistration(reviewed) {
		stream.Close()
		return errCoordinator
	}
	return c.serveUpgradeOperator(ctx, stream, reviewed, observe, retain)
}

type installerStream interface {
	Read(context.Context) ([]byte, error)
	Write(context.Context, []byte) error
	Close() error
}

func (c *Client) serveUpgradeOperator(ctx context.Context, stream installerStream, reviewed upgradegrant.CoordinationRegistration, observe func(context.Context) (string, error), retain func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error) error {
	defer stream.Close()
	if c == nil || ctx == nil || ctx.Err() != nil || !reviewed.Valid() || c.authenticated() != nil {
		return errCoordinator
	}

	// Copy the review before the first read. A stream cannot select the
	// direction, replace the operator's pins or extend the startup budget.
	var forward upgradegrant.HeartbeatRegistration
	var rollback upgradegrant.RollbackHeartbeatRegistration
	restoring := reviewed.Rollback != nil
	var expires time.Time
	if restoring {
		if observe == nil || retain == nil {
			return errCoordinator
		}
		rollback = *reviewed.Rollback
		expires = rollback.Expires
	} else {
		forward = *reviewed.Forward
		expires = forward.Expires
	}
	start, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	session := c.session
	if session.ExpiresAt.Before(expires) {
		expires = session.ExpiresAt
	}
	step, stop := context.WithDeadline(start, expires)
	defer stop()
	active := func() bool {
		return step.Err() == nil && c.session == session && c.cfg.Origin == session.Origin && time.Now().Before(expires)
	}
	if !active() {
		return errCoordinator
	}
	raw, err := stream.Read(step)
	request, ok := upgradegrant.ParseCoordinationRegistration(raw)
	if err != nil || !ok || restoring != (request.Rollback != nil) || !active() {
		return errCoordinator
	}
	var waitForward func(context.Context) (upgradegrant.HeartbeatConfirmation, error)
	var waitRollback func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error)
	if restoring {
		waitRollback, err = c.CoordinateRollback(step, rollback, *request.Rollback, observe)
	} else {
		waitForward, err = c.CoordinateUpgrade(step, forward, *request.Forward)
	}
	if err != nil || !active() {
		return errCoordinator
	}

	// The control-plane handle, cookie and CSRF token stay with the operator.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errCoordinator
	}
	result := upgradegrant.CoordinationResult{ID: hex.EncodeToString(nonce[:])}
	send := func() error {
		body, err := json.Marshal(result)
		if err != nil || !result.Valid() || !active() || stream.Write(step, body) != nil || !active() {
			return errCoordinator
		}
		return nil
	}
	if send() != nil {
		return errCoordinator
	}
	raw, err = stream.Read(step)
	poll, ok := upgradegrant.ParseCoordinationPoll(raw)
	if err != nil || !ok || poll.ID != result.ID || restoring != (poll.Invocation != "") || !active() {
		return errCoordinator
	}
	if restoring {
		confirmed, err := waitRollback(step, poll.Invocation)
		if err != nil || !active() {
			return errCoordinator
		}
		r := &confirmed.Registration
		r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
		confirmed.AcceptedAt = confirmed.AcceptedAt.UTC()
		if retain(step, confirmed) != nil || !active() {
			return errCoordinator
		}
		until, _ := step.Deadline()
		window := operatorWindow{client: c, start: start, session: session, until: until}
		if !window.admin(step) {
			return errCoordinator
		}
		invocation, err := observe(step)
		if err != nil || invocation != poll.Invocation || !active() {
			return errCoordinator
		}
		result.Rollback = &confirmed
	} else {
		confirmed, err := waitForward(step)
		if err != nil || !active() {
			return errCoordinator
		}
		confirmed.Attempt.Expires, confirmed.AcceptedAt = confirmed.Attempt.Expires.UTC(), confirmed.AcceptedAt.UTC()
		result.Forward = &confirmed
	}
	return send()
}
