package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// CoordinateUpgrade runs on the operator host. The request comes from the
// installer and reviewed comes from an independent review of the attempt.
// The operator retains exclusive use of this client through the one-shot wait.
func (c *Client) CoordinateUpgrade(ctx context.Context, reviewed, request upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
	return c.coordinateUpgrade(ctx, reviewed, request, func(step context.Context, r upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
		attempt, err := c.registerCoordination(step, upgradegrant.CoordinationRegistration{Forward: &r})
		if err != nil {
			return nil, err
		}
		return func(wait context.Context) (upgradegrant.HeartbeatConfirmation, error) {
			result, err := attempt.confirm(wait, "")
			if err != nil || result.Forward == nil {
				return upgradegrant.HeartbeatConfirmation{}, errCoordinator
			}
			return *result.Forward, nil
		}, nil
	})
}

// CoordinateRollback requires independent observations of the restored
// process, source generation and absent marker throughout confirmation.
// Neither an installer callback nor the node receives administrator material.
func (c *Client) CoordinateRollback(ctx context.Context, reviewed, request upgradegrant.RollbackHeartbeatRegistration, observe func(context.Context) (string, error)) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
	return c.coordinateRollback(ctx, reviewed, request, func(step context.Context, r upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
		attempt, err := c.registerCoordination(step, upgradegrant.CoordinationRegistration{Rollback: &r})
		if err != nil {
			return nil, err
		}
		return func(wait context.Context, invocation string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
			result, err := attempt.confirm(wait, invocation)
			if err != nil || result.Rollback == nil {
				return upgradegrant.RollbackHeartbeatConfirmation{}, errCoordinator
			}
			return *result.Rollback, nil
		}, nil
	}, observe)
}

type coordinationAttempt struct {
	client  *Client
	session session
	path    string
	id      string
}

func (c *Client) registerCoordination(ctx context.Context, r upgradegrant.CoordinationRegistration) (*coordinationAttempt, error) {
	node := r.Node()
	if node == "" {
		return nil, errCoordinator
	}
	a := &coordinationAttempt{client: c, session: c.session, path: "/v1/nodes/" + node + "/upgrade-heartbeat/"}
	result, err := a.post(ctx, "register", r)
	if err != nil || result.Forward != nil || result.Rollback != nil {
		return nil, errCoordinator
	}
	a.id = result.ID
	return a, nil
}

// An explicit pending reply is the only reason to send another request.
// The enclosing operator window supplies the original 180-second ceiling.
func (a *coordinationAttempt) confirm(ctx context.Context, invocation string) (upgradegrant.CoordinationResult, error) {
	var zero upgradegrant.CoordinationResult
	poll := upgradegrant.CoordinationPoll{ID: a.id, Invocation: invocation}
	if !poll.Valid() {
		return zero, errCoordinator
	}
	for {
		result, err := a.post(ctx, "confirm", poll)
		if err != nil || result.ID != a.id {
			return zero, errCoordinator
		}
		if result.Forward != nil || result.Rollback != nil {
			return result, nil
		}
		select {
		case <-ctx.Done():
			return zero, errCoordinator
		case <-time.After(time.Second):
		}
	}
}

// Use the existing authenticated client's origin, cookie, CSRF token and
// redirect policy. Unlike a general API request, only a bounded canonical
// status-200 reply can advance this protocol.
func (a *coordinationAttempt) post(ctx context.Context, operation string, body any) (upgradegrant.CoordinationResult, error) {
	var zero upgradegrant.CoordinationResult
	c := a.client
	if ctx.Err() != nil || c.store == nil || c.session != a.session || c.cfg.Origin != a.session.Origin || c.authenticated() != nil {
		return zero, errCoordinator
	}
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > 16<<10 {
		return zero, errCoordinator
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Origin+a.path+operation, bytes.NewReader(raw))
	if err != nil {
		return zero, errCoordinator
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.cfg.Origin)
	req.Header.Set("X-CSRF-Token", a.session.CSRF)
	req.AddCookie(&http.Cookie{Name: c.cookieName(), Value: a.session.Cookie})
	resp, err := c.http.Do(req)
	if err != nil {
		return zero, errCoordinator
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		_ = c.clearSession()
	}
	if resp.StatusCode != http.StatusOK {
		return zero, errCoordinator
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
	if err != nil || ctx.Err() != nil {
		return zero, errCoordinator
	}
	result, ok := upgradegrant.ParseCoordinationResult(data)
	if !ok {
		return zero, errCoordinator
	}
	return result, nil
}
