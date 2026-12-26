package upgradegrant

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"
)

// The installer sees a fresh exchange identifier. The administrator session,
// issuer handle and independent review stay with the operator.
type OperatorAttempt struct{ state *operatorAttemptState }
type operatorAttemptState struct {
	stream  operatorFrames
	window  context.Context
	cancel  context.CancelFunc
	used    atomic.Bool
	request CoordinationRegistration
	id      string
	armed   time.Time
}
type operatorFrames interface {
	Read(context.Context) ([]byte, error)
	Write(context.Context, []byte) error
	Close() error
}

// ArmOperator consumes one authenticated stream, including on failure.
// Keep the original startup context alive until completion or abandonment.
func ArmOperator(ctx context.Context, stream *OperatorStream, request CoordinationRegistration) (*OperatorAttempt, error) {
	if !stream.ReserveRegistration(request) {
		stream.Close()
		return nil, errOperatorStream
	}
	return armOperator(ctx, stream, request)
}

func armOperator(ctx context.Context, stream operatorFrames, request CoordinationRegistration) (*OperatorAttempt, error) {
	if stream == nil {
		return nil, errOperatorStream
	}
	success := false
	defer func() {
		if !success {
			stream.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || !request.Valid() {
		return nil, errOperatorStream
	}
	now := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok || !now.Before(deadline) {
		return nil, errOperatorStream
	}
	if limit := now.Add(180 * time.Second); limit.Before(deadline) {
		deadline = limit
	}
	var intent, expires time.Time
	if request.Forward != nil {
		r := *request.Forward
		request.Forward = &r
		intent, expires = r.Intent, r.Expires
	} else {
		r := *request.Rollback
		request.Rollback = &r
		intent, expires = r.RollbackIntent, r.Expires
	}
	if now.Before(intent) || !now.Before(expires) {
		return nil, errOperatorStream
	}
	if expires.Before(deadline) {
		deadline = expires
	}
	window, cancel := context.WithDeadline(ctx, deadline)
	defer func() {
		if !success {
			cancel()
		}
	}()
	step, done := context.WithTimeout(window, 30*time.Second)
	defer done()
	raw, err := json.Marshal(request)
	if err != nil || stream.Write(step, raw) != nil {
		return nil, errOperatorStream
	}
	raw, err = stream.Read(step)
	reply, valid := ParseCoordinationResult(raw)
	armed := time.Now()
	if err != nil || !valid || reply.Forward != nil || reply.Rollback != nil || step.Err() != nil || armed.Before(now) || !armed.Before(deadline) {
		return nil, errOperatorStream
	}
	state := &operatorAttemptState{stream: stream, request: request, id: reply.ID, armed: armed, window: window, cancel: cancel}
	context.AfterFunc(window, func() { stream.Close() })
	success = true
	return &OperatorAttempt{state}, nil
}

func (a *OperatorAttempt) Close() error {
	if a == nil || a.state == nil {
		return nil
	}
	a.state.cancel()
	return a.state.stream.Close()
}

// A lost reply can mean consumed. Even copies share one claim.
func (a *OperatorAttempt) Confirm(ctx context.Context, invocation string) (CoordinationResult, error) {
	var zero CoordinationResult
	if a == nil || a.state == nil || !a.state.used.CompareAndSwap(false, true) {
		return zero, errOperatorStream
	}
	defer a.Close()
	s := a.state
	poll := CoordinationPoll{ID: s.id, Invocation: invocation}
	if ctx == nil || ctx.Err() != nil || s.window.Err() != nil || !poll.Valid() || (invocation == "") != (s.request.Forward != nil) {
		return zero, errOperatorStream
	}
	deadline, _ := s.window.Deadline()
	step, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(s.window, cancel)
	defer stop()
	raw, err := json.Marshal(poll)
	if err != nil || s.stream.Write(step, raw) != nil {
		return zero, errOperatorStream
	}
	raw, err = s.stream.Read(step)
	got, ok := ParseCoordinationResult(raw)
	if err != nil || !ok || got.ID != s.id {
		return zero, errOperatorStream
	}
	var accepted time.Time
	if r := s.request.Forward; r != nil {
		if got.Forward == nil || !got.Forward.Matches(r.HeartbeatAttempt) {
			return zero, errOperatorStream
		}
		accepted = got.Forward.AcceptedAt
	} else {
		if got.Rollback == nil || !got.Rollback.Matches(*s.request.Rollback, invocation) {
			return zero, errOperatorStream
		}
		accepted = got.Rollback.AcceptedAt
	}
	now := time.Now()
	if accepted.Before(s.armed) || accepted.After(now) || !now.Before(deadline) || s.window.Err() != nil || step.Err() != nil {
		return zero, errOperatorStream
	}
	return got, nil
}
