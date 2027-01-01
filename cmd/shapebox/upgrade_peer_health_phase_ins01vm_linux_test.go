//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The authenticated setup stream has a separate, one-shot, read-only
// protocol after the child and CLI stop. The operator reopens each file.
// Digests or records supplied by the requester can never answer a request.
const (
	ins01ReadBegin      = "settlement/begin/v1"
	ins01ReadHealth     = "settlement/witness-current/v1"
	ins01ReadOperator   = "settlement/confirmation/v1"
	ins01ReadEnd        = "settlement/end/v1"
	ins01ArchiveQueries = 64 // per evidence type, including every bracketed read
)

type ins01ArchiveQuestion struct {
	Scope, Operation string
	Number           int
	Nonce            [32]byte
}
type ins01ArchiveAnswer struct {
	Request  [32]byte
	Health   string
	Operator *upgradegrant.RollbackHeartbeatConfirmation
}
type ins01ArchiveSequence struct {
	scope            string
	seen             map[[32]byte]bool
	health, operator int
	finished, failed bool
}

func (q ins01ArchiveQuestion) stamp() [32]byte {
	b, err := json.Marshal(q)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}

func (s *ins01ArchiveSequence) accept(q ins01ArchiveQuestion) bool {
	if s.failed || s.finished {
		return false
	}
	// Any mismatched, duplicate or unrecognized frame consumes this phase.
	s.failed = true
	if q.Scope != s.scope || !ins01ExpectedPin(s.scope) || q.Nonce == ([32]byte{}) || s.seen[q.Nonce] ||
		q.Number != len(s.seen)+1 || (q.Number == 1) != (q.Operation == ins01ReadBegin) {
		return false
	}
	switch q.Operation {
	case ins01ReadBegin:
		s.seen = make(map[[32]byte]bool)
	case ins01ReadHealth:
		if s.health >= ins01ArchiveQueries {
			return false
		}
		s.health++
	case ins01ReadOperator:
		if s.operator >= ins01ArchiveQueries {
			return false
		}
		s.operator++
	case ins01ReadEnd:
		if s.health < 2 || s.health%2 != 0 || s.operator < 1 {
			return false
		}
		s.finished = true
	default:
		return false
	}
	s.seen[q.Nonce] = true
	s.failed = false
	return true
}

func (a ins01ArchiveAnswer) valid(q ins01ArchiveQuestion, r upgradegrant.RollbackHeartbeatRegistration) bool {
	if a.Request == ([32]byte{}) || a.Request != q.stamp() {
		return false
	}
	switch q.Operation {
	case ins01ReadBegin, ins01ReadEnd:
		return a.Health == "" && a.Operator == nil
	case ins01ReadHealth:
		return ins01ExpectedPin(a.Health) && a.Operator == nil
	case ins01ReadOperator:
		return a.Health == "" && a.Operator != nil &&
			a.Operator.Matches(r, a.Operator.Invocation) && !a.Operator.AcceptedAt.After(time.Now())
	default:
		return false
	}
}

func (h *ins01RollbackCustody) serveSettlement(ctx context.Context) error {
	return h.settlementWindow(ctx, false, func(step context.Context) error {
		cursor := ins01ArchiveSequence{scope: h.scope}
		for !cursor.finished {
			var q ins01ArchiveQuestion
			if !ins01HealthActive(step) || ins01Receive(h.link.channel, &q) != nil || !cursor.accept(q) || h.store.Check(step) != nil {
				return errINS01Peer
			}
			reply := ins01ArchiveAnswer{Request: q.stamp()}
			switch q.Operation {
			case ins01ReadHealth:
				pin, err := h.store.WitnessCurrent(step)
				if err != nil {
					return errINS01Peer
				}
				reply.Health = pin
			case ins01ReadOperator:
				c, err := h.store.OperatorCurrent(step, h.reader)
				if err != nil {
					return errINS01Peer
				}
				reply.Operator = &c
			}
			if !reply.valid(q, h.reg) || h.store.Check(step) != nil || !ins01HealthActive(step) || ins01Send(h.link.channel, reply) != nil {
				return errINS01Peer
			}
		}
		return nil
	})
}

type ins01ArchiveClient struct {
	h        *ins01RollbackCustody
	cursor   ins01ArchiveSequence
	listener serviceinstall.UpgradeListener
	phase    context.Context
	abort    context.CancelFunc
	busy     atomic.Bool
}

// Serve exactly the two role-5 custody reads belonging to this confirmation.
// On either error, cancel and join the sibling operation before proceeding.
func (a *ins01ArchiveClient) query(ctx context.Context, op string) (out ins01ArchiveAnswer, err error) {
	var zero ins01ArchiveAnswer
	if !a.busy.CompareAndSwap(false, true) {
		a.abort()
		return zero, errINS01Peer
	}
	defer a.busy.Store(false)
	success := false
	defer func() {
		if !success {
			a.abort()
		}
	}()
	if !ins01HealthActive(a.phase) || !ins01HealthActive(ctx) || a.h.store.Check(ctx) != nil {
		return zero, errINS01Peer
	}
	end, _ := ctx.Deadline()
	step, stop := context.WithDeadline(a.phase, end)
	defer stop()
	until, _ := step.Deadline()
	wire := a.h.link.channel
	if wire.SetDeadline(until) != nil {
		return zero, errINS01Peer
	}
	q := ins01ArchiveQuestion{Scope: a.h.scope, Operation: op, Number: len(a.cursor.seen) + 1}
	if n, e := rand.Read(q.Nonce[:]); e != nil || n != len(q.Nonce) || !a.cursor.accept(q) {
		return zero, errINS01Peer
	}
	interrupt := context.AfterFunc(ctx, stop)
	wake := context.AfterFunc(step, func() { wire.SetDeadline(time.Now()) })
	var done chan error
	if op == ins01ReadOperator {
		done = make(chan error, 1)
		go func() {
			e := a.h.store.Serve(step, a.listener, false)
			if e != nil {
				stop()
			}
			done <- e
		}()
	}
	ok := ins01Send(wire, q) == nil && ins01Receive(wire, &out) == nil && out.valid(q, a.h.reg)
	if !ok {
		stop()
	}
	if done != nil && <-done != nil {
		ok = false
	}
	if !interrupt() || !wake() || !ok || !ins01HealthActive(step) || !ins01HealthActive(ctx) ||
		a.h.store.Check(step) != nil || out.Operator != nil && !a.h.store.MatchOperator(step, *out.Operator) {
		return zero, errINS01Peer
	}
	success = true
	return out, nil
}

func (a *ins01ArchiveClient) health(ctx context.Context) (string, error) {
	answer, err := a.query(ctx, ins01ReadHealth)
	return answer.Health, err
}

func (a *ins01ArchiveClient) operator(ctx context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
	answer, err := a.query(ctx, ins01ReadOperator)
	if err != nil || answer.Operator == nil {
		return upgradegrant.RollbackHeartbeatConfirmation{}, errINS01Peer
	}
	return *answer.Operator, nil
}

func (h *ins01RollbackCustody) withSettlement(ctx context.Context, run func(context.Context, serviceinstall.INS01RollbackReads) error) error {
	if run == nil {
		return errINS01Peer
	}
	return h.settlementWindow(ctx, true, func(step context.Context) (result error) {
		phase, abort := context.WithCancel(step)
		defer abort()
		// Live listeners were closed by join. No queued CLI request crosses
		// into this post-child read-only phase.
		listener, err := h.link.custodyListener(phase, h.link.peer, ins01ReadOnly)
		if err != nil {
			return errINS01Peer
		}
		defer func() {
			if listener.Listener.Close() != nil {
				result = errINS01Peer
			}
		}()
		a := &ins01ArchiveClient{h: h, cursor: ins01ArchiveSequence{scope: h.scope}, listener: listener, phase: phase, abort: abort}
		if _, err := a.query(phase, ins01ReadBegin); err != nil {
			return errINS01Peer
		}
		if run(phase, h.store.Reads(a.health, a.operator)) != nil || !h.store.Released() || !ins01HealthActive(phase) {
			return errINS01Peer
		}
		if _, err := a.query(phase, ins01ReadEnd); err != nil || !a.cursor.finished || !ins01HealthActive(phase) {
			return errINS01Peer
		}
		return nil
	})
}
