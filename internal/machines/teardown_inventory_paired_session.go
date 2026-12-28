//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The supervisor supplies these pins independently of the challenge.
// It must re-admit the same retained review under the final DATA lock.
type serviceReviewBinding struct {
	plan               teardownproof.PairedPlan
	selector, approved [32]byte
}

// A single export supports three walks to create the record, three to
// review it and three before the final comparison. Only the supervisor
// can admit either plan phase. There is no apply operation here.
type pairedServiceSession struct {
	mu          sync.Mutex
	self        *pairedServiceSession
	reservation *pairedPrivateFile
	provision   *pairedPrivateFile
	opening     context.Context
	expected    teardownproof.PairedRevalidation
	client      teardownproof.QualifiedClient
	key         [32]byte
	binding     serviceReviewBinding
	phase       teardownproof.QualifiedPurpose
	seen        [11][32]byte
	completed   int
	failed      bool
}

func newPairedServiceSession(ctx context.Context, e teardownproof.PairedRevalidation, c teardownproof.QualifiedClient, key [32]byte) (*pairedServiceSession, error) {
	s := &pairedServiceSession{opening: ctx, expected: e, client: c, key: key}
	s.self = s
	if !s.windowLive() || !c.Valid() || c.NodeID != e.NodeID || c.GenerationSHA256 != e.GenerationSHA256 || c.ChallengeID != e.QualificationChallengeID || c.ReceiptSHA256 != e.QualificationReceiptSHA256 || key == [32]byte{} || key == e.InventoryKey {
		return nil, ErrConflict
	}
	return s, nil
}

func (s *pairedServiceSession) live() bool {
	return s != nil && !s.failed && s.reserved()
}

// Checked before creating the permanent marker as well as during service.
func (s *pairedServiceSession) windowLive() bool {
	if s == nil || s.self != s || !pairedCustodyLive(s.opening) || (s.provision != nil && !s.provision.intact()) {
		return false
	}
	e := s.expected
	return e.IssuedAt > 0 && e.ExpiresAt > e.IssuedAt && e.ExpiresAt-e.IssuedAt <= 300 && teardownExportLive(s.opening, e.IssuedAt, e.ExpiresAt, time.Now().Unix())
}

func (s *pairedServiceSession) admit(purpose teardownproof.QualifiedPurpose, b serviceReviewBinding) error {
	if s == nil || !s.mu.TryLock() {
		return ErrConflict
	}
	defer s.mu.Unlock()
	if !s.live() || b.selector == [32]byte{} || b.approved == [32]byte{} || b.plan.ResponseKey != s.key {
		return ErrConflict
	}
	switch purpose {
	case teardownproof.QualifiedReview:
		if s.completed != 3 || s.phase != "" {
			return ErrConflict
		}
		if _, err := s.expected.QualifiedPlanCommitment(b.plan, s.client); err != nil {
			return ErrConflict
		}
	case teardownproof.QualifiedPreApply:
		if s.completed != 7 || s.phase != teardownproof.QualifiedReview || b != s.binding {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	s.phase, s.binding = purpose, b
	return nil
}

// The callback must use the live issuer or a supervised restart. A
// matched nonce is spent before signing. Failure or an ambiguous reply
// retires the whole session, including for a different signing domain.
type pairedSessionIssuer func(context.Context, teardownproof.PairedChallenge, [32]byte, serviceReviewBinding, []byte) ([]byte, error)

func (s *pairedServiceSession) respond(raw []byte, issue pairedSessionIssuer) ([]byte, error) {
	return s.exchange(raw, issue, nil)
}

func (s *pairedServiceSession) exchange(raw []byte, issue pairedSessionIssuer, publish func([]byte) error) ([]byte, error) {
	if s == nil || !s.mu.TryLock() {
		return nil, ErrConflict
	}
	defer s.mu.Unlock()
	if !s.live() || issue == nil || s.completed >= len(s.seen) || len(raw) > teardownproof.MaxPairedChallengeBytes {
		return nil, ErrConflict
	}
	local := teardownproof.PairedChallenge{Expected: s.expected}
	if s.completed >= 7 && s.phase != teardownproof.QualifiedPreApply || s.completed >= 3 && s.phase == "" {
		return nil, ErrConflict
	}
	var pins serviceReviewBinding
	if s.completed == 6 || s.completed == 10 {
		local.Purpose, local.Plan, local.Client = s.phase, s.binding.plan, s.client
		pins = s.binding
	}
	msg := bytes.Clone(raw)
	nonce, err := local.Match(msg)
	if err != nil || nonce == [32]byte{} {
		return nil, ErrConflict
	}
	for _, prior := range s.seen[:s.completed] {
		if prior == nonce {
			return nil, ErrConflict
		}
	}
	s.seen[s.completed] = nonce
	s.failed = true
	ctx, cancel := context.WithDeadline(s.opening, time.Unix(s.expected.ExpiresAt, 0))
	defer cancel()
	signature, err := issue(ctx, local, nonce, pins, bytes.Clone(msg))
	if err != nil || len(signature) != ed25519.SignatureSize || !pairedCustodyLive(ctx) {
		return nil, ErrConflict
	}
	reply := bytes.Clone(signature)
	if !ed25519.Verify(s.key[:], msg, reply) || !pairedCustodyLive(ctx) {
		return nil, ErrConflict
	}
	s.failed = false
	if !s.live() {
		s.failed = true
		return nil, ErrConflict
	}
	// Do not admit another challenge until the transport has finished.
	if publish != nil {
		s.failed = true
		if publish(bytes.Clone(reply)) != nil || !pairedCustodyLive(ctx) {
			return nil, ErrConflict
		}
		s.failed = false
		if !s.live() {
			s.failed = true
			return nil, ErrConflict
		}
	}
	s.completed++
	return reply, nil
}

type pairedBoundIssuer func(context.Context, serviceReviewBinding, []byte) (teardownproof.PairedRevalidation, []byte, error)

// Join request cancellation to the original supervisor context. Never
// derive requester identity or the purpose from HTTP input.
func (s *pairedServiceSession) deliver(request context.Context, raw []byte, want teardownproof.PairedChallenge, client teardownproof.QualifiedClient, key [32]byte, issue pairedBoundIssuer, publish func([]byte) error) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if s == nil || !pairedCustodyLive(request) || issue == nil || publish == nil || client != s.client || key != s.key {
		return zero, nil, ErrConflict
	}
	sig, err := s.exchange(raw, func(parent context.Context, selected teardownproof.PairedChallenge, _ [32]byte, pins serviceReviewBinding, msg []byte) ([]byte, error) {
		if selected != want || !pairedCustodyLive(request) {
			return nil, ErrConflict
		}
		end, _ := request.Deadline()
		ctx, cancel := context.WithDeadline(parent, end)
		defer cancel()
		stop := context.AfterFunc(request, cancel)
		defer stop()
		got, reply, err := issue(ctx, pins, msg)
		if err != nil || got != selected.Expected || !pairedCustodyLive(ctx) || !pairedCustodyLive(request) {
			return nil, ErrConflict
		}
		return reply, nil
	}, func(reply []byte) error {
		if !pairedCustodyLive(request) || publish(reply) != nil || !pairedCustodyLive(request) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return zero, nil, ErrConflict
	}
	return s.expected, sig, nil
}
