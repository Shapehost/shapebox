//go:build unix

package machines

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Provision these paths, the purpose and the custody channel independently
// of the requester. Only an unqualified review uses the legacy authority.
type pairedIssuerSelection struct {
	purpose                  teardownproof.QualifiedPurpose
	selector, anchor, record string
	reference, envelope      string
	selectorPin              [32]byte
	fetch                    func(context.Context, [32]byte) (pairedCustodyProof, []byte, error)
	legacy                   *pairedCustodyAuthority
}

type pairedPlanChallenge struct {
	purpose teardownproof.QualifiedPurpose
	nonce   [32]byte
	plan    teardownproof.PairedPlan
	client  *teardownproof.QualifiedClient
}

// These distinctions stay inside the supervisor. No refusal may return
// an observation or signature to the caller.
var (
	errPairedSelector = fmt.Errorf("issuer selector: %w", ErrConflict)
	errPairedAnchor   = fmt.Errorf("issuer anchor: %w", ErrConflict)
	errPairedRecord   = fmt.Errorf("issuer record: %w", ErrConflict)
	errPairedRecovery = fmt.Errorf("issuer recovery: %w", ErrConflict)
)

type pairedPlanIssuer struct {
	opening context.Context
	used    atomic.Bool
	files   pairedChallengeFiles
	source  teardownReviewSource
	custody qualifiedChallengeCustody
	request pairedPlanChallenge
}

// Only the nonce crosses from a matching request into the issuer. The
// supervisor provides the purpose, plan, settled client and original
// observation independently. The held files still have to agree.
func (s pairedIssuerSelection) openQualifiedChallenge(ctx context.Context, local teardownproof.PairedChallenge, raw []byte) (*pairedPlanIssuer, error) {
	if !pairedCustodyLive(ctx) || s.legacy != nil || local.Purpose == "" || local.Purpose != s.purpose {
		return nil, errPairedSelector
	}
	nonce, err := local.Match(raw)
	if err != nil {
		return nil, errPairedSelector
	}
	r, err := s.open(ctx, pairedPlanChallenge{purpose: s.purpose, nonce: nonce, plan: local.Plan, client: &local.Client})
	if err != nil {
		return nil, err
	}
	a := r.files.anchor.pins
	if a.Expected != local.Expected || a.ResponseKey != local.Plan.ResponseKey || !a.exportLive(ctx) {
		r.close()
		return nil, errPairedAnchor
	}
	return r, nil
}

// Open before selecting either database pool. The caller must close the
// returned review after one exchange, including on setup failure.
func (s pairedIssuerSelection) open(ctx context.Context, request pairedPlanChallenge) (*pairedPlanIssuer, error) {
	if !pairedCustodyLive(ctx) || request.nonce == [32]byte{} || request.purpose != s.purpose ||
		(s.purpose != teardownproof.QualifiedReview && s.purpose != teardownproof.QualifiedPreApply) {
		return nil, errPairedSelector
	}
	r := &pairedPlanIssuer{opening: ctx, request: request}
	f := &r.files
	var err error
	if s.legacy == nil {
		if request.client == nil || !request.client.Valid() || s.fetch == nil {
			return nil, errPairedSelector
		}
		client := *request.client
		r.request.client = &client
		f.selector, err = openQualifiedSelector(ctx, s.selector, s.selectorPin)
		if err != nil {
			return nil, errPairedSelector
		}
		f.anchor, r.source, err = f.selector.openIssuerAnchor(ctx, s.anchor, s.fetch)
	} else {
		if request.client != nil || s.purpose != teardownproof.QualifiedReview || s.selector != "" || s.selectorPin != [32]byte{} || s.fetch != nil {
			return nil, errPairedSelector
		}
		authority := *s.legacy
		f.anchor, err = authority.openCurrentAnchor(ctx, s.anchor)
		if err == nil {
			r.source = authority.source(f.anchor.pins)
		}
	}
	if err != nil {
		r.close()
		return nil, errPairedAnchor
	}
	a := f.anchor.pins
	f.source = pairedCustodyFiles{Path: s.envelope, Reference: s.reference, Pin: a.ReferencePin, Observation: a.Expected}
	f.record, err = openPairedRecord(ctx, s.record, a.RecordPin, a.Expected)
	if err != nil || !f.bound() {
		r.close()
		return nil, errPairedRecord
	}
	r.custody = f
	return r, nil
}

func (r *pairedPlanIssuer) close() {
	r.files.close()
	if r.files.anchor != nil {
		r.files.anchor.close()
	}
	if r.files.selector != nil {
		r.files.selector.close()
	}
}

// Reconstruct the original approval from the held record. Each response
// also compares the independently retained plan commitment under custody.
func (r *pairedPlanIssuer) answer(issuer, reader *Store, authority teardownAssignmentAuthority, sign teardownReviewSigner) (teardownproof.PairedRevalidation, []byte, error) {
	if r == nil || r.used.Swap(true) {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	return r.answerClaimed(issuer, reader, authority, sign)
}

// The caller must take the sole claim before checking any mutable held files.
func (r *pairedPlanIssuer) answerClaimed(issuer, reader *Store, authority teardownAssignmentAuthority, sign teardownReviewSigner) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if !pairedCustodyLive(r.opening) || issuer == nil || reader == nil || r.custody == nil || sign == nil || !r.files.bound() {
		return zero, nil, ErrConflict
	}
	ctx := r.opening
	a := r.files.anchor.pins
	inventory, approvals, err := r.files.record.read(ctx)
	if err != nil {
		return zero, nil, errPairedRecord
	}
	state, err := issuer.recoverPairedRevalidation(ctx, reader, authority, r.source, a.Pins, a.Witness, a.Expected, inventory, approvals)
	if err == ErrConflict && state == nil {
		return zero, nil, errPairedRecovery
	}
	if err != nil || state == nil {
		return zero, nil, fmt.Errorf("unexpected paired issuer recovery: %w", ErrConflict)
	}
	c := r.request
	var got teardownproof.PairedRevalidation
	var sig []byte
	switch {
	case c.purpose == teardownproof.QualifiedPreApply && c.client != nil:
		got, sig, err = state.answerHeldQualifiedPreApply(ctx, issuer, reader, authority, r.source, a.ResponseKey, sign, c.nonce, c.plan, r.custody, *c.client)
	case c.purpose == teardownproof.QualifiedReview && c.client != nil:
		got, sig, err = state.answerHeldQualifiedPlan(ctx, issuer, reader, authority, r.source, a.ResponseKey, sign, c.nonce, c.plan, r.custody, *c.client)
	case c.purpose == teardownproof.QualifiedReview:
		got, sig, err = state.answerHeldPlan(ctx, issuer, reader, authority, r.source, a.ResponseKey, sign, c.nonce, c.plan, r.custody)
	default:
		return zero, nil, ErrConflict
	}
	if err != nil || got != a.Expected || !r.files.intact(*state, a.ResponseKey) || !a.exportLive(ctx) {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}
