//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// A fresh installed owner holds the detached reader, original review and
// two live confirmation custodians. The child never receives these handles.
type ins01LaunchState struct {
	parent                  context.Context
	completion, grant       string
	custody                 atomic.Pointer[ins01RollbackCustody]
	auditAttempted, audited atomic.Bool
}

func (s *ins01Submitter) retainConfirmation(e machines.UpgradeHeartbeatEvidence, until time.Time) bool {
	return e.Forward == nil && e.Rollback != nil && time.Now().Before(until) && s.confirmed.Load() != nil && s.custody.Load() != nil
}

type ins01ParentResult struct {
	Rollback serviceinstall.INS01RollbackResult
	Review   string
	fixture  *ins01FixtureReadings
}

func (s ins01PeerScope) matches(r upgradegrant.CoordinationRegistration, now time.Time) bool {
	p := r.Rollback
	return p != nil && r.Forward == nil && p.Node == s.Node && p.Certificate == s.Certificate &&
		p.SourceGeneration == s.SourceGeneration && p.Binding.PlanSHA256 == s.Plan && p.Binding.FromReceiptSHA256 == s.Completion &&
		ins01ExpectedPin(p.Binding.AuthorizationSHA256) && ins01ExpectedPin(p.RollbackIntentSHA256) && ins01ExpectedPin(p.IssuerHeadSHA256) &&
		ins01ExpectedPin(p.Generation) && p.Generation != p.SourceGeneration && !p.RollbackIntent.After(now) && now.Before(p.Expires)
}

// The two signed target pins are evidence fields, not part of the restored
// registration. Check both before converting it to the public wire type.
func ins01ObservedRegistration(e machines.UpgradeHeartbeatEvidence) upgradegrant.CoordinationRegistration {
	v := e.Rollback
	if v == nil || e.Forward != nil || v.TargetManifest != ins01TargetManifest || v.TargetHelper != ins01TargetHelper ||
		v.IntentRecord == "" || v.Registration.IssuerHeadSHA256 != e.Head.HeadSHA256 ||
		v.Registration.RollbackIntentSHA256 != ins01Digest([]byte(v.IntentRecord)) || !v.Registration.Valid() {
		return upgradegrant.CoordinationRegistration{}
	}
	r := v.Registration
	return upgradegrant.CoordinationRegistration{Rollback: &r}
}

// The observation callback ends before the child can finish. Retain the
// custodians under the original launcher deadline, capped independently by
// the observation and registration deadlines and a 30-second live window.
func (s *ins01Submitter) startCustody(step context.Context, bundle serviceinstall.INS01ChildChannels, offer ins01CoordinateOffer, digest string) error {
	if s == nil || !ins01ExpectedPin(s.grant) || digest == s.grant || !ins01HealthActive(step) || !ins01HealthActive(s.parent) || s.custody.Load() != nil || !offer.valid(time.Now()) {
		return errINS01Peer
	}
	h, err := s.link.rollbackCustody(s.parent, bundle, *offer.Registration.Rollback, digest, offer.ObserveUntil)
	if err != nil {
		return errINS01Peer
	}
	if !h.installed || !ins01HealthActive(step) || !s.custody.CompareAndSwap(nil, h) {
		h.close()
		return errINS01Peer
	}
	return nil
}

func (s *ins01Submitter) confirmedCustody() *ins01RollbackCustody {
	h, scope, bundle, done := s.custody.Load(), s.scope.Load(), s.bundle.Load(), s.confirmed.Load()
	if h == nil || !h.installed || h.link != s.link || h.closed.Load() || !s.claimed.Load() || scope == nil || bundle == nil ||
		done == nil || done.Confirmed != h.review || done.Confirmed == s.grant || !scope.valid() || scope.Completion != s.completion || !scope.matches(upgradegrant.CoordinationRegistration{Rollback: &h.reg}, time.Now()) {
		return nil
	}
	digest, err := ins01CustodyScope(*bundle, h.reg, done.Confirmed)
	if err != nil || h.scope != digest {
		return nil
	}
	return h
}

func (s *ins01Submitter) launch(ctx context.Context, in serviceinstall.INS01LaunchInput, p ins01ParentApproval, g *ins01GuestGuard, db *sql.DB, schema string) (result ins01ParentResult, why string) {
	var zero ins01ParentResult
	if !serviceinstall.INS01RollbackPair || os.Getenv("SB_INS01_ACTION") != ins01LaunchAction || s.parent != nil ||
		p.Pair != ins01EligibleReview || p.Completion != in.Completion || !ins01HealthActive(ctx) {
		return zero, "owner-rollback"
	}
	a, err := newINS01RollbackAudit(ctx, p, g)
	if err != nil {
		return zero, "owner-audit"
	}
	s.completion, s.grant, s.parent = p.Completion, p.Review, ctx
	defer func() {
		if h := s.custody.Load(); h != nil && h.close() != nil && why == "" {
			result, why = zero, "owner-custody-close"
		}
		if a.close() != nil && why == "" {
			result, why = zero, "owner-audit-close"
		}
	}()
	w := &ins01RestartWitness{peer: s, approval: p, guard: g, db: db, schema: schema}
	post := serviceinstall.INS01RollbackPost{DB: a.db, Observe: w.observe}
	post.Audit = func(step context.Context, reg upgradegrant.RollbackHeartbeatRegistration) (audit.RollbackAuditPins, error) {
		h := s.confirmedCustody()
		if !s.auditAttempted.CompareAndSwap(false, true) || h == nil || h.reg != reg || h.opened.Load() || !p.operatorActive(step, db) {
			return audit.RollbackAuditPins{}, errINS01Peer
		}
		pins, err := a.pins(step, reg)
		if err != nil || !s.audited.CompareAndSwap(false, true) {
			return audit.RollbackAuditPins{}, errINS01Peer
		}
		return pins, nil
	}
	post.WithReads = func(step context.Context, run func(context.Context, serviceinstall.INS01RollbackReads) error) error {
		h := s.confirmedCustody()
		if !s.audited.Load() || h == nil || !p.operatorActive(step, db) || g.proof(step) != nil {
			return errINS01Peer
		}
		return h.withSettlement(step, run)
	}
	before, err := w.fixtureInventory(ctx, nil)
	if err != nil {
		return zero, "owner-inventory-before"
	}
	out, why := serviceinstall.INS01LaunchRollback(ctx, in, post)
	if why != "" {
		return zero, why
	}
	h := s.confirmedCustody()
	if h == nil || !h.committed.Load() || !s.audited.Load() || !ins01HealthActive(ctx) || !p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "owner-rollback-settlement"
	}
	after, err := w.fixtureInventory(ctx, &h.reg)
	if err != nil {
		return zero, "owner-inventory-after"
	}
	readings, err := ins01CheckedReadings(before, after, out, h.reg, w.posted)
	if err != nil || !p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "owner-inventory-pair"
	}
	result, why = ins01RollbackReceipt(p, h.reg, out, s.confirmed.Load().Confirmed)
	if why != "" {
		return zero, why
	}
	result.fixture = readings
	return result, ""
}

func ins01RollbackReceipt(p ins01ParentApproval, r upgradegrant.RollbackHeartbeatRegistration, out serviceinstall.INS01RollbackResult, review string) (ins01ParentResult, string) {
	if !r.Valid() || p.Pair != ins01EligibleReview || p.Node != r.Node || p.Fingerprint != hex.EncodeToString(r.Certificate[:]) ||
		!ins01ExpectedPin(p.Review) || !ins01ExpectedPin(review) || review == p.Review || review == p.Pair || !ins01ExpectedPin(out.Plan) ||
		out.Plan != r.Binding.PlanSHA256 || !ins01ExpectedPin(out.Receipt) || out.Receipt == p.Completion ||
		!ins01ExpectedPin(out.Inventory) || !ins01ExpectedPin(out.Generation) || out.Generation != r.Generation ||
		out.Generation == p.Generation || p.Generation != r.SourceGeneration || p.Completion != r.Binding.FromReceiptSHA256 {
		return ins01ParentResult{}, "owner-rollback-result"
	}
	return ins01ParentResult{Rollback: out, Review: review}, ""
}

func (s *ins01Submitter) restartActive(r upgradegrant.RollbackHeartbeatRegistration) bool {
	h := s.custody.Load()
	return h != nil && h.installed && h.link == s.link && h.reg == r && !h.closed.Load() && s.claimed.Load()
}
