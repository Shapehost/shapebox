//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback

package main

import (
	"context"
	"database/sql"
	"net"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Preserve the v1 forward exchange. No archive or audit role from the
// rollback fixture is present in this build.
type ins01LaunchState struct {
	completion    string
	qualification atomic.Pointer[ins01QualificationPin]
}

func (s *ins01Submitter) retainConfirmation(e machines.UpgradeHeartbeatEvidence, until time.Time) bool {
	if e.Forward == nil || e.Rollback != nil {
		return false
	}
	return s.qualification.CompareAndSwap(nil, &ins01QualificationPin{reg: *e.Forward, head: e.Head, review: e.ReviewUntil, deadline: until})
}

type ins01ParentResult struct {
	Terminal upgradegrant.Terminal
	Review   string
}

func (r ins01ParentResult) returnToParent(_, _ context.Context, control net.Conn) error {
	return ins01Send(control, r)
}

func (s *ins01Submitter) launch(ctx context.Context, in serviceinstall.INS01LaunchInput, p ins01ParentApproval, g *ins01GuestGuard, db *sql.DB, schema string) (ins01ParentResult, string) {
	var zero ins01ParentResult
	w := &ins01QualificationWitness{peer: s, approval: p, guard: g, db: db, schema: schema}
	in.ObserveQualification = w.observe
	out, why := serviceinstall.INS01Launch(ctx, in)
	if why != "" {
		return zero, w.reason(why)
	}
	held, done := s.scope.Load(), s.confirmed.Load()
	if !w.accepted.Load() || !out.Valid() || held == nil || held.Plan != out.Plan || done == nil || !ins01ExpectedPin(done.Confirmed) || done.Confirmed == p.Review ||
		!p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "owner-confirmation"
	}
	return ins01ParentResult{out, done.Confirmed}, ""
}

func (s ins01PeerScope) matches(r upgradegrant.CoordinationRegistration, now time.Time) bool {
	p := r.Forward
	return p != nil && r.Rollback == nil && p.Node == s.Node && p.Certificate == s.Certificate && p.Pending.Plan == s.Plan &&
		p.SourceGeneration == s.SourceGeneration && p.TargetHelper == ins01TargetHelper && p.TargetManifest == ins01TargetManifest &&
		ins01ExpectedPin(p.Pending.Authorization) && ins01ExpectedPin(p.Generation) && p.Generation != p.SourceGeneration &&
		!p.Intent.After(now) && now.Before(p.Expires)
}

func ins01ObservedRegistration(e machines.UpgradeHeartbeatEvidence) upgradegrant.CoordinationRegistration {
	if e.Rollback != nil {
		return upgradegrant.CoordinationRegistration{}
	}
	return upgradegrant.CoordinationRegistration{Forward: e.Forward}
}

func (s *ins01Submitter) startCustody(step context.Context, _ serviceinstall.INS01ChildChannels, offer ins01CoordinateOffer, _ string) error {
	if offer.Registration.Forward == nil || offer.Registration.Rollback != nil || s.completion != "" {
		return errINS01Peer
	}
	return step.Err()
}

func (l *ins01Link) acceptReview(ctx, step context.Context, bundle serviceinstall.INS01ChildChannels, offer ins01CoordinateOffer, doc []byte) error {
	digest := ins01Digest(doc)
	if l.materializeReview(bundle, doc) != nil || l.approveReview(step, digest) != nil {
		return errINS01Peer
	}
	return l.armedReview(ctx, step, offer, digest, ins01CoordinateCLI)
}
