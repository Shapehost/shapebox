//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback

package main

import (
	"context"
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
	recovery      *upgradegrant.RollbackHeartbeatRegistration
	qualification atomic.Pointer[ins01QualificationPin]
}

func (s *ins01Submitter) retainConfirmation(e machines.UpgradeHeartbeatEvidence, until time.Time) bool {
	if e.Forward == nil || e.Rollback != nil {
		return false
	}
	return s.qualification.CompareAndSwap(nil, &ins01QualificationPin{reg: *e.Forward, head: e.Head, review: e.ReviewUntil, deadline: until})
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
