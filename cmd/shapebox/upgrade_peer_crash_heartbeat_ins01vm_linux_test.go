//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package main

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Only the isolated operator has an authenticated user profile. The
// original mutually authenticated supervisory link survives installer exit.
// No credentials or signing keys move between these guests.
type ins01RecoveryRun struct {
	w                       *ins01RestartWitness
	approved                func(string) bool
	request                 ins01RecoveryRequest
	decision, review, phase string
	close                   func() error
	retained                bool
}

func (a *ins01RecoveryRun) live(ctx context.Context, plan string) bool {
	w := a.w
	return ins01HealthActive(ctx) && a.approved(plan) && w.guard.proof(ctx) == nil && w.approval.operatorActive(ctx, w.db)
}

type ins01CrashSample struct {
	Review string
	Number int
}
type ins01CrashInvocation struct{ Review, Invocation string }

func (a *ins01RecoveryRun) arm(ctx context.Context, e machines.UpgradeHeartbeatEvidence, observe func(context.Context) (string, error)) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
	s := a.w.peer
	l := s.link
	c := l.channel
	until, ok := ctx.Deadline()
	b := e.Rollback
	a.phase = "crash-arm-evidence"
	if !ok || observe == nil || e.Forward != nil || b == nil || b.TargetManifest != ins01TargetManifest || b.TargetHelper != ins01TargetHelper ||
		a.close != nil || s.recovery != nil || !a.live(ctx, a.request.Stop.Plan) {
		return nil, errINS01Peer
	}
	now := time.Now().UTC()
	if cap := now.Add(27 * time.Second); e.ReviewUntil.After(cap) {
		e.ReviewUntil = cap
	}
	if cap := now.Add(177 * time.Second); until.After(cap) {
		until = cap
	}
	r := b.Registration
	offer := ins01RecoveryOffer{a.decision, r, e.ReviewUntil, until.UTC()}
	digest := offer.digest(a.request, *s.scope.Load(), a.decision, now)
	packet := machines.UpgradeObservation{Actor: s.actor, LoginEvent: s.login, ObserveUntil: offer.ObserveUntil, Evidence: e}
	if _, err := packet.MarshalPacket(); err != nil || !ins01ExpectedPin(digest) || digest == a.decision {
		return nil, errINS01Peer
	}
	a.phase = "crash-arm-custody"
	serve, closeAll, err := l.openCrashRetention(ctx, r)
	if err != nil {
		return nil, errINS01Peer
	}
	a.close = closeAll
	a.phase = "crash-arm-offer"
	if l.exchange(ctx, func() error {
		if c.SetDeadline(offer.ReviewUntil) != nil || ins01Send(c, offer) != nil {
			return errINS01Peer
		}
		a.phase = "crash-arm-review"
		if l.approveRecovery(ctx, offer.ReviewUntil, digest) != nil {
			// Retain the first failed condition without logging any wire data.
			select {
			case <-a.w.guard.lost:
				a.phase = "crash-arm-owner-lost"
			default:
				if ctx.Err() != nil {
					a.phase = "crash-arm-canceled"
				} else if !time.Now().Before(offer.ReviewUntil) {
					a.phase = "crash-arm-expired"
				}
			}
			return errINS01Peer
		}
		a.phase = "crash-arm-recheck"
		if !a.live(ctx, a.request.Stop.Plan) {
			return errINS01Peer
		}
		a.phase = "crash-arm-control"
		if httpapi.SendUpgradeObservation(ctx, s.cp, packet) != nil || ins01Send(c, ins01CoordinateArmed{digest}) != nil {
			return errINS01Peer
		}
		a.phase = "crash-arm-register"
		var ready ins01CoordinateAccepted
		if ins01Receive(c, &ready) != nil || ready.Approved != digest || !time.Now().Before(offer.ReviewUntil) {
			return errINS01Peer
		}
		return nil
	}) != nil {
		return nil, errINS01Peer
	}
	a.review, s.recovery, a.phase = digest, &r, ""
	return func(step context.Context, id string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		var zero, got upgradegrant.RollbackHeartbeatConfirmation
		a.phase = "crash-confirm-request"
		if !s.restartActive(r) || ctx.Err() != nil || a.retained || a.w.posted.invocation != id || !a.live(step, r.Binding.PlanSHA256) {
			return zero, errINS01Peer
		}
		live, stop := context.WithDeadline(step, offer.ObserveUntil)
		defer stop()
		if l.exchange(live, func() error {
			if ins01Send(c, ins01CrashInvocation{digest, id}) != nil {
				return errINS01Peer
			}
			for i := 1; i <= 2; i++ {
				a.phase = "crash-confirm-observer"
				var q ins01CrashSample
				if ins01Receive(c, &q) != nil || q != (ins01CrashSample{digest, i}) {
					return errINS01Peer
				}
				seen, err := observe(live)
				if err != nil || seen != id || ins01Send(c, ins01CrashInvocation{digest, seen}) != nil {
					return errINS01Peer
				}
			}
			a.phase = "crash-confirm-response"
			if ins01Receive(c, &got) != nil || !got.Matches(r, id) || !got.AcceptedAt.Equal(a.w.posted.heartbeat) || !a.live(live, r.Binding.PlanSHA256) {
				return errINS01Peer
			}
			a.phase = "crash-confirm-archive"
			var done ins01CoordinateConfirmed
			if serve(live, got) != nil || ins01Receive(c, &done) != nil || done.Confirmed != digest || ctx.Err() != nil {
				return errINS01Peer
			}
			return nil
		}) != nil {
			return zero, errINS01Peer
		}
		a.retained, a.phase = true, ""
		return got, nil
	}, nil
}

// Keep the review deadline separate from the longer confirmation window.
// The reviewed registration is reconstructed and approved before the
// operator uses its own authenticated client to contact the control plane.
func (l *ins01Link) reviewRecovery(ctx context.Context, scope ins01PeerScope, bundle serviceinstall.INS01ChildChannels, interrupt string) (err error) {
	c := l.channel
	until, ok := ctx.Deadline()
	var v ins01RecoveryRequest
	if !ok || c.SetDeadline(until) != nil || ins01Receive(c, &v) != nil || v.Interruption != interrupt {
		return errINS01Peer
	}
	decision := v.digest(scope, bundle, time.Now())
	if l.approveRecovery(ctx, v.Until, decision) != nil || c.SetDeadline(until) != nil {
		return errINS01Peer
	}
	var o ins01RecoveryOffer
	if ins01Receive(c, &o) != nil {
		return errINS01Peer
	}
	digest := o.digest(v, scope, decision, time.Now())
	if l.approveRecovery(ctx, o.ReviewUntil, digest) != nil {
		return errINS01Peer
	}
	live, cancel := context.WithDeadline(ctx, o.ObserveUntil)
	defer cancel()
	r := o.Registration
	retain, closeAll, err := l.prepareCrashRetention(live, r)
	if err != nil {
		return errINS01Peer
	}
	defer func() {
		if closeAll() != nil {
			err = errINS01Peer
		}
	}()
	var arm ins01CoordinateArmed
	if ins01Receive(c, &arm) != nil || arm.Armed != digest || !time.Now().Before(o.ReviewUntil) {
		return errINS01Peer
	}
	client, err := userclient.Open(ins01Profile())
	if err != nil {
		return errINS01Peer
	}
	defer client.Close()
	reads := 0
	observe := func(step context.Context) (string, error) {
		reads++
		var sample ins01CrashInvocation
		if reads > 2 || step.Err() != nil || ins01Send(c, ins01CrashSample{digest, reads}) != nil || ins01Receive(c, &sample) != nil ||
			sample.Review != digest || !upgradegrant.ValidServiceInvocation(sample.Invocation) || step.Err() != nil {
			return "", errINS01Peer
		}
		return sample.Invocation, nil
	}
	wait, err := client.CoordinateRollback(live, r, o.Registration, observe)
	if err != nil || !time.Now().Before(o.ReviewUntil) || ins01Send(c, ins01CoordinateAccepted{digest}) != nil || c.SetDeadline(o.ObserveUntil) != nil {
		return errINS01Peer
	}
	var post ins01CrashInvocation
	if ins01Receive(c, &post) != nil || post.Review != digest || !upgradegrant.ValidServiceInvocation(post.Invocation) {
		return errINS01Peer
	}
	got, err := wait(live, post.Invocation)
	if err != nil || reads != 2 || !got.Matches(r, post.Invocation) || ins01Send(c, got) != nil || retain(live, got) != nil ||
		!ins01HealthActive(live) || ins01Send(c, ins01CoordinateConfirmed{digest}) != nil || c.SetDeadline(until) != nil {
		return errINS01Peer
	}
	return nil
}
