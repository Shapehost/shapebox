//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type ins01Initiate struct{ Scope ins01PeerScope }
type ins01IntentReady struct{ Scope ins01PeerScope }
type ins01CoordinateOffer struct {
	Registration              upgradegrant.CoordinationRegistration
	ReviewUntil, ObserveUntil time.Time
}
type ins01CoordinateAccepted struct{ Approved string }
type ins01CoordinateArmed struct{ Armed string }
type ins01CoordinateConfirmed struct{ Confirmed string }

// Keep the peer link bounded by the originating observation and interrupt
// an outstanding read immediately on loss. A failed operation is terminal.
func (l *ins01Link) exchange(ctx context.Context, f func() error) error {
	if l == nil || l.channel == nil || ctx == nil || ctx.Err() != nil || f == nil {
		return errINS01Peer
	}
	end, ok := ctx.Deadline()
	if !ok || l.channel.SetDeadline(end) != nil {
		return errINS01Peer
	}
	stop := context.AfterFunc(ctx, func() { l.channel.Close() })
	err := f()
	if !stop() || err != nil || ctx.Err() != nil || !time.Now().Before(end) {
		l.channel.Close()
		return errINS01Peer
	}
	return nil
}

// There is only one submitter. The child may supply public role keys but
// never the scope, observed registration, review digest or login identity.
type ins01Submitter struct {
	ins01LaunchState
	link         *ins01Link
	cp           *net.UnixConn
	actor, login string
	enrolled     serviceinstall.INS01VMEnrollment
	scope        atomic.Pointer[ins01PeerScope]
	bundle       atomic.Pointer[serviceinstall.INS01ChildChannels]
	claimed      atomic.Bool
	confirmed    atomic.Pointer[ins01CoordinateConfirmed]
}

func (s *ins01Submitter) open(ctx context.Context, node, plan string) (serviceinstall.INS01OwnerLinks, error) {
	var zero serviceinstall.INS01OwnerLinks
	if s == nil || s.link == nil || s.cp == nil || s.enrolled.Node != node || !ins01Actor.MatchString(s.actor) ||
		!ins01Actor.MatchString(s.login) || s.login == s.actor || ctx == nil || ctx.Err() != nil {
		return zero, errINS01Peer
	}
	scope := ins01PeerScope{Node: node, Plan: plan, SourceGeneration: s.enrolled.Generation, Certificate: s.enrolled.Fingerprint, Completion: s.completion}
	if !scope.valid() || !s.scope.CompareAndSwap(nil, &scope) {
		return zero, errINS01Peer
	}
	links, err := s.link.openOwner(ctx, ins01EligibleReview)
	if err != nil {
		return zero, errINS01Peer
	}
	if s.link.exchange(ctx, func() error {
		var ack ins01IntentReady
		if ins01Send(s.link.channel, ins01Initiate{scope}) != nil || ins01Receive(s.link.channel, &ack) != nil || ack.Scope != scope {
			return errINS01Peer
		}
		return nil
	}) != nil {
		links.Observer.Listener.Close()
		return zero, errINS01Peer
	}
	links.Issue = s.issue
	return links, nil
}

func (s *ins01Submitter) issue(ctx context.Context, k serviceinstall.INS01ChildKeys) (serviceinstall.INS01ChildChannels, error) {
	var out serviceinstall.INS01ChildChannels
	if s == nil || s.scope.Load() == nil || s.bundle.Load() != nil || s.link.exchange(ctx, func() error {
		var err error
		out, err = s.link.authorizeChild(ctx, k)
		return err
	}) != nil || !s.bundle.CompareAndSwap(nil, &out) {
		return serviceinstall.INS01ChildChannels{}, errINS01Peer
	}
	return out, nil
}

func (o ins01CoordinateOffer) valid(now time.Time) bool {
	if !o.Registration.Valid() || (o.Registration.Rollback != nil) != serviceinstall.INS01RollbackPair {
		return false
	}
	var expires time.Time
	if serviceinstall.INS01RollbackPair {
		expires = o.Registration.Rollback.Expires
	} else {
		expires = o.Registration.Forward.Expires
	}
	return o.ReviewUntil.After(now) &&
		!o.ReviewUntil.After(now.Add(30*time.Second)) && !o.ReviewUntil.After(o.ObserveUntil) &&
		!o.ObserveUntil.After(now.Add(180*time.Second)) && !o.ObserveUntil.After(expires)
}

func (s *ins01Submitter) submit(ctx context.Context, e machines.UpgradeHeartbeatEvidence) error {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.claimed.CompareAndSwap(false, true) || s.link == nil || s.cp == nil {
		return errINS01Peer
	}
	original := e
	if e.Forward != nil {
		snapshot := *e.Forward
		original.Forward = &snapshot
	}
	scope, bundle := s.scope.Load(), s.bundle.Load()
	end, ok := ctx.Deadline()
	// Shorten the local windows before sending their UTC timestamps to the
	// independently synchronized operator. The original owner never gains time.
	now := time.Now().UTC()
	if cap := now.Add(177 * time.Second); end.After(cap) {
		end = cap
	}
	if cap := now.Add(27 * time.Second); e.ReviewUntil.After(cap) {
		e.ReviewUntil = cap
	}
	offer := ins01CoordinateOffer{ins01ObservedRegistration(e), e.ReviewUntil, end.UTC()}
	if !ok || scope == nil || bundle == nil || !offer.valid(time.Now()) {
		return errINS01Peer
	}
	review, err := scope.review(*bundle, offer.Registration)
	if err != nil {
		return errINS01Peer
	}
	digest := ins01Digest(review)
	o := machines.UpgradeObservation{Actor: s.actor, LoginEvent: s.login, ObserveUntil: offer.ObserveUntil, Evidence: e}
	if _, err := o.MarshalPacket(); err != nil {
		return errINS01Peer
	}
	if s.link.exchange(ctx, func() error {
		step, cancel := context.WithDeadline(ctx, offer.ReviewUntil)
		defer cancel()
		var reply ins01CoordinateAccepted
		c := s.link.channel
		if c.SetDeadline(offer.ReviewUntil) != nil || ins01Send(c, offer) != nil || s.link.approveReview(step, digest) != nil || ins01Receive(c, &reply) != nil ||
			reply.Approved != digest || step.Err() != nil || s.startCustody(step, *bundle, offer, digest) != nil ||
			step.Err() != nil || httpapi.SendUpgradeObservation(ctx, s.cp, o) != nil ||
			step.Err() != nil || ins01Send(c, ins01CoordinateArmed{digest}) != nil || c.SetDeadline(offer.ObserveUntil) != nil {
			return errINS01Peer
		}
		var done ins01CoordinateConfirmed
		if ins01Receive(c, &done) != nil || done.Confirmed != digest || !s.confirmed.CompareAndSwap(nil, &done) {
			return errINS01Peer
		}
		return nil
	}) != nil || !s.retainConfirmation(original, offer.ObserveUntil) {
		return errINS01Peer
	}
	return nil
}
