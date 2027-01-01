//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Neither interruption profile may dispatch the candidate.
// The operator instead approves a specific stop before the installer
// receives its instructions. Only the original ci.4 to ci.5 pair applies.
const (
	ins01InterruptMode = true

	// Publish once. Reservation, source capture and two occupied-owner
	// comparisons challenge the independent pin on both sides of each read.
	ins01IntentRequests = 1 + 2*4 + ins01RecoveryChallenges
)

type ins01ParentResult struct {
	Interrupted serviceinstall.INS01Interrupted
	Review      string
	Recovery    *ins01CrashResult `json:",omitempty"`
}

func (r ins01ParentResult) valid() bool {
	v := r.Interrupted
	return r.validRecovery() && v.Signal == ins01Signal && v.Stage == "swapped" && v.Count == 7 && ins01ExpectedPin(v.Plan) && ins01ExpectedPin(v.Authorization) &&
		ins01ExpectedPin(v.Generation) && ins01ExpectedPin(v.LastStage) && ins01ExpectedPin(r.Review) && r.Review != ins01EligibleReview && r.Review != v.Plan
}

func (r ins01ParentResult) returnToParent(ctx, live context.Context, control net.Conn) error {
	if ctx == nil || live == nil || ctx.Err() != nil || live.Err() != nil || control == nil || !r.valid() {
		return errINS01Peer
	}
	return ins01Send(control, r)
}

func (s ins01PeerScope) interruptDigest(bundle serviceinstall.INS01ChildChannels) string {
	if !s.valid() || s.Completion != "" || serviceinstall.INS01RollbackPair {
		return ""
	}
	if _, err := ins01CheckPeers(bundle, ins01EligibleReview); err != nil {
		return ""
	}
	roles := ins01RoleDigest(bundle)
	if !ins01ExpectedPin(roles) {
		return ""
	}
	doc := struct {
		Action, Pair, Manifest, Helper, Stage, Roles string
		Scope                                        ins01PeerScope
	}{ins01LaunchAction, ins01EligibleReview, ins01TargetManifest, ins01TargetHelper, "swapped", roles, s}
	raw, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return ins01Digest(append([]byte("shapebox/ins01-interruption-review/v1\x00"), raw...))
}

func (l *ins01Link) reviewLaunch(ctx context.Context, scope ins01PeerScope, bundle serviceinstall.INS01ChildChannels) error {
	if ctx == nil || ctx.Err() != nil || l == nil || l.local == nil || l.local.public.Side != ins01Operator || l.channel == nil {
		return errINS01Peer
	}
	step, stop := context.WithTimeout(ctx, 27*time.Second)
	defer stop()
	digest := scope.interruptDigest(bundle)
	until, _ := step.Deadline()
	if !ins01ExpectedPin(digest) || l.channel.SetDeadline(until) != nil || l.approveReview(step, digest) != nil || step.Err() != nil {
		return errINS01Peer
	}
	if ins01Send(l.channel, ins01CoordinateAccepted{digest}) != nil {
		return errINS01Peer
	}
	return l.reviewRecovery(ctx, scope, bundle, digest)
}

func (l *ins01Link) interruptApproval(ctx context.Context, scope ins01PeerScope, bundle serviceinstall.INS01ChildChannels) string {
	if ctx == nil || ctx.Err() != nil || l == nil || l.local == nil || l.local.public.Side != ins01Installed {
		return ""
	}
	step, stop := context.WithTimeout(ctx, 27*time.Second)
	defer stop()
	digest := scope.interruptDigest(bundle)
	if !ins01ExpectedPin(digest) || l.exchange(step, func() error {
		var reply ins01CoordinateAccepted
		if l.approveReview(step, digest) != nil || ins01Receive(l.channel, &reply) != nil || reply.Approved != digest {
			return errINS01Peer
		}
		return step.Err()
	}) != nil {
		return ""
	}
	return digest
}

// The parent supplies the installation receipt for both launch profiles.
// Only the rollback peer protocol carries it in the peer scope as well.
func ins01InterruptRequest(in serviceinstall.INS01LaunchInput, p ins01ParentApproval) bool {
	return in.Pair == ins01EligibleReview && in.Pair == p.Pair &&
		ins01ExpectedPin(in.Completion) && in.Completion == p.Completion &&
		in.Enrolled.Node == p.Node && in.Enrolled.Generation == p.Generation &&
		in.Review == p.Review && in.Permit == p.Permit
}

func (s *ins01Submitter) launch(ctx context.Context, in serviceinstall.INS01LaunchInput, p ins01ParentApproval, g *ins01GuestGuard, db *sql.DB, schema string) (ins01ParentResult, string) {
	var zero ins01ParentResult
	if s == nil || s.link == nil || in.Open == nil || !ins01InterruptRequest(in, p) || s.completion != "" || g == nil || ctx == nil || ctx.Err() != nil ||
		os.Getenv("SB_INS01_ACTION") != ins01LaunchAction || !p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "interrupt-request"
	}
	var approved atomic.Pointer[string]
	var unexpected atomic.Bool
	open := in.Open
	in.Open = func(step context.Context, node, plan string) (serviceinstall.INS01OwnerLinks, error) {
		links, err := open(step, node, plan)
		if err != nil {
			return links, err
		}
		issue := links.Issue
		links.Issue = func(child context.Context, keys serviceinstall.INS01ChildKeys) (serviceinstall.INS01ChildChannels, error) {
			var none serviceinstall.INS01ChildChannels
			scope := s.scope.Load()
			if issue == nil || scope == nil || scope.Node != node || scope.Plan != plan || approved.Load() != nil {
				return none, errINS01Peer
			}
			bundle, err := issue(child, keys)
			if err != nil {
				return none, errINS01Peer
			}
			digest := s.link.interruptApproval(child, *scope, bundle)
			if !ins01ExpectedPin(digest) || digest == p.Review || s.scope.Load() != scope || child.Err() != nil || !approved.CompareAndSwap(nil, &digest) {
				return none, errINS01Peer
			}
			return bundle, nil
		}
		return links, nil
	}
	// No fallback to either normal confirmation path, even if the boundary
	// is missed. Treat an attempted dispatch as a failed rehearsal.
	in.Submit = func(context.Context, machines.UpgradeHeartbeatEvidence) error {
		unexpected.Store(true)
		return errINS01Peer
	}
	in.ObserveQualification = func(context.Context, machines.UpgradeHeartbeatEvidence, func(context.Context) error) error {
		unexpected.Store(true)
		return errINS01Peer
	}
	bound := func(plan string) bool {
		scope, bundle, digest := s.scope.Load(), s.bundle.Load(), approved.Load()
		return !unexpected.Load() && !s.claimed.Load() && s.confirmed.Load() == nil && s.qualification.Load() == nil && scope != nil && bundle != nil && digest != nil &&
			scope.Plan == plan && scope.Node == p.Node && scope.SourceGeneration == p.Generation && *digest == scope.interruptDigest(*bundle) && ctx.Err() == nil
	}
	v, recovered, why := s.runInterrupt(ctx, in, bound, p, g, db, schema)
	if why != "" {
		return zero, why
	}
	if !bound(v.Plan) || v.Generation != p.Generation || !p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "interrupt-owner"
	}
	result := ins01ParentResult{v, *approved.Load(), recovered}
	if !result.valid() {
		return zero, "interrupt-result"
	}
	return result, ""
}
