//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const (
	ins01LaunchAction  = "peer-crash-v1"
	ins01LaunchMessage = "verified installer crash and synced eight-stage rollback"
	ins01Signal        = 9
	// Reopening the intent under the restoration locks brackets each
	// of the two reservation reads with a separate custodian challenge.
	ins01RecoveryChallenges = 2 * 2
)

type ins01CrashResult struct {
	Decision, Heartbeat string
	Terminal            serviceinstall.INS01Recovered
}

func (r ins01ParentResult) validRecovery() bool {
	v, c := r.Interrupted, r.Recovery
	if c == nil || !ins01ExpectedPin(c.Decision) || !ins01ExpectedPin(c.Heartbeat) ||
		c.Decision == c.Heartbeat || c.Decision == r.Review || c.Heartbeat == r.Review {
		return false
	}
	t := c.Terminal
	return t.Plan == v.Plan && t.Count == 8 && t.Outcome == "rolled_back" && ins01ExpectedPin(t.Receipt) &&
		ins01ExpectedPin(t.Generation) && t.Generation != v.Generation && ins01ExpectedPin(t.LastStage) && t.LastStage != v.LastStage
}

func ins01HealthActive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	end, ok := ctx.Deadline()
	return ok && time.Now().Before(end)
}

func (s *ins01Submitter) restartActive(r upgradegrant.RollbackHeartbeatRegistration) bool {
	return s.recovery != nil && *s.recovery == r && !s.claimed.Load() && s.confirmed.Load() == nil
}

type ins01RecoveryRequest struct {
	Stop                     serviceinstall.INS01Interrupted
	Completion, Interruption string
	Until                    time.Time
}

// Recompute both links independently of any offered invocation or receipt.
func (v ins01RecoveryRequest) binding() upgradegrant.ReplayBinding {
	return upgradegrant.ReplayBinding{FromReceiptSHA256: v.Completion, PlanSHA256: v.Stop.Plan, AuthorizationSHA256: v.Stop.Authorization}
}
func (v ins01RecoveryRequest) links() (string, string) {
	previous := v.Stop.Plan
	stage := func(name string) string {
		raw, _ := json.Marshal(struct {
			Stage          string
			Binding        upgradegrant.ReplayBinding
			PreviousSHA256 string
		}{name, v.binding(), previous})
		return ins01Digest(raw)
	}
	for _, name := range upgradegrant.CompletedStages()[:7] {
		previous = stage(name)
	}
	return previous, stage("rollback_intent")
}

func (v ins01RecoveryRequest) digest(scope ins01PeerScope, bundle serviceinstall.INS01ChildChannels, now time.Time) string {
	h := v.Stop
	swapped, _ := v.links()
	if !ins01ExpectedPin(v.Interruption) || v.Interruption != scope.interruptDigest(bundle) || !ins01ExpectedPin(v.Completion) ||
		!ins01ExpectedPin(h.Authorization) || h.Signal != 9 || h.Stage != "swapped" || h.Count != 7 || h.Plan != scope.Plan ||
		h.Generation != scope.SourceGeneration || h.LastStage != swapped || !v.Until.After(now) || v.Until.After(now.Add(30*time.Second)) {
		return ""
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return ins01Digest(append([]byte("shapebox/ins01-restore-swapped/v1\x00"), raw...))
}

type ins01RecoveryOffer struct {
	Decision                  string
	Registration              upgradegrant.RollbackHeartbeatRegistration
	ReviewUntil, ObserveUntil time.Time
}

func (o ins01RecoveryOffer) digest(v ins01RecoveryRequest, scope ins01PeerScope, decision string, now time.Time) string {
	r := o.Registration
	_, last := v.links()
	if !ins01ExpectedPin(decision) || decision != o.Decision || decision == v.Interruption || !r.Valid() || r.Binding != v.binding() ||
		r.SourceGeneration != scope.SourceGeneration || r.Node != scope.Node || r.Certificate != scope.Certificate ||
		r.RollbackIntentSHA256 != last || r.RollbackIntent.After(now) || !o.ReviewUntil.After(now) || o.ReviewUntil.After(now.Add(30*time.Second)) ||
		o.ReviewUntil.After(o.ObserveUntil) || o.ObserveUntil.After(now.Add(180*time.Second)) || o.ObserveUntil.After(r.Expires) {
		return ""
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	return ins01Digest(append([]byte("shapebox/ins01-restored-heartbeat/v1\x00"), raw...))
}

func (l *ins01Link) approveRecovery(ctx context.Context, until time.Time, digest string) error {
	if !ins01ExpectedPin(digest) || !ins01HealthActive(ctx) || l.channel.SetDeadline(until) != nil {
		return errINS01Peer
	}
	step, stop := context.WithDeadline(ctx, until)
	defer stop()
	if l.approveReview(step, digest) != nil || step.Err() != nil {
		return errINS01Peer
	}
	if l.local.public.Side == ins01Operator {
		return ins01Send(l.channel, ins01CoordinateAccepted{digest})
	}
	var reply ins01CoordinateAccepted
	if l.local.public.Side != ins01Installed || ins01Receive(l.channel, &reply) != nil || reply.Approved != digest || step.Err() != nil {
		return errINS01Peer
	}
	return nil
}

func (s *ins01Submitter) runInterrupt(ctx context.Context, in serviceinstall.INS01LaunchInput, approved func(string) bool, p ins01ParentApproval, g *ins01GuestGuard, db *sql.DB, schema string) (serviceinstall.INS01Interrupted, *ins01CrashResult, string) {
	w := &ins01RestartWitness{peer: s, approval: p, guard: g, db: db, schema: schema}
	run := &ins01RecoveryRun{w: w, approved: approved}
	authorize := func(step context.Context, v serviceinstall.INS01Interrupted) error {
		if run.decision != "" || !run.live(step, v.Plan) || s.recovery != nil {
			return errINS01Peer
		}
		scope, bundle := *s.scope.Load(), *s.bundle.Load()
		req, cancel := context.WithTimeout(step, 27*time.Second)
		defer cancel()
		until, _ := req.Deadline()
		run.request = ins01RecoveryRequest{v, p.Completion, scope.interruptDigest(bundle), until.UTC()}
		digest := run.request.digest(scope, bundle, time.Now())
		if !ins01ExpectedPin(digest) || digest == p.Review || s.link.exchange(req, func() error {
			if ins01Send(s.link.channel, run.request) != nil {
				return errINS01Peer
			}
			return s.link.approveRecovery(req, until, digest)
		}) != nil || !run.live(req, v.Plan) {
			return errINS01Peer
		}
		run.decision = digest
		return nil
	}
	v, t, why := serviceinstall.INS01CrashAtSwap(ctx, in, approved, serviceinstall.INS01Recovery{Authorize: authorize, Arm: run.arm, Observe: w.observe})
	if run.close != nil && run.close() != nil && why == "" {
		why = "crash-custody-close"
	}
	if why != "" {
		if run.phase != "" && (why == "crash-node-confirm" || why == "crash-restart-arm") {
			why = run.phase
		}
		if w.refusal != "" && (why == "crash-node-post" || why == "crash-node-qualification") {
			why = w.refusal
		}
		// Record a permanent guard loss before normal cleanup closes it.
		// Keep the refusal independent of the contents of the channel.
		select {
		case <-g.lost:
			why = g.loss
		default:
		}
		if ctx.Err() == context.Canceled {
			why = "crash-session-canceled"
		} else if ctx.Err() == context.DeadlineExceeded {
			why = "crash-session-expired"
		}
		return serviceinstall.INS01Interrupted{}, nil, why
	}
	if !run.retained || run.request.Stop != v || s.recovery == nil || w.posted.invocation == "" ||
		t.Receipt == p.Completion || t.Generation != s.recovery.Generation || t.LastStage != s.recovery.RollbackIntentSHA256 || !run.live(ctx, v.Plan) {
		return serviceinstall.INS01Interrupted{}, nil, "crash-custody"
	}
	return v, &ins01CrashResult{run.decision, run.review, t}, ""
}
