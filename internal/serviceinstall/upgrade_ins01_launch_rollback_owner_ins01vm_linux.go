//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"context"
	"database/sql"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// DB is a separately provisioned audit reader. The caller retains its
// independently selected login event, actor, signing identity and channels.
type INS01RollbackPost struct {
	// Observe schedules the harness's next sample after the live node's
	// own operation. It cannot confirm, authorize or release a heartbeat.
	Observe   func(context.Context, upgradegrant.RollbackHeartbeatRegistration, bool) error
	DB        *sql.DB
	Audit     func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (audit.RollbackAuditPins, error)
	WithReads func(context.Context, func(context.Context, INS01RollbackReads) error) error
}

// Deliberately separate from upgradegrant.Terminal. Nothing here authorizes
// reporting a forward completion, clearing the owner slot or retrying.
type INS01RollbackResult struct {
	Plan, Receipt, Generation, Inventory string
	Runtime                              INS01RollbackRuntimeReport `json:"-"`
	// These are local inputs to the two independent inventory reads.
	// The operator and the public result do not receive them.
	Confirmation upgradegrant.RollbackHeartbeatConfirmation `json:"-"`
	VerifiedAt   time.Time                                  `json:"-"`
}

type ins01RollbackOwner struct {
	INS01RollbackPost
	result INS01RollbackResult
}

func INS01LaunchRollback(ctx context.Context, in INS01LaunchInput, post INS01RollbackPost) (INS01RollbackResult, string) {
	var zero INS01RollbackResult
	if !INS01RollbackPair || os.Getenv("SB_INS01_ACTION") != "peer-rollback-v1" || in.Pair != ins01RollbackReview ||
		post.DB == nil || post.Observe == nil || post.Audit == nil || post.WithReads == nil || upgradeReviewExpired(ctx) {
		return zero, "launch-request"
	}
	ctx, err := ins01GenerationContext(ctx)
	if err != nil {
		return zero, "launch-rollback-reader"
	}
	in.waitRollback = post.Observe
	owner := ins01RollbackOwner{INS01RollbackPost: post}
	terminal, why := ins01Launch(ctx, in, owner.launch)
	if why != "" {
		return zero, why
	}
	out := owner.result
	if terminal != (upgradegrant.Terminal{}) || !validHash(out.Plan) || !validHash(out.Receipt) || !validHash(out.Inventory) ||
		!validHash(out.Generation) || out.Generation == in.Enrolled.Generation || out.Receipt == in.Completion ||
		upgradeReviewExpired(ctx) || in.Protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, "launch-rollback-result"
	}
	return out, ""
}

// Create a single durable genesis archive and pin log before the child can
// receive its approval. A prior or partial attempt is never reused.
func (a *ins01LaunchAuthorities) reserveRollback(ctx context.Context) (*ins01Settlement, error) {
	root, err := ins01ArchiveSubdir(ins01HealthParent, "settlement")
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	store, err := ins01ArchiveSubdir(ins01SettlementRoot, "archive")
	if err != nil {
		root.Close()
		return nil, ErrRecoveryRequired
	}
	pins, err := ins01ArchiveSubdir(ins01SettlementRoot, "pins")
	_, exact := ins01InventoryDir(root, "archive", "pins")
	if root.Close() != nil || !exact || err != nil {
		store.Close()
		if pins != nil {
			pins.Close()
		}
		return nil, ErrRecoveryRequired
	}
	s, err := a.reserveSettlement(ctx, store, pins)
	if err != nil {
		store.Close()
		pins.Close()
		return nil, ErrRecoveryRequired
	}
	return s, nil
}

// Share the production reservation, grant, process exchange and stage
// observer. Keep the same active owner lease across Wait, independent DATA
// acquisition, audit verification and CAS. There is no second launch.
func (p *ins01RollbackOwner) launch(ctx, step context.Context, stop context.CancelFunc, s *ins01LaunchSession, image *os.File,
	listener UpgradeListener, lost <-chan struct{}, actor string, join func() error) (why string) {
	joined := false
	defer func() {
		if !joined {
			stop()
			_ = join()
		}
	}()
	t := s.timeline
	d := t.draft
	scope, err := installedLaunchScope(d.reviewed, d.next.Plan, d.next.Observation, d.scope.forward)
	if err != nil || scope != d.scope || !t.archive.provisioned(scope, t.root) || !upgradeID.MatchString(actor) ||
		upgradeReviewExpired(step) || d.in.protected(step) != nil {
		return "launch-rollback-scope"
	}
	runtimeBefore, err := d.rollbackRuntimeBefore(step)
	if err != nil {
		return "launch-rollback-runtime-before"
	}
	reserved, err := d.authorities.reserveRollback(step)
	if err != nil {
		return "launch-rollback-inventory"
	}
	defer func() {
		a, b := reserved.archive.dir.Close(), reserved.pins.dir.Close()
		if a != nil || b != nil {
			why = "launch-rollback-close"
		}
	}()
	// The test supervisor retains comparison inputs independently of the
	// operator archive, DATA and the two live handoff directories.
	comparison, err := ins01ArchiveSubdir(ins01HealthParent, "comparison")
	if err != nil {
		return "launch-rollback-inventory"
	}
	defer func() {
		if comparison.Close() != nil && why == "" {
			why = "launch-rollback-close"
		}
	}()
	if s.barrier == nil || !s.barrier.rollback.comparison.CompareAndSwap(nil, &ins01Comparison{dir: comparison}) {
		return "launch-rollback-inventory"
	}
	lease, err := acquireUpgradeOwnerLease(ctx, t.root, t.pin, scope, lost, d.in.protected)
	if err != nil {
		return "launch-rollback-owner"
	}
	attempted := false
	defer func() {
		if lease.finishLaunch(!attempted || why == "") != nil && why == "" {
			why = "launch-rollback-owner"
		}
	}()
	parent, err := newInstalledParent(ctx, scope, lease.grant, d.next.Observation, d.in, listener)
	if err != nil {
		return "launch-rollback-parent"
	}
	l := parent.life
	defer func() {
		if (l.Close() != nil || upgradeReviewExpired(step)) && why == "" {
			why = "launch-rollback-lifetime"
		}
	}()
	if parent.trust != t.trust || !reserved.original(step) || d.in.protected(step) != nil {
		return "launch-rollback-reservation"
	}
	attempted = true
	if l.reserveLaunch(parent.trust) != nil {
		return "launch-rollback-reservation"
	}
	var forward forwardWitness
	raw, err := l.exchangeChild(image, []string{installedUpgradeChildCommand}, scope.admissionTicket(parent.trust),
		func(current context.Context, peer installedStagePeer) error {
			peer.forward, peer.intent = &forward, t.archive
			return serveInstalledObservations(current, peer, scope.reviewed, d.next.Plan, d.next.Observation,
				parent.input, s.rollbackProtect, parent.listener, s.rollbackReady)
		})
	if err != nil || raw != "" {
		stop()
	}
	retired := join()
	joined = true
	if err != nil || raw != "" || retired != nil || forward.journal != nil || len(forward.times) != 0 ||
		!s.rollbackReaped(l.waitedAt) || l.intact(step) != nil || !t.holds(step) || !reserved.original(step) {
		return s.refusal()
	}
	// The lifetime's owner loss and original forward deadline are both
	// effective during the separate, bounded post-child protocol.
	review, cancel := context.WithTimeout(l.forward, 30*time.Second)
	defer cancel()
	if p.settle(review, s, l, reserved, actor) != nil || l.intact(step) != nil || !t.holds(step) || upgradeReviewExpired(review) {
		return "launch-rollback-settlement"
	}
	runtimeReport, err := s.rollbackRuntimeAfter(review, runtimeBefore, p.result)
	if err != nil || l.intact(step) != nil || !t.holds(step) || upgradeReviewExpired(review) {
		return "launch-rollback-runtime-after"
	}
	p.result.Runtime = runtimeReport
	return ""
}

func (s *ins01LaunchSession) rollbackReaped(at time.Time) bool {
	if s == nil || s.timeline == nil || s.timeline.draft == nil || s.barrier == nil || !s.barrier.used.Load() ||
		s.process != nil || s.phase != "retirement" || !s.started.Load() || !s.announced.Load() || !s.ended.Load() ||
		s.failed.Load() || s.timeline.failed.Load() || at.IsZero() || at.After(time.Now()) || !at.Before(s.timeline.draft.scope.forward) {
		return false
	}
	m := &s.barrier.rollback
	pin, reg := m.readback.Load(), m.registration.Load()
	h, o := s.holder.Load(), s.timeline.stage.Load()
	return m.source.Load() != nil && m.matched.Load() && m.ready.Load() && m.selector.Load() != nil &&
		pin != nil && reg != nil && pin.registration == *reg && m.selector.Load().Registration() == *reg && reg.Valid() &&
		!at.Before(reg.RollbackIntent) && at.Before(reg.Expires) &&
		m.restored.Load() != nil && h != nil && !h.lost.Load() && o != nil && h.stage.Load() == o &&
		!o.failed.Load() && !o.retired.Load() && o.admissionClosed.Load() && s.timeline.record.Load() != nil
}
