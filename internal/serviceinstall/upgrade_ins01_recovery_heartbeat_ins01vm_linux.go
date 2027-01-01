//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"math"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type ins01CrashConfirm = func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error)

// INS01CrashHeartbeat registers the independent measurement with the
// authenticated operator while the node is stopped. CoordinateRollback
// must call observe on both sides of the actual confirmation, after the
// node's first POST and before the listener releases the node.
type INS01CrashHeartbeat func(ctx context.Context, evidence machines.UpgradeHeartbeatEvidence,
	observe func(context.Context) (string, error)) (ins01CrashConfirm, error)

// Only the direct parent's seven observations and fresh, synced eighth
// observation can enter this branch. Keep the ordinary restart windows
// separate. Reconstruct the registration without consulting the request.
func (o *ins01RollbackObserver) crashEvidence(now, review time.Time) (machines.UpgradeHeartbeatEvidence, bool) {
	var zero machines.UpgradeHeartbeatEvidence
	p, b := o.proof, o.plan.Binding
	if !o.first(o.journal) || len(o.journal.records) != 1 || !o.issuerMatches() || o.at.Location() != time.UTC ||
		o.at.Before(p.IntentTime) || o.at.After(now) || !review.After(now) || review.After(now.Add(30*time.Second)) ||
		review.After(p.CertificateExpires) || review.After(o.plan.Authorization.Payload.ExpiresAt) ||
		o.sequence < 0 || o.sequence >= math.MaxInt64-1 || p.NodeID != o.in.Enrollment.Node ||
		p.Generation.SHA256() != o.in.Enrollment.Generation || b.ManifestSHA256 != o.in.ManifestSHA256 ||
		b.TargetAgentSHA256 != o.in.TargetSHA256 || p.HeadReceiptSHA256 != o.in.InstallSHA256 {
		return zero, false
	}
	dir := o.journal.attempts[0]
	records := o.journal.records[dir]
	prior := upgradeReplayHistory{InstallReceiptSHA256: o.in.InstallSHA256, Attempts: []upgradeReplayAttempt{}, PendingResolved: true}
	tail := upgradeInterruptedTail{NodeID: p.NodeID, Reviewed: o.in.PlanSHA256, Directory: dir, Proof: p,
		Records: records, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	if len(records) != 9 || activeRollbackPredecessor(p, 7) != "swapped" || checkUpgradeRollbackIntent(prior, tail) != nil {
		return zero, false
	}
	g, err := expectedUpgradeGeneration(o.plan, p, true, o.inode)
	if err != nil || !g.ValidQualificationGeneration() || g.SHA256() != o.generation {
		return zero, false
	}
	intent := records["rollback_intent.json"]
	reg := upgradegrant.RollbackHeartbeatRegistration{
		Node: p.NodeID, Certificate: o.in.Enrollment.Fingerprint, Expires: p.CertificateExpires.UTC(),
		Sequence: o.sequence + 1, Generation: o.generation, SourceGeneration: o.in.Enrollment.Generation,
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: o.in.InstallSHA256, PlanSHA256: o.in.PlanSHA256, AuthorizationSHA256: b.AuthorizationSHA256},
		IssuerHeadSHA256: o.head.HeadSHA256, RollbackIntentSHA256: hash([]byte(intent)),
		Intent: p.IntentTime, RollbackIntent: o.at,
	}
	if !reg.Valid() {
		return zero, false
	}
	return machines.UpgradeHeartbeatEvidence{Head: o.head, ReviewUntil: review, Rollback: &machines.UpgradeRollbackEvidence{
		Registration: reg, IntentRecord: intent, TargetManifest: b.ManifestSHA256, TargetHelper: b.TargetAgentSHA256,
		Prior: machines.UpgradePriorJournal{NodeID: p.NodeID, InstallSHA256: o.in.InstallSHA256, HeadSHA256: o.in.InstallSHA256,
			PendingResolved: true, Attempts: []machines.UpgradePriorAttempt{}},
	}}, true
}

// Read through the original supervisor descriptors, separately from the
// locked writer. The parent's guard keeps the restored files, release
// inodes, owner slot, fleet pin and worker exclusion live throughout.
func (r *ins01CrashRestore) heartbeatObserver(ctx context.Context, d *ins01LaunchDraft) (*ins01RollbackObserver, error) {
	if upgradeReviewExpired(ctx) || r == nil || d == nil || d.authorities == nil || r.held == nil || r.agent == nil ||
		r.agent.lock == nil || !r.agent.intact() || r.lease == nil || !r.lease.Intact() || r.restored == nil ||
		!r.restored.nodeAttempted || r.restored.consumed || len(r.in.prior) != 7 || !r.in.validObservations(r.proof) ||
		r.restored.intentAt.Before(r.in.prior[6]) || r.issuer.Count != 1 || d.in.state != r.input.state ||
		d.in.roots != r.input.roots || d.source != r.original || d.reviewed != r.in.reviewed ||
		d.in.catalog.Initial != r.in.initial || len(d.in.rows) != 1 || hash([]byte(d.in.rows[0])) != r.issuer.SHA256 ||
		!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) || r.held(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	initial := d.in.catalog.Initial
	o := &ins01RollbackObserver{lease: r.lease, at: r.restored.intentAt}
	o.in = INS01ObservationInput{Data: d.in.state.data, Agent: d.in.state.agent, PlanSHA256: d.reviewed,
		InstallSHA256: hash([]byte(initial.Completion)), ManifestSHA256: ins01LaunchTarget, TargetSHA256: ins01LaunchAgent,
		IssuerHeadSHA256: r.issuer.SHA256, Issuer: d.authorities.head, NodeCA: d.in.ca, Protected: r.held,
		Enrollment: INS01VMEnrollment{Node: d.scope.node, Generation: d.scope.generation, Fingerprint: d.in.enrolled}}
	o.roots, o.state, o.proof.IntentTime = d.in.roots, d.in.state, r.in.prior[0]
	if !d.next.canonicalRecords(&o.plan, &o.proof.upgradePlanEvidence) || hash([]byte(d.next.Plan)) != d.reviewed ||
		!reflect.DeepEqual(o.proof, r.proof) || !reflect.DeepEqual(o.plan, r.plan) ||
		decode([]byte(initial.NodeConfig), &o.config) != nil || o.config.ExpectedNodeID != d.scope.node ||
		hash([]byte(initial.NodeConfig)) != o.proof.Installed.NodeConfig.SHA256 || hash(o.in.NodeCA) != o.proof.Installed.NodeCA.SHA256 {
		return nil, ErrRecoveryRequired
	}
	var err error
	o.head, err = d.authorities.head(ctx)
	if err != nil || !o.issuerMatches() || o.head.CanonicalBytes != len(d.in.rows[0]) || !o.state.intact(o.proof) {
		return nil, ErrRecoveryRequired
	}
	o.journal, err = scanUpgradeRecords(o.in.Data)
	if err != nil || !o.first(o.journal) || !reflect.DeepEqual(o.journal, r.restored.journal) {
		return nil, ErrRecoveryRequired
	}
	o.before, o.sequence, err = o.identity()
	id := r.agent.identity
	if err != nil || o.before != (observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}) {
		return nil, ErrRecoveryRequired
	}
	p := o.proof.Installed
	o.helper, err = observeStoppedUpgrade(ctx, p.Agent.SHA256, p)
	h := o.helper
	if err != nil || !r.stopped.units.unchangedPeers(h) || !h.helper.validInvocation() ||
		h.helper.invocation == d.source.helper.invocation || h.helper.invocation == d.source.node.invocation ||
		h.process.executable != d.source.process.executable || h.process.start <= d.source.process.start || !o.owns(ctx, h.process) {
		return nil, ErrRecoveryRequired
	}
	g, err := ins01ObservedGeneration(ctx, h.process.pid)
	o.inode, o.generation = g.Generation.CgroupInode, g.SHA256
	if err != nil || !o.generationMatches(g) || !o.crashStopped(ctx, r.agent) {
		return nil, ErrRecoveryRequired
	}
	return o, nil
}

func (o *ins01RollbackObserver) crashIntact(ctx context.Context) bool {
	if !o.guarded(ctx) || !o.state.intact(o.proof) {
		return false
	}
	j, err := scanUpgradeRecords(o.in.Data)
	return err == nil && reflect.DeepEqual(j, o.journal) && o.owns(ctx, o.helper.process) && !upgradeReviewExpired(ctx)
}

func (o *ins01RollbackObserver) crashStopped(ctx context.Context, agent *stoppedAgent) bool {
	if !agent.intact() || !o.crashIntact(ctx) || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return false
	}
	p := o.proof.Installed
	u, err := observeStoppedUpgrade(ctx, p.Agent.SHA256, p)
	if err != nil || !o.helper.sameStoppedStart(u, o.proof.Host.MemoryTotalBytes) {
		return false
	}
	id, seq, err := o.identity()
	return err == nil && id == o.before && seq == o.sequence && agent.intact() && !upgradeReviewExpired(ctx)
}

// Each operator read brackets its own journal and generation samples with
// both process identities. A change to either invocation, the replacement
// identity, the selector or any signed pin invalidates the entire attempt.
func (o *ins01RollbackObserver) crashSample(ctx context.Context, reader nodeHealthReader, baseline nodeHealthBaseline, posted *observerIdentity) (string, error) {
	reg := o.registration
	if !o.crashIntact(ctx) {
		return "", ErrRecoveryRequired
	}
	if o.selector == nil {
		s, err := upgradegrant.ReadRollbackSelector()
		if err != nil || s == nil || s.Registration() != reg {
			return "", ErrRecoveryRequired
		}
		o.selector = s
	}
	if !o.selector.Intact() {
		return "", ErrRecoveryRequired
	}
	live := runningReportReview{observeRunningUpgrade, ins01ObservedGeneration}
	got, err := baseline.reviewWindow(ctx, o.proof, o.plan, reader, reader.check, func(step context.Context, inspect func(runningUpgradeUnits) error) (string, error) {
		return live.compareProcesses(step, o.proof.Installed, o.helper.bootID, o.helper.process.executable, o.generationMatches, func(u runningUpgradeUnits) error {
			if !o.helper.sameStartHelper(u) || u.nodeProcess.start <= u.process.start || u.node.started < baseline.from ||
				o.units != (runningUpgradeUnits{}) && u != o.units || inspect(u) != nil {
				return ErrRecoveryRequired
			}
			o.units = u
			return nil
		})
	})
	if err != nil || got != reg.Generation || !o.selector.Intact() || !o.crashIntact(ctx) {
		return "", ErrRecoveryRequired
	}
	id, seq, err := o.identity()
	if err != nil || seq != reg.Sequence || id.file.Dev != o.before.file.Dev || id.file.Ino == o.before.file.Ino ||
		id.state.Dev != o.before.state.Dev || id.state.Ino != o.before.state.Ino ||
		*posted != (observerIdentity{}) && id != *posted || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	*posted = id
	return o.units.node.invocation, nil
}

// The two reads belong only to this one live operator call. No early,
// extra or failed read can be replaced by a later successful observation.
type ins01CrashReadings struct {
	mu         sync.Mutex
	sample     func(context.Context) (string, error)
	wait       context.Context
	invocation string
	count      int
	failed     bool
}

func (v *ins01CrashReadings) observe(ctx context.Context) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.failed && v.sample != nil && v.count < 2 && !upgradeReviewExpired(v.wait) && !upgradeReviewExpired(ctx) {
		id, err := v.sample(ctx)
		if err == nil && id == v.invocation && !upgradeReviewExpired(v.wait) && !upgradeReviewExpired(ctx) {
			v.count++
			return id, nil
		}
	}
	v.failed = true
	return "", ErrRecoveryRequired
}

func (v *ins01CrashReadings) confirm(ctx context.Context, id string, reg upgradegrant.RollbackHeartbeatRegistration, wait ins01CrashConfirm) (upgradegrant.RollbackHeartbeatConfirmation, error) {
	var zero upgradegrant.RollbackHeartbeatConfirmation
	v.mu.Lock()
	if v.failed || v.wait != nil || wait == nil || !upgradegrant.ValidServiceInvocation(id) || upgradeReviewExpired(ctx) {
		v.failed = true
		v.mu.Unlock()
		return zero, ErrRecoveryRequired
	}
	v.wait, v.invocation = ctx, id
	v.mu.Unlock()
	result, err := wait(ctx, id)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sample = nil
	if err != nil || v.failed || v.count != 2 || !result.Matches(reg, id) || result.AcceptedAt.After(time.Now()) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return result, nil
}

func (r *ins01CrashRestore) prepareHeartbeat(d *ins01LaunchDraft, arm INS01CrashHeartbeat) func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (ins01CrashConfirm, error) {
	var used atomic.Bool
	return func(ctx context.Context, request upgradegrant.RollbackHeartbeatRegistration) (ins01CrashConfirm, error) {
		if !used.CompareAndSwap(false, true) || arm == nil || !request.Valid() || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		until, ok := ctx.Deadline()
		if !ok || until.After(request.Expires) || until.After(time.Now().Add(180*time.Second)) {
			return nil, ErrRecoveryRequired
		}
		o, err := r.heartbeatObserver(ctx, d)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		now := time.Now().UTC()
		review, end, ok := ins01ObservationTimes(now, time.Time{}, until, o.plan.Authorization.Payload.ExpiresAt)
		e, valid := o.crashEvidence(now, review)
		if !ok || !valid || e.Rollback.Registration != request || end.Before(until) || !time.Now().Before(review) {
			return nil, ErrRecoveryRequired
		}
		o.registration = request
		reader := nodeHealthReader{readNodeHealthJournal, restartClock(nodeHealthUsec)}
		baseline, err := reader.capture(ctx, o.helper.bootID, d.reviewed)
		if err != nil || !baseline.matchesRestoredHelper(o.proof, o.helper, o.generation) || !time.Now().Before(review) {
			return nil, ErrRecoveryRequired
		}
		var posted observerIdentity
		reads := &ins01CrashReadings{sample: func(step context.Context) (string, error) {
			return o.crashSample(step, reader, baseline, &posted)
		}}
		pin := *e.Rollback
		wait, err := arm(ctx, e, reads.observe)
		if err != nil || wait == nil || !reflect.DeepEqual(*e.Rollback, pin) || !time.Now().Before(review) ||
			!o.sameHelper(ctx) || !o.crashStopped(ctx, r.agent) || !time.Now().Before(review) {
			return nil, ErrRecoveryRequired
		}
		return func(step context.Context, id string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
			return reads.confirm(step, id, request, wait)
		}, nil
	}
}
