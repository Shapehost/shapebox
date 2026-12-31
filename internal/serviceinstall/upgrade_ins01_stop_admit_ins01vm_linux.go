//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

func (x *ins01StopBinding) finishStage(ctx context.Context, t *ins01StagedTarget, b ins01StageBoundary, key ed25519.PrivateKey, clock upgradeStageClock) bool {
	if x == nil || x.self != x || x.watch == nil || x.writer == nil || x.writer.target != t ||
		x.prepared || x.handed || x.finished || ctx == nil || reviewedINS01Stop(ctx) != x {
		return false
	}
	x.metrics.enter("admission")
	closed, err := t.stopAdmission(ctx, b, key, clock)
	if err != nil {
		return false
	}
	x.metrics.enter("owner_pin")
	if !t.rememberClosed(ctx, b, key, closed) {
		return false
	}
	if x.afterClose != nil {
		if x.probed || x.afterClose(x, ctx, t, b, closed) != nil {
			return false
		}
		x.probed = true
	}
	return true
}

// Called on both sides of claim retirement. Test the original receipt,
// watch and held descriptors without calling the observer recursively.
func (x *ins01StopBinding) closedState(m *ins01StageMirror, data *os.File, current *upgradeJournalSnapshot) bool {
	if x == nil || x.self != x || !x.prepared || !x.handed || !x.adopted() || x.claim == nil ||
		x.writer == nil || x.writer.failed.Load() || m == nil || m.claim != x.claim || m.stop != x ||
		m.closed.Load() == nil || !x.watch.receiptMatches(x.publication, x) ||
		!x.watch.confirmedStop(x.proof.Installed, x.confirmed) || !validHash(x.watch.dispatchDigest) ||
		!x.agent.intact() || !x.processes(true) || !x.watch.check(ins01StopWatching) {
		return false
	}
	return m.exactClosed(data, current, x.claim.transport.review.proposal.Plan) &&
		x.agent.intact() && x.watch.check(ins01StopWatching)
}

// The synchronous writer must finish its own append. An occupied slot or a
// journal found on disk cannot reconstruct the decision or its process watch.
type ins01ClosedAdmission struct {
	prefix  *freezePrefix
	stopped stoppedUpgradeUnits
	at      time.Time
	message []byte
	permit  []byte
}

// Compare a full scan (including both guard directories) against the original
// signed three-record snapshot. Only the publisher can install m.closed.
func (m *ins01StageMirror) exactClosed(data *os.File, journal *upgradeJournalSnapshot, plan string) bool {
	if m == nil || m.base == nil || m.files == nil || data == nil || journal == nil {
		return false
	}
	if prior := m.closed.Load(); prior != nil && !reflect.DeepEqual(journal, prior) {
		return false
	}
	before, reviewed := m.after.Load(), m.files.reviewed
	dir := "0001-" + reviewed
	if !m.decision.exactStaged(before, reviewed, plan) || len(journal.records[dir]) != 4 ||
		before.stamps[filepath.Join(data.Name(), "service-agent")].Ino == 0 ||
		before.stamps[filepath.Join(data.Name(), terminalStageName)].Ino == 0 {
		return false
	}
	path := filepath.Join(data.Name(), "service-upgrade", dir, "admission_closed.json")
	body, stamp := journal.records[dir]["admission_closed.json"], journal.stamps[path]
	if stamp.Dev != m.base.root.Dev || stamp.Ino == 0 || stamp.Size != int64(len(body)) ||
		before.stamps[path].Ino != 0 || journal.remaining < 0 {
		return false
	}
	prior := stageObserver{state: restoredObserverState{data: data}, reviewed: reviewed, previous: m.decision.staged}
	prior.journal = before
	return prior.acceptsAppend(journal, dir, "admission_closed")
}

// Reject a different watch, extended deadline or spent decision before
// signing. The watch consumes and rechecks the permit at actual dispatch.
func (w *ins01StopWatch) available(ctx context.Context, forward time.Time) bool {
	if ctx == nil || w == nil || w.self != w || w.window == nil || ctx.Value(ins01StopWatchKey{}) != w ||
		w.used.Load() || w.approved.Load() || w.closing.Load() || upgradeReviewExpired(ctx) || upgradeReviewExpired(w.window) {
		return false
	}
	end, ok := ctx.Deadline()
	limit, bounded := w.window.Deadline()
	return ok && bounded && !end.After(limit) && !end.After(forward) && time.Until(limit) <= 25*time.Second
}

// A failed job, a missing exit or another invocation cannot transition to
// the fourth observation. The signed decision only grants one node stop.
func (w *ins01StopWatch) confirmedStop(installed Plan, current stoppedUpgradeUnits) bool {
	if w == nil || w.self != w || !w.used.Load() || !w.approved.Load() || w.closing.Load() {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.phase == ins01StopVerified && current.validServices(installed, w.live.process.pid) &&
		current.sameStartHelper(w.live)
}

// The original full service samples are still taken by admissionStop. Check
// the pinned helper and service files again around each read of the freezer.
func (t *ins01StagedTarget) stopControl(b ins01StageBoundary, pin *upgradeFreezerPin) *upgradeFreezerControl {
	c, roots := b.claim, b.roots
	helper, writer := c.transport.source.process, t.gate.writer
	files := upgradeFormFiles{backups: b.backups, units: roots.units.pin, config: roots.config.pin}
	verify := func(step context.Context) error {
		if upgradeReviewExpired(step) || !roots.intact() || !b.stage.intact() || !stoppedUpgradeRoot(pin.root) ||
			!pin.intact() || !t.gate.active(c) || !c.held() || !b.source.fleet.Intact() ||
			writer.monitor.worker == nil || !writer.monitor.worker() ||
			!helper.holdsFleet(step, b.source.fleet.HeldBy) || !b.files.backups(roots.data) ||
			!ins01StageArchives(b.files.original) || !t.asset.intact(step) {
			return ErrRecoveryRequired
		}
		if !ins01WriterProcess(step, helper, 0, helperMemoryCgroup+"/supervisor") {
			return ErrRecoveryRequired
		}
		saved, live, err := files.confirm(step, b.files.forms)
		if err != nil || len(saved) != 3 || !maps.Equal(saved, live) {
			return ErrRecoveryRequired
		}
		staged := t.gate.mirror.Load().after.Load()
		current, err := writer.roots.scanRelease(step, helper.digest, b.files.reviewed, staged, false)
		if err != nil || current != t.releases || !roots.intact() || !pin.intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	return &upgradeFreezerControl{
		verify: verify,
		state: func() (bool, bool, error) {
			if !roots.intact() {
				return false, false, ErrRecoveryRequired
			}
			return pin.state()
		},
		write: func(bool) error { return ErrRecoveryRequired },
	}
}

// Called exactly once, synchronously inside copy after observing staged.
// Never fall back to a stage-only result, even if dispatch was uncertain.
func (t *ins01StagedTarget) stopAdmission(ctx context.Context, b ins01StageBoundary, key ed25519.PrivateKey, clock upgradeStageClock) (out *ins01ClosedAdmission, err error) {
	if ctx == nil || t == nil || t.gate.writer == nil {
		return nil, ErrRecoveryRequired
	}
	w, _ := ctx.Value(ins01StopWatchKey{}).(*ins01StopWatch)
	writer, c, data := t.gate.writer, b.claim, b.source.data
	defer func() {
		if err != nil || out == nil || writer.failed.Load() || upgradeReviewExpired(ctx) {
			writer.failed.Store(true)
			if w != nil && w.self == w && w.lose != nil {
				w.fail()
			}
			out, err = nil, ErrRecoveryRequired
		}
	}()
	s := reviewedINS01Stop(ctx)
	if s == nil || s.adopted() || c == nil || clock == nil || len(key) != ed25519.PrivateKeySize ||
		!w.available(ctx, c.transport.scope.forward) || reviewedINS01Retention(ctx) != writer ||
		b.roots == nil || data == nil || b.roots.data != data || b.backups == nil || b.timer == nil ||
		b.before == nil || b.files == nil || b.originals == nil || b.stage == nil || b.stage.data != data ||
		b.source.fleet == nil || b.proof.Installed.Forwarding != nil || !reflect.DeepEqual(t.proof, b.proof) ||
		!b.originals(ctx) || !b.roots.intact() || !b.stage.intact() {
		return nil, ErrRecoveryRequired
	}
	v, m, original := c.transport, t.gate.mirror.Load(), ins01WriterMessage(c)
	var reviewed upgradeJournalPlan
	if m == nil || m.claim != c || m.files != b.files || m.closed.Load() != nil ||
		!canonicalUpgradeRecord(v.review.proposal.Plan, &reviewed) || !reflect.DeepEqual(reviewed, b.plan) ||
		b.files.reviewed != v.scope.reviewed || !bytes.Equal(key.Public().(ed25519.PublicKey), v.key[:]) ||
		len(original) == 0 || !ed25519.Verify(v.key[:], original, b.signature) || !c.intact() {
		return nil, ErrRecoveryRequired
	}

	// Reuse the writer's locks, reviewed source, installed enrollment,
	// original backup descriptor and both witnessed times.
	input := v.review.input
	in := upgradeCompletionInput{
		stage: b.stage, pins: v.review.pins, reviewed: v.scope.reviewed, initial: input.catalog.Initial,
		backups: b.backups, forms: b.files.forms, prior: []time.Time{t.proof.IntentTime, t.at},
	}
	handoff := freezeHandoff{
		opt: writer.roots.opt, input: in, target: t.releases.target[1],
		nodeConfig: []byte(in.initial.NodeConfig), nodeCA: bytes.Clone(input.ca), certificate: input.enrolled,
	}
	root, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer func() {
		if root.Close() != nil {
			out, err = nil, ErrRecoveryRequired
		}
	}()
	g := t.proof.Generation
	if !stoppedUpgradeRoot(root) || !g.ValidQualificationGeneration() || !w.check(ins01StopWatching) {
		return nil, ErrRecoveryRequired
	}
	pin, err := openUpgradeFreezer(root, g.CgroupDevice, g.CgroupInode, false)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer pin.close()
	control := t.stopControl(b, pin)
	observe := func(step context.Context) (stoppedUpgradeUnits, error) {
		if !b.roots.intact() || !w.check(ins01StopWatching) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		current, err := observeStoppedUpgrade(step, w.live.process.digest, t.proof.Installed)
		if err != nil || !current.sameStartHelper(w.live) || !b.roots.intact() || !w.check(ins01StopWatching) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return current, nil
	}
	var agent stoppedAgent
	defer agent.close()
	prepared, err := handoff.prepareAdmission(ctx, b.roots, b.before, t.proof, b.plan, w.live.process, in, control, b.timer, observe, &agent)
	if err != nil || prepared.pins.pending.Plan != v.scope.reviewed || !w.available(ctx, v.scope.forward) {
		return nil, ErrRecoveryRequired
	}
	msg := w.message(t, b)
	if len(msg) == 0 || w.signed(v.key, msg, t.permit) || w.signed(v.key, msg, b.signature) ||
		w.signed(v.key, msg, c.permit.signature[:]) || !b.originals(ctx) || !w.available(ctx, v.scope.forward) {
		return nil, ErrRecoveryRequired
	}
	permit := ed25519.Sign(key, msg)
	var closed freezePrefix
	got, runErr := w.admit(ctx, t, b, permit, prepared.stop)
	stopped, err := prepared.finish(got, runErr, &closed)
	if err != nil || !w.confirmedStop(t.proof.Installed, stopped) ||
		closed.root != m.base.root || closed.verify(data) != nil || !m.exactClosed(data, closed.journal, v.review.proposal.Plan) ||
		!w.signed(v.key, msg, permit) || !t.gate.active(c) || !c.held() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	identity := observerIdentity{agent.identity.stateStamp, agent.identity.fileStamp, hash(agent.identity.raw)}
	// The receipt watch takes custody of the original agent lock on success.
	// Retain the immutable staged view for the separate readback.
	if w.adopt(ctx, &agent, prepared.pins, stopped) != nil || agent.identity != nil || agent.lock != nil ||
		!s.adopted() || !m.closed.CompareAndSwap(nil, closed.journal) {
		return nil, ErrRecoveryRequired
	}
	stable := func(step context.Context) error {
		if step != ctx || m.closed.Load() != closed.journal || closed.verify(data) != nil ||
			!t.gate.active(c) || !c.held() || !c.reservation.holds(c.reservation.life.forward, v) ||
			c.reservation.life.intact(step) != nil || !w.check(ins01StopWatching) || s.protected(step) != nil ||
			!w.signed(v.key, msg, permit) || !b.roots.intact() || !b.stage.intact() ||
			!writer.archive(writer.retained) || !b.files.backups(data) || b.timer.sample().IsZero() {
			return ErrRecoveryRequired
		}
		frozen, err := control.observe(step, false)
		if err != nil || frozen || closed.verify(data) != nil || !w.check(ins01StopWatching) ||
			!t.gate.active(c) || !c.held() || !b.roots.intact() || !b.stage.intact() {
			return ErrRecoveryRequired
		}
		return b.timer.check(step, b.plan.Authorization.Payload.ExpiresAt, t.proof.CertificateExpires)
	}
	ins01StopPoint(ctx, "closed_clock")
	at, err := sampleStageTime(ctx, clock, "admission_closed", t.at, stable)
	o := writer.observer
	if err != nil || !at.Before(v.scope.forward) || o == nil || o.failed.Load() || o.retired.Load() ||
		o.complete || !o.admissionClosed.Load() || o.identity != identity || o.previous != closed.closedDigest ||
		o.files.releases != t.releases || len(o.times) != 3 || o.last != at || o.times[0] != t.proof.IntentTime ||
		o.times[1] != t.at || o.times[2] != at || !w.check(ins01StopWatching) {
		return nil, ErrRecoveryRequired
	}
	current, err := scanUpgradeRecords(data)
	if err != nil || !reflect.DeepEqual(current, o.journal) || closed.verify(data) != nil || !c.held() {
		return nil, ErrRecoveryRequired
	}
	return &ins01ClosedAdmission{prefix: &closed, stopped: stopped, at: at, message: msg, permit: permit}, nil
}
