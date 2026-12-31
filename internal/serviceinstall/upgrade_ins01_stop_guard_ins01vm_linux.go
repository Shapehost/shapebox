//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// The permission is for one specific watch and one original-node stop.
// It grants no helper operation, restart, journal recovery or replay.
func (w *ins01StopWatch) message(t *ins01StagedTarget, b ins01StageBoundary) []byte {
	c := b.claim
	if w == nil || w.self != w || w.closing.Load() || t == nil || c == nil || c.ctx == nil ||
		c.reservation.life == nil || c.reservation.life.lease == nil || b.files == nil ||
		b.stage == nil || b.source.data == nil || b.source.data != b.stage.data || b.source.fleet == nil ||
		t.asset == nil || t.at.IsZero() || !t.releases.targetPresent || !w.check(ins01StopWatching) {
		return nil
	}
	j, _ := c.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch)
	m, writer, v := t.gate.mirror.Load(), t.gate.writer, c.transport
	if j == nil || j.receipt == nil || j.receipt.Value(ins01StopWatchKey{}) != w ||
		j.receipt.Done() != w.window.Done() || j.receipt.Done() != v.lost ||
		m == nil || m.claim != c || m.files != b.files || m.base == nil || m.base.journal == nil ||
		m.after.Load() == nil || writer == nil || writer.target != t || !validHash(v.source.units) ||
		!t.asset.intact(w.window) || !ins01StageArchives(b.files.original) ||
		writer.monitor.live != w.live || w.live.stageUnitsDigest() != v.source.units ||
		w.live.process != v.source.process || w.live.process.digest != ins01CycleAgent ||
		v.review.input.state.agent == nil || v.review.input.state.agent.Name() != w.agent ||
		v.key != v.scope.intent.key || !m.decision.verifies(v.scope, t.proof, t.permit) ||
		!m.decision.exactStaged(m.after.Load(), v.scope.reviewed, v.review.proposal.Plan) ||
		!t.gate.active(c) || !c.held() || !b.stage.intact() || !b.source.fleet.Intact() ||
		writer.observer == nil || writer.observer.last != t.at || writer.result.Load() != nil ||
		!t.gate.stagedFiles(w.window, b.source.data, m, v.scope, v.review.proposal.Plan, t.releases) {
		return nil
	}
	stamp, mount, ok := upgradeAgentLockParent(v.review.input.state.agent)
	identity, err := upgradeIdentityStamp(v.review.input.state.agent)
	if !ok || err != nil || stamp != w.parent || stamp != m.after.Load().stamps[w.agent] || !w.check(ins01StopWatching) {
		return nil
	}
	until, ok := w.window.Deadline()
	if !ok || !t.at.Before(until) || t.at.After(time.Now()) {
		return nil
	}
	raw, err := json.Marshal([]any{c.slot, c.binding, hash(t.permit), m.decision.staged, t.at,
		v.source.units, w.agent, stamp, mount, identity, t.releases.parents, t.releases.installed, t.releases.target,
		m.after.Load().stamps, until.UTC(), nodeUnitName})
	if err != nil {
		return nil
	}
	return w.stopMessage(raw)
}

const ins01StopDomain = "shapebox/ins01-node-stop/v1\x00staged-stop-original-node-once-keep-helper\x00"

func (w *ins01StopWatch) stopMessage(raw []byte) []byte {
	return []byte(ins01StopDomain + hash(w.nonce[:]) + hash(raw))
}

func (w *ins01StopWatch) signed(key [ed25519.PublicKeySize]byte, msg, sig []byte) bool {
	return w.nonce != [32]byte{} && len(msg) == len(ins01StopDomain)+128 &&
		bytes.HasPrefix(msg, []byte(ins01StopDomain+hash(w.nonce[:]))) && ed25519.Verify(key[:], msg, sig)
}

// Only admit calls dispatch. Reverify the original decision just before
// the last synchronous poll. Consuming the attempt alone never suffices.
func (w *ins01StopWatch) dispatch(owner [ed25519.PublicKeySize]byte, msg, sig []byte) bool {
	if !w.used.Load() || !w.signed(owner, msg, sig) || !w.approved.CompareAndSwap(false, true) {
		w.fail()
		return false
	}
	if !w.check(ins01StopDispatch) {
		return false
	}
	w.dispatchDigest = hash(msg)
	ins01StopPoint(w.window, "dispatch")
	return true
}

// Run the existing validation with the caller's original stop, record,
// service and authority checks. No systemctl action is installed here.
// In particular, owner and fleet callbacks remain serialized, outside
// the descriptor monitor. The latter cancels even a blocked job.
func (w *ins01StopWatch) admit(ctx context.Context, t *ins01StagedTarget, b ins01StageBoundary, signature []byte, h admissionStop) (stoppedUpgradeUnits, error) {
	var zero stoppedUpgradeUnits
	if ctx == nil {
		return zero, ErrRecoveryRequired
	}
	bound, _ := ctx.Value(ins01StopWatchKey{}).(*ins01StopWatch)
	if bound == nil || bound.self != bound || !bound.used.CompareAndSwap(false, true) {
		return zero, ErrRecoveryRequired
	}
	refuse := func() (stoppedUpgradeUnits, error) {
		bound.fail()
		return zero, ErrRecoveryRequired
	}
	if bound != w || upgradeReviewExpired(ctx) ||
		len(signature) != ed25519.SignatureSize || h.before == nil || h.stop == nil || h.check == nil ||
		h.after == nil || h.record == nil || h.clock == nil || b.originals == nil {
		return refuse()
	}
	c := b.claim
	msg := w.message(t, b)
	sig := bytes.Clone(signature)
	if len(msg) == 0 || !w.signed(c.transport.key, msg, sig) || !c.intact() ||
		!b.originals(ctx) || !w.check(ins01StopWatching) {
		return refuse()
	}
	x, _ := reviewedINS01Stop(ctx).(*ins01StopBinding)
	if x == nil || !x.prepare(ctx, w, t, b) {
		return refuse()
	}
	proof, v, life := t.proof, c.transport, c.reservation.life
	before, check, stop := h.before, h.check, h.stop
	intact := func(step context.Context) bool {
		return !upgradeReviewExpired(step) && !upgradeReviewExpired(ctx) && w.check(ins01StopWatching) &&
			t.gate.active(c) && c.held() && c.reservation.holds(life.forward, v) && life.intact(step) == nil &&
			b.source.fleet.Intact() && v.source.process.holdsFleet(step, b.source.fleet.HeldBy) &&
			b.stage.intact() && t.asset.intact(step) && w.check(ins01StopWatching)
	}
	h.before = func(step context.Context) (runningUpgradeUnits, error) {
		got, err := before(step)
		if err != nil || got != w.live || !intact(step) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return got, nil
	}
	h.check = func(step context.Context) error {
		if !intact(step) || requireINS01Current(step, proof.Installed, true) != nil || check(step) != nil || !intact(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	h.stop = func(step context.Context) error {
		if !bytes.Equal(msg, w.message(t, b)) || !c.intact() ||
			!b.originals(ctx) || !intact(step) || !x.handoff(step, b) || h.check(step) != nil ||
			!w.dispatch(v.key, msg, sig) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		if stop(step) != nil || !w.check(ins01StopExited) {
			return ErrRecoveryRequired
		}
		x.metrics.enter("post_exit")
		if !intact(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	m := t.gate.mirror.Load()
	prior := stageObserver{state: restoredObserverState{data: b.source.data}, reviewed: v.scope.reviewed, previous: m.decision.staged}
	prior.journal = m.after.Load()
	got, err := h.run(ctx, proof, w.live.process)
	if err != nil || !intact(ctx) {
		return refuse()
	}
	// A successful callback alone is insufficient. Reopen the four records
	// under the original lock and compare the exact, signed staged inventory.
	closed, err := captureFreezePrefix(b.source.data, v.scope.reviewed)
	if err != nil || closed.root != m.base.root || prior.journal == nil ||
		!prior.acceptsAppend(closed.journal, "0001-"+v.scope.reviewed, "admission_closed") ||
		!intact(ctx) || !w.check(ins01StopVerified) {
		return refuse()
	}
	x.confirmed = got
	x.metrics.enter("adopt")
	return got, nil
}
