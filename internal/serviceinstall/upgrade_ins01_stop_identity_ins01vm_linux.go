//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"bytes"
	"context"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Keep the original bind mount open. Re-resolve it through the running
// process until the signed stop. Only an observed exit permits use of the
// held descriptor alone, together with the independent named DATA checks.
func (x *ins01StopBinding) mount(first ins01VMFirst, parent upgradeJournalStamp) (uint64, bool) {
	w := x.watch
	if w == nil || first.live != w.live || first.in.state != x.first.in.state || parent != w.parent ||
		!w.check(ins01StopWatching) || upgradeReviewExpired(x.receipt.OwnerReview) {
		return 0, false
	}
	stamp, mount, ok := upgradeAgentLockParent(x.service)
	identity, err := upgradeIdentityStamp(first.in.state.agent)
	if !ok || stamp != parent || mount != x.bind || err != nil || identity != x.identity {
		return 0, false
	}
	w.mu.Lock()
	phase := w.phase
	w.mu.Unlock()
	if phase == ins01StopWatching {
		current, valid := first.cycleBind(parent)
		return mount, valid && current == mount && x.processes(false) && w.check(ins01StopWatching)
	}
	return mount, x.handed && (phase == ins01StopExited || phase == ins01StopVerified) &&
		x.processes(true) && w.check(ins01StopWatching)
}

// Capture independent controls before the original node leaves. They
// remain local observations and never become part of the signed generation.
func (x *ins01StopBinding) prepare(ctx context.Context, w *ins01StopWatch, t *ins01StagedTarget, b ins01StageBoundary) bool {
	if x.watch != w || x.prepared || x.handed || x.cycleEnd == nil || x.echoEnd == nil ||
		t == nil || x.writer != t.gate.writer || x.writer == nil || x.writer.monitor.worker == nil ||
		b.timer == nil || b.claim == nil || !reflect.DeepEqual(t.proof, b.proof) || !x.writer.monitor.worker() ||
		!x.first.cycleApproved() || x.first.in.protected(ctx) != nil || !stoppedUpgradeRoot(x.root) || x.fleet == nil || !x.fleet.Intact() {
		return false
	}
	if b.claim.ctx == nil || x.publication != nil || x.refs.check(ctx) != nil {
		return false
	}
	j, _ := b.claim.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch)
	if j == nil || j.bound != b.claim.ctx || !w.receiptMatches(j.receipt, x) ||
		j.receipt.Done() != b.claim.transport.lost || reviewedINS01Retention(j.receipt) != x.writer {
		return false
	}
	x.metrics.enter("controls")
	x.publication = j.receipt
	p, g, live := x.first.plan, t.proof.Generation, w.live
	cfg := p.Config
	if p.Digest != t.proof.Installed.Digest || cfg.ResourcePolicy == nil || cfg.ResourceEnvelope || cfg.Runtime == nil ||
		p.Forwarding != nil || g.ResourceEnvelope != nil || g.SHA256() != x.first.enrolled.Generation ||
		g.CgroupDevice != live.cgroupDevice || g.CgroupInode != live.cgroupInode || g.BootID != live.bootID ||
		!live.process.holdsFleet(ctx, x.fleet.HeldBy) {
		return false
	}
	r := cfg.Runtime
	env, err := hostruntime.ObserveUpgradeControls(ctx, *cfg.ResourcePolicy, r.Capacity, r.QualificationReserve, live.process.digest, live.process.pid)
	if err != nil || env == nil || !env.Valid() || env.NodeExecutableSHA256 != live.process.digest ||
		env.HostTotalBytes != t.proof.Host.MemoryTotalBytes || env.Policy != *cfg.ResourcePolicy || env.Fleet != r.Capacity ||
		!reflect.DeepEqual(env.QualificationReserve, r.QualificationReserve) || !live.process.holdsFleet(ctx, x.fleet.HeldBy) {
		return false
	}
	x.controls = [7]hostruntime.ResourceCgroup(env.Cgroups)
	x.groups, err = readUpgradeGroupMembers(x.root, x.controls, live.cgroupDevice, live.process.pid, live.node.control, false, live.node.MainPID)
	if err != nil || x.groups[2] != live.cgroupInode || x.groups[5] != live.supervisorInode || x.groups[6] != live.nodeInode ||
		!stoppedUpgradeRoot(x.root) || !x.writer.monitor.worker() || x.first.in.protected(ctx) != nil {
		return false
	}
	x.pins, err = startHealthPins(ctx, b.source.data, t.proof, b.plan, []byte(x.initial.NodeConfig), bytes.Clone(x.first.in.ca), x.first.enrolled.Fingerprint)
	if err != nil || x.pins.pending.Plan != b.claim.transport.scope.reviewed || !x.processes(false) || upgradeReviewExpired(ctx) {
		return false
	}
	x.proof, x.claim, x.prepared = t.proof, b.claim, true
	return true
}

func (x *ins01StopBinding) handoff(ctx context.Context, b ins01StageBoundary) bool {
	if !x.prepared || x.handed || b.claim != x.claim || b.timer == nil || x.echoEnd == nil || x.cycleEnd == nil || upgradeReviewExpired(ctx) ||
		!x.writer.monitor.worker() || !x.processes(false) || !x.watch.check(ins01StopWatching) {
		return false
	}
	x.metrics.enter("handoff")
	echo, cycle := x.echoEnd, x.cycleEnd
	x.echoEnd, x.cycleEnd = nil, nil
	a, c := echo(), cycle()
	if a != "" || c != "" || !x.processes(false) || !x.watch.check(ins01StopWatching) || x.refs.check(ctx) != nil {
		return false
	}
	live := x.first.live
	current, err := x.writer.observe(ctx, x.first.plan, live.process.digest)
	ids, readErr := readUpgradeGroupMembers(x.root, x.controls, live.cgroupDevice, live.process.pid, live.node.control, false, live.node.MainPID)
	if err != nil || current != live || readErr != nil || ids != x.groups || !stoppedUpgradeRoot(x.root) ||
		!live.process.holdsFleet(ctx, x.fleet.HeldBy) || !x.writer.monitor.worker() || !x.processes(false) ||
		b.timer.sample().IsZero() || b.timer.check(ctx, b.plan.Authorization.Payload.ExpiresAt, x.proof.CertificateExpires) != nil {
		return false
	}
	x.handed = true
	return true
}

// Transfer, never reopen or reacquire, the agent lifetime lock owned by
// recordAdmissionClosed. A refused transfer leaves cleanup to the caller.
func (w *ins01StopWatch) adopt(ctx context.Context, agent *stoppedAgent, pins upgradeStartPins, current stoppedUpgradeUnits) error {
	if w == nil || w.self != w || upgradeReviewExpired(ctx) || ctx.Value(ins01StopWatchKey{}) != w {
		return ErrRecoveryRequired
	}
	x, _ := reviewedINS01Stop(ctx).(*ins01StopBinding)
	if x == nil || x.watch != w || x.adopted() || !x.handed || !reflect.DeepEqual(pins, x.pins) ||
		current != x.confirmed || agent == nil || x.verify(ctx, agent) != nil {
		w.fail()
		return ErrRecoveryRequired
	}
	x.agent, *agent = *agent, stoppedAgent{}
	return nil
}

func (x *ins01StopBinding) adopted() bool {
	return x.agent.identity != nil && x.agent.lock != nil && !x.finished
}

func (x *ins01StopBinding) protected(ctx context.Context) error {
	if !x.adopted() || x.verify(ctx, &x.agent) != nil {
		if x.watch != nil {
			x.watch.fail()
		}
		return ErrRecoveryRequired
	}
	return nil
}

// No running observer or stage callback may be reached from here.
// The exclusive worker monitor only checks the retained mount and files.
func (x *ins01StopBinding) verify(ctx context.Context, agent *stoppedAgent) error {
	w, p, live := x.watch, x.first.plan, x.first.live
	if !x.handed || w == nil || upgradeReviewExpired(ctx) || ctx.Value(ins01StopWatchKey{}) != w || x.refs.check(ctx) != nil ||
		reviewedINS01Stop(ctx) != x || x.writer == nil || x.writer.monitor.worker == nil ||
		!w.check(ins01StopWatching) || !x.processes(true) || !x.writer.monitor.worker() ||
		agent == nil || agent.lock == nil || !agent.intact() || agent.identity.fileStamp != x.identity ||
		agent.identity.stateStamp != w.parent || !stoppedUpgradeRoot(x.root) || x.fleet == nil || !x.fleet.Intact() ||
		!live.process.holdsFleet(ctx, x.fleet.HeldBy) {
		return ErrRecoveryRequired
	}
	limit, bounded := ctx.Deadline()
	end, ok := w.window.Deadline()
	if !bounded || !ok || limit.After(end) {
		return ErrRecoveryRequired
	}
	w.mu.Lock()
	verified := w.phase == ins01StopVerified
	w.mu.Unlock()
	if !verified || !x.confirmed.sameStartHelper(live) || !x.confirmed.validServices(p, live.process.pid) {
		return ErrRecoveryRequired
	}
	fresh, err := lockedReopenIdentity(ctx, x.first.in.state.data, x.pins, agent.lock)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer fresh.close()
	if fresh.stateStamp != w.parent || fresh.fileStamp != x.identity || !bytes.Equal(fresh.raw, agent.identity.raw) ||
		requireINS01Current(ctx, p, true) != nil {
		return ErrRecoveryRequired
	}
	o, err := observeStoppedUpgrade(ctx, live.process.digest, p)
	if err != nil || !o.sameStoppedStart(x.confirmed, x.proof.Host.MemoryTotalBytes) ||
		!ins01WriterProcess(ctx, live.process, 0, helperMemoryCgroup+"/supervisor") {
		return ErrRecoveryRequired
	}
	props, err := memoryProperties([]byte(o.nodeMemory))
	if err != nil || props["MainPID"] != "0" || props["ControlGroup"] != o.node.control ||
		props["MemoryMax"] != x.controls[6].MemoryMax || props["MemorySwapMax"] != "0" {
		return ErrRecoveryRequired
	}
	want := x.groups
	if o.node.control == "" {
		want[6] = 0
	}
	ids, err := readUpgradeGroups(x.root, x.controls, live.cgroupDevice, live.process.pid, o.node.control, false)
	if err != nil || ids != want || o.forwarding.control != "" || !stoppedUpgradeRoot(x.root) ||
		!live.process.holdsFleet(ctx, x.fleet.HeldBy) || !x.fleet.Intact() || !x.writer.monitor.worker() || !agent.intact() ||
		!x.processes(true) || !w.check(ins01StopWatching) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Only the final receipt comparison uses this stopped equivalent of
// runningGenesis. The helper is unchanged and has no resource envelope.
func (x *ins01StopBinding) snapshot(ctx context.Context) (upgradeGenesisObservation, error) {
	x.metrics.enter("snapshot")
	var zero upgradeGenesisObservation
	p := x.first.plan
	if x.protected(ctx) != nil || p.RuntimeTrust == nil {
		return zero, ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, x.first.live.process.pid)
	if err != nil || !g.Valid() || g.Generation.ResourceEnvelope != nil || g.SHA256 != x.first.enrolled.Generation ||
		g.Generation.BootID != x.first.live.bootID || g.Generation.CgroupDevice != x.first.live.cgroupDevice ||
		g.Generation.CgroupInode != x.first.live.cgroupInode {
		return zero, ErrRecoveryRequired
	}
	if _, err := readPinned(Pin{configRoot + "/node-ca.pem", p.NodeCA.SHA256}, nodepki.MaxPEMBytes); err != nil {
		return zero, ErrRecoveryRequired
	}
	trust, err := readPinned(Pin{configRoot + "/runtime-trust.json", p.RuntimeTrust.SHA256}, maxJSON)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	host, err := installer.Observe(ctx, p.Config.Installer)
	if err != nil || installer.CompareDataIdentity(x.proof.Host.DataIdentity(), host.DataIdentity()) != "" || x.protected(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	return upgradeGenesisObservation{Host: host, Helper: g, RuntimeTrustSHA256: hash(trust)}, nil
}

// Only after publication, while the exact claim still owns its slot.
// The original running sampler cannot attest an exited node. Preserve
// both protected calls around a new generation probe of the same helper.
func (x *ins01StopBinding) heldAfterStop(ctx context.Context, c *writerJournalClaim) bool {
	if x == nil || x.watch == nil {
		return false
	}
	if x.claim == nil || c != x.claim {
		x.watch.fail()
		return false
	}
	x.metrics.enter("post_publish")
	if !x.watch.heldAfterStop(ctx, c) {
		if c.cancel != nil {
			c.cancel()
		}
		return false
	}
	return true
}

// The writer may narrow the receipt deadline. Its own context is
// canceled when it returns. Keep the original nonce-bearing receipt
// for the checks between publication and claim retirement.
func (w *ins01StopWatch) receiptMatches(ctx context.Context, x *ins01StopBinding) bool {
	if w == nil || w.self != w || w.window == nil || ctx == nil || x == nil || x.watch != w ||
		ctx.Value(ins01StopWatchKey{}) != w || reviewedINS01Stop(ctx) != x ||
		ctx.Done() == nil || ctx.Done() != w.window.Done() || upgradeReviewExpired(ctx) {
		return false
	}
	until, ok := ctx.Deadline()
	limit, bounded := w.window.Deadline()
	nonce, _ := ctx.Value(ins01StagedNonceKey{}).(ins01StagedNonce)
	return ok && bounded && until.Equal(limit) && x.self == x && nonce != nil &&
		(x.publication == nil || x.publication == ctx)
}

func (w *ins01StopWatch) heldAfterStop(ctx context.Context, c *writerJournalClaim) (ok bool) {
	if w == nil || w.self != w || w.lose == nil {
		return false
	}
	defer func() {
		if !ok {
			w.fail()
		}
	}()
	if ctx == nil || upgradeReviewExpired(ctx) || ctx.Value(ins01StopWatchKey{}) != w ||
		c == nil || c.ctx == nil || c.cancel == nil || c.reservation.life == nil {
		return false
	}
	x, _ := reviewedINS01Stop(ctx).(*ins01StopBinding)
	j, _ := c.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch)
	l, v := c.reservation.life, c.transport
	in, src := v.review.input, v.source
	if !w.receiptMatches(ctx, x) || x.publication != ctx || x.claim != c || !x.adopted() || x.writer == nil ||
		reviewedINS01Retention(ctx) != x.writer || x.writer.result.Load() == nil || x.writer.failed.Load() ||
		j == nil || j.receipt != ctx || j.bound != c.ctx || j.forward != l.forward || v.lost != ctx.Done() ||
		l.lease == nil || !l.waitedAt.IsZero() || v.sample == nil || in.protected == nil || c.binding == "" ||
		src.process != w.live.process || src.invocation != w.live.helper.invocation || src.units != w.live.stageUnitsDigest() ||
		src.boot != w.live.bootID || src.generation != x.first.enrolled.Generation || !validHash(src.stageDigest()) {
		return false
	}
	local := func() bool {
		return j.accepts(c.ctx) && c.held() && c.reservation.holds(l.forward, v) && in.roots.intact() &&
			in.state.intact(x.proof) && w.check(ins01StopWatching) && v.binding(c.ctx) == c.binding
	}
	stable := func() bool {
		return local() && l.intact(ctx) == nil && in.protected(c.ctx) == nil && local()
	}
	if !stable() {
		return false
	}
	g, err := runningHelperGeneration(ctx, w.live.process.pid)
	if err != nil || !g.Valid() || !g.Generation.ValidQualificationGeneration() || g.SHA256 != src.generation ||
		g.Generation.BootID != src.boot || g.Generation.HelperSHA256 != src.process.digest ||
		g.Generation.CgroupDevice != w.live.cgroupDevice || g.Generation.CgroupInode != w.live.cgroupInode || !stable() {
		return false
	}
	at, err := nodeHealthUsec()
	return err == nil && at >= src.captured && at >= x.confirmed.node.changed &&
		c.permit.matchedBinding(c.ctx, v, c.ticket) == c.binding && local()
}
