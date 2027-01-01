//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"sync"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Borrowed synchronously by the supervised restart. The caller retains the
// pre-crash unit references and fleet pin. The restart hands the fleet claim
// to the gated source helper and drops the stopped agent lock only at node
// dispatch. It must not close the other descriptors or retain a callback.
type ins01CrashRestore struct {
	roots        *upgradeServiceRoots
	files        upgradeFormFiles
	restored     *restoredSwap
	in           upgradeCompletionInput
	proof        upgradeHistoricalProof
	plan         upgradeJournalPlan
	source       modernNodeSource
	issuer       upgradeIssuerHead
	stopped      stoppedGroupSample
	original     runningUpgradeUnits
	agent        *stoppedAgent
	start        upgradeStartPins
	refs         *upgradeUnitRefs
	input        installedObservationInput
	lease        *hostruntime.FleetHandoff
	held, stable func(context.Context) error
}

// Called only by the direct parent after the verified SIGKILL, Wait, both
// channel joins and closeProcess. Neither the old approval nor readback can
// authorize the append. The new decision is mandatory under all the locks.
func (trial *ins01SwappedTrial) recoverCrash(ctx context.Context, s *ins01LaunchSession, lost <-chan struct{}, authorize func(context.Context, INS01Interrupted) error, restart func(context.Context, *ins01CrashRestore) error) (result error) {
	if upgradeReviewExpired(ctx) || lost == nil || authorize == nil || restart == nil || INS01RollbackPair ||
		!trial.validObservation() || trial.crash == nil || trial.observation.Signal != int(syscall.SIGKILL) ||
		trial.lease == nil || !trial.lease.Intact() || s == nil || s.process != nil || !s.failed.Load() ||
		!s.started.Load() || !s.announced.Load() || s.ended.Load() || !s.relay.intact() ||
		s.barrier == nil || s.barrier.used.Load() || s.barrier.start == nil || !s.barrier.start.captured.Load() ||
		s.barrier.start.requested.Load() || s.barrier.start.reading.Load() || s.barrier.start.finished.Load() {
		return ErrRecoveryRequired
	}
	t, h := s.timeline, s.holder.Load()
	if t == nil || !t.failed.Load() || t.draft == nil || t.root == nil || t.slot.Load() == nil || t.record.Load() == nil ||
		h == nil || h.pid <= 1 || h.data.Load() == nil || h.agent.Load() == nil || h.stage.Load() == nil || h.stage.Load() != t.stage.Load() {
		return ErrRecoveryRequired
	}
	d, dl, al := t.draft, *h.data.Load(), *h.agent.Load()
	scope, report := d.scope, trial.observation
	if _, ok := supervisorDeadline(ctx, scope.reviewed, scope.boot); !ok || scope.dataDir != ins01InstallerData ||
		scope.reviewed != d.reviewed || scope.reviewed != report.Plan || scope.generation != report.Generation ||
		!scope.until.Equal(scope.forward.Add(upgradeCleanupGrace)) || t.pin.empty.Size != 0 ||
		d.in.state != h.state || d.reviewed != h.reviewed || d.in.protected == nil || d.in.stages != nil ||
		dl.pid != h.pid || al.pid != h.pid || dl.dev != scope.data.DataDevice || dl.ino != scope.data.DataInode ||
		dl.mode != unix.S_IFDIR|0700 || al.mode != unix.S_IFREG|0600 || dl.fd == al.fd ||
		!t.archive.separate(scope, t.root) || rootPath(scope.dataDir, true) != nil {
		return ErrRecoveryRequired
	}
	r := occupiedUpgradeReview{root: t.root, pin: t.pin, scope: scope, trust: t.trust, lost: lost, check: d.in.protected}
	p := occupiedSwapped{slot: *t.slot.Load(), record: *t.record.Load(), authorization: report.Authorization,
		lastStage: report.LastStage, agentDev: al.dev, agentIno: al.ino, stopped: trial.before, refs: trial.refs, observer: t.stage.Load()}
	c, ok := p.bind(r, d.in, d.next.Plan, d.next.Observation, time.Now())
	if !ok || !ins01CrashSource(&c, d.source) || !c.in.roots.intact() || !c.in.state.intact(c.proof) {
		return ErrRecoveryRequired
	}
	archive, observation, original, lease := t.archive, d.next.Observation, d.source, trial.lease
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-lost:
			cancel()
		}
	}()
	live := func(step context.Context) bool {
		select {
		case <-lost:
			return false
		default:
			return !upgradeReviewExpired(ctx) && !upgradeReviewExpired(step) && r.pin.occupied.Load() &&
				s.process == nil && s.failed.Load() && t.failed.Load() && p.observer.failed.Load() &&
				t.stage.Load() == p.observer && t.slot.Load() != nil && *t.slot.Load() == p.slot &&
				t.record.Load() != nil && *t.record.Load() == p.record && s.relay.intact()
		}
	}
	if !live(ctx) || r.check(ctx) != nil || !live(ctx) {
		return ErrRecoveryRequired
	}
	fd, err := lockUpgradeServiceOwner(r.root, r.pin)
	if err != nil {
		return ErrRecoveryRequired
	}
	intact := func(step context.Context) bool {
		return live(step) && ownerSlotIntact(r.root, fd, r.pin.dir, r.pin.file, p.slot) && live(step)
	}
	defer func() {
		ok := intact(ctx)
		if unix.Close(fd) != nil || !ok || !live(ctx) {
			result = ErrRecoveryRequired
		}
	}()
	var fs unix.Statfs_t
	if !intact(ctx) || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC || uint32(fs.Type) == unix.RAMFS_MAGIC {
		return ErrRecoveryRequired
	}
	archive.owner = p.slot.commitment()
	var worker ins01WorkerHold
	if ins01CrashWorker(ctx, &worker, c.in.state) != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		ok := worker.intact(ctx)
		if worker.close() != nil || !ok {
			result = ErrRecoveryRequired
		}
	}()
	data, err := lockData(scope.dataDir)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if data.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	roots, err := lockUpgradeServiceRoots(data, c.in.roots.units, c.in.roots.config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		ok := roots.intact()
		a, b := roots.config.held.Close(), roots.units.held.Close()
		if !ok || a != nil || b != nil {
			result = ErrRecoveryRequired
		}
	}()
	if roots.stamp.Dev != dl.dev || roots.stamp.Ino != dl.ino || !intact(ctx) {
		return ErrRecoveryRequired
	}
	owned := func(step context.Context) bool {
		return intact(step) && worker.intact(step) && roots.intact() && c.in.roots.intact() &&
			stoppedUpgradeRoot(c.in.root) && upgradeAgentRecordAbsent(worker.file, "exec-retention.json.pending") &&
			r.check(step) == nil && intact(step) && worker.intact(step) && roots.intact()
	}
	state := &ins01CrashRestore{roots: roots, original: original, input: c.in, proof: c.proof, plan: c.plan,
		stopped: c.stopped, refs: c.refs, lease: lease}
	return state.withFiles(ctx, &c, scope, archive, observation, p.record.Admission, owned,
		func(step context.Context) error { return authorize(step, report) }, restart)
}

func ins01CrashSource(c *swappedComparison, u runningUpgradeUnits) bool {
	e, b := c.proof, c.plan.Binding
	return e.Installed.Config.Runtime != nil && !e.Installed.Config.ResourceEnvelope && e.Generation.ResourceEnvelope == nil &&
		e.Installed.Forwarding == nil && e.Installed.Agent.SHA256 == ins01CycleAgent && e.Generation.HelperSHA256 == ins01CycleAgent &&
		b.ManifestSHA256 == ins01LaunchTarget && b.TargetAgentSHA256 == ins01LaunchAgent && b.TargetAgentSize == c.files.releases.target[1].Size &&
		len(c.journal.attempts) == 1 && len(e.Consumed) == 0 && u.bootID == e.Generation.BootID &&
		u.cgroupDevice == e.Generation.CgroupDevice && u.cgroupInode == e.Generation.CgroupInode &&
		u.process.pinned() && u.nodeProcess.pinned() && u.process.digest == ins01CycleAgent && u.nodeProcess.digest == ins01CycleAgent &&
		u.process.executable == c.files.releases.installed[1] && u.nodeProcess.executable == u.process.executable &&
		u.helper.validInvocation() && u.node.validInvocation() && u.helper.MainPID == u.process.pid && u.node.MainPID == u.nodeProcess.pid &&
		u.helper.changed < c.stopped.units.helperChanged && u.node.changed < c.stopped.units.nodeChanged
}

// The installer's directory flock died with it. Take a new independent
// descriptor before DATA and retain it across controlled node startup.
func ins01CrashWorker(ctx context.Context, w *ins01WorkerHold, state restoredObserverState) (err error) {
	if w == nil || state.data == nil || state.agent == nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	j := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	dir, err := j.open(state.data, "service-agent", true)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if dir.Close() != nil {
			err = ErrRecoveryRequired
		}
		if err != nil {
			w.close()
		}
	}()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || w.retain(ctx, state, dir) != nil ||
		!w.intact(ctx) || !upgradeAgentRecordAbsent(dir, "exec-retention.json.pending") {
		return ErrRecoveryRequired
	}
	return nil
}

// Keep the archive and terminal-stage descriptors fixed across the external
// decision. No marker, secret identity bytes or signing capability is passed
// to the authorizer. Every synchronous return closes only our new descriptors.
func (r *ins01CrashRestore) withFiles(ctx context.Context, c *swappedComparison, scope upgradeLaunchScope, archive upgradeIntentArchive, observation, admission string, owned func(context.Context) bool, authorize func(context.Context) error, restart func(context.Context, *ins01CrashRestore) error) (result error) {
	data := r.roots.data
	snapshot := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	dir, err := snapshot.open(data, terminalStageName, true)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if dir.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	stage, err := pinTerminalStage(data, dir)
	if err != nil {
		return ErrRecoveryRequired
	}
	files, err := r.input.roots.openForms(data, scope.reviewed, false)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if files.backups.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	r.files = files
	lock, err := pinUpgradeAgentLock(r.input.state.agent)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if lock.held != nil && lock.close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	if lock.file.Dev != c.agentDev || lock.file.Ino != c.agentIno || lock.parent != c.identity.state || !owned(ctx) {
		return ErrRecoveryRequired
	}
	pins, err := startHealthPins(ctx, data, r.proof, r.plan, []byte(r.input.catalog.Initial.NodeConfig), r.input.ca, r.input.enrolled)
	if err != nil || !pins.pending.Valid() || pins.pending.Plan != scope.reviewed {
		return ErrRecoveryRequired
	}
	id, err := lockedReopenIdentity(ctx, data, pins, lock)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer id.close()
	r.start, r.agent = pins, &stoppedAgent{identity: id, lock: lock}
	if (observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}) != c.identity {
		return ErrRecoveryRequired
	}
	archiveDir, ok := ownerDirectoryStamp(archive.dir)
	intentName := scope.reviewed + ".intent"
	intent, err := privateEntryNamed(archive.dir, intentName, false, reservedIntentLimit)
	if !ok || err != nil {
		return ErrRecoveryRequired
	}
	// The parent can check held during a service transition. It must not
	// depend on the stopped identity, a selector or an unchanged receipt.
	var mu sync.Mutex
	broken := false
	r.held = func(step context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if broken || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		broken = true
		if !owned(step) || r.refs.check(step) != nil {
			return ErrRecoveryRequired
		}
		pin, ok := ownerDirectoryStamp(archive.dir)
		entry, err := privateEntryNamed(archive.dir, intentName, false, reservedIntentLimit)
		if !ok || pin != archiveDir || err != nil || entry != intent {
			return ErrRecoveryRequired
		}
		var current unix.Stat_t
		if unix.Fstatat(int(r.input.state.agent.Fd()), "lock", &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			!validUpgradeAgentLock(current) || interruptedStamp(current) != lock.file {
			return ErrRecoveryRequired
		}
		releases, err := r.input.roots.scanRelease(step, ins01CycleAgent, scope.reviewed, c.journal, false)
		if err != nil || releases != c.files.releases || !owned(step) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		broken = false
		return nil
	}
	closed := func(step context.Context) bool {
		now := time.Now()
		return r.held(step) == nil && !now.Before(c.lastTime) && now.Before(pins.expires) &&
			r.lease.Intact() && stage.intact() && r.agent.intact() && r.input.state.intact(r.proof) &&
			rollbackSelectorClear(upgradegrant.ReadRollbackSelector) && !upgradeReviewExpired(step)
	}
	stopped := func(step context.Context) error {
		if !closed(step) {
			return ErrRecoveryRequired
		}
		current, err := observeStoppedGroups(step, r.input.root, r.proof)
		if err != nil || !c.sameStop(step, current) {
			return ErrRecoveryRequired
		}
		fresh, err := lockedReopenIdentity(step, data, pins, lock)
		if err != nil {
			return ErrRecoveryRequired
		}
		stamp := observerIdentity{fresh.stateStamp, fresh.fileStamp, hash(fresh.raw)}
		fresh.close()
		if stamp != c.identity || !closed(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// The previous holder died with the installer. A competing holder, a
	// changed pin or a missing original stop forbids the first write.
	if stopped(ctx) != nil || r.lease.ClaimFleet() != nil || stopped(ctx) != nil {
		return ErrRecoveryRequired
	}
	open := archive.pin.Open
	archive.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		if !closed(step) {
			return nil, ErrRecoveryRequired
		}
		return open(step)
	}
	read, cancel := context.WithTimeout(ctx, 30*time.Second)
	history, err := c.checkedEvidence(read, data, scope, observation, admission, archive,
		func() bool { return closed(read) }, func() bool { return stopped(read) == nil })
	expired := upgradeReviewExpired(read)
	cancel()
	if err != nil || expired || history.pins.manifestSHA256 != ins01CycleManifest ||
		history.head.Count != 1 || len(history.settled.Attempts) != 0 || !history.settled.PendingResolved {
		return ErrRecoveryRequired
	}
	r.source, r.issuer = r.input.catalog.modernSource(history.pins.manifestSHA256), history.head
	r.in = upgradeCompletionInput{stage: stage, target: c.files.releases.target[1], reviewed: scope.reviewed,
		initial: r.input.catalog.Initial, backups: files.backups, pins: history.pins, settled: history.settled, prior: c.stageTimes[:]}
	if !r.in.validObservations(r.proof) || !r.in.support.allows(r.in.pins, r.proof.upgradePlanEvidence, r.plan) ||
		!r.source.matches(r.in.pins, r.proof, r.plan) || stopped(ctx) != nil || authorize(ctx) != nil || stopped(ctx) != nil {
		return ErrRecoveryRequired
	}
	if r.restoreFiles(ctx, c, stopped, installedSwapReload()) != nil || r.stable(ctx) != nil {
		return ErrRecoveryRequired
	}
	if restart(ctx, r) != nil || lock.held != nil || !r.lease.Intact() || r.held(ctx) != nil ||
		!stage.intact() || !owned(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
