package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// One supervisor owns the clock for an attempt. The writer requests a
// boundary by name only. It never supplies the observation or timestamp.
type upgradeStageClock func(context.Context, string) (time.Time, error)

type observedRollbackStages struct {
	files      observedFilePins
	helperFrom uint64
	historical string
	times      []time.Time
	identity   observerIdentity
	journal    *upgradeJournalSnapshot
}

type stageObserver struct {
	mu              sync.Mutex
	serving         atomic.Bool
	retired         atomic.Bool
	readySource     atomic.Pointer[stageReadiness]
	failed          atomic.Bool
	admissionClosed atomic.Bool
	done            chan struct{}
	notify          sync.Once
	roots           *observationRoots
	state           restoredObserverState
	reviewed        string
	evidence        upgradePlanEvidence
	initial         upgradeInitialInstall
	protected       func(context.Context, bool) error
	now             func() time.Time
	clock           func() (uint64, error)
	candidateFrom   uint64
	lastTick        uint64
	released        bool
	previous        string
	last            time.Time
	complete        bool
	observedRollbackStages
}

// Begin from an independently reviewed immutable proposal. The supervisor
// guards DATA throughout and the stopped agent from admission closure.
func newStageObserver(state restoredObserverState, reviewed, observation string, protected func(context.Context, bool) error) (*stageObserver, error) {
	o := &stageObserver{done: make(chan struct{}), state: state, reviewed: reviewed, protected: protected, now: time.Now, clock: nodeHealthUsec}
	if !validHash(reviewed) || protected == nil || len(observation) > 128<<10 || decode([]byte(observation), &o.evidence) != nil {
		return nil, ErrRecoveryRequired
	}
	raw, err := json.Marshal(o.evidence)
	if err != nil || string(raw) != observation || !state.intact(upgradeHistoricalProof{upgradePlanEvidence: o.evidence}) {
		return nil, ErrRecoveryRequired
	}
	return o, nil
}

// Source readiness permits shutdown. Reject stale or unrelated observers
// before signaling the writer, including a failure during fleet capture.
func (o *stageObserver) pending(reviewed string) bool {
	if o == nil || o.done == nil || reviewed != o.reviewed || !validHash(reviewed) {
		return false
	}
	select {
	case <-o.done:
		return false
	default:
		return !o.failed.Load() && !o.admissionClosed.Load()
	}
}

func (o *stageObserver) sourceReady(ctx context.Context, source restoredFleetSource, ready func(context.Context) error) error {
	if upgradeReviewExpired(ctx) || ready == nil || !o.pending(source.reviewed) ||
		source.installation != o.evidence.Installed.Digest || source.generation != o.evidence.Generation.SHA256() ||
		source.boot != o.evidence.Generation.BootID || source.process.digest != o.evidence.Installed.Agent.SHA256 ||
		!source.process.pinned() || source.captured == 0 || !o.pending(source.reviewed) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return ready(ctx)
}

type stageReadiness struct {
	digest string
	live   func(context.Context) bool
}

func (o *stageObserver) bindSource(ctx context.Context, s restoredFleetSource, trust string, live func(context.Context) bool) error {
	if !o.pending(s.reviewed) || !validHash(trust) {
		return ErrRecoveryRequired
	}
	raw, err := json.Marshal(o.evidence)
	if err != nil {
		return ErrRecoveryRequired
	}
	digest := s.boundDigest(string(raw), trust)
	if digest == "" || live == nil || !o.pending(s.reviewed) || upgradeReviewExpired(ctx) || !live(ctx) || !o.readySource.CompareAndSwap(nil, &stageReadiness{digest, live}) {
		return ErrRecoveryRequired
	}
	return nil
}

type stageGuardKey struct{}

func (o *stageObserver) guard(ctx context.Context, stopped bool) error {
	if !stagePeerLive(ctx) {
		return ErrRecoveryRequired
	}
	if s := o.readySource.Load(); s != nil && !s.live(ctx) {
		return ErrRecoveryRequired
	}
	return o.protected(context.WithValue(ctx, stageGuardKey{}, o), stopped)
}

func (o *stageObserver) signal() {
	if o.done != nil {
		o.notify.Do(func() { close(o.done) })
	}
}

func (o *stageObserver) retire() {
	o.retired.Store(true)
	o.signal()
}

// Retirement is only a clean outcome for a listener which was already
// waiting for this attempt. It never grants access to rollback evidence.
func (o *stageObserver) forwardDone(ctx context.Context, waiting bool) bool {
	return waiting && o.retired.Load() && !o.failed.Load() && !upgradeReviewExpired(ctx)
}

func (o *stageObserver) fail() {
	o.failed.Store(true)
	o.signal()
}

// Bind the supervisor's own directory descriptors before any writer action.
// The caller retains them and excludes namespace changes for the attempt.
func newInstalledStageObserver(state restoredObserverState, reviewed, observation string, protected func(context.Context, bool) error, roots observationRoots, initial upgradeInitialInstall) (*stageObserver, error) {
	o, err := newStageObserver(state, reviewed, observation, protected)
	if err != nil || !roots.intact() {
		return nil, ErrRecoveryRequired
	}
	o.roots = &roots
	// Each observer uses its own original catalog, bound at begin. These
	// two immutable inputs reproduce both installed helper preflights.
	o.initial = upgradeInitialInstall{Plan: initial.Plan, HelperPreflight: initial.HelperPreflight}
	return o, nil
}

func (o *stageObserver) observeFiles(ctx context.Context, stage string, current *upgradeJournalSnapshot) bool {
	// Standalone journal observations cannot be used for installed review.
	if o.roots == nil {
		return true
	}
	if upgradeReviewExpired(ctx) || !o.roots.intact() || o.evidence.Installed.Config.Installer.EnableService {
		return false
	}
	// Each installed observer independently checks the on-disk links,
	// including after intent custody. The writer also checks the manager.
	switch stage {
	case "plan", "intent", "helper_stopped", "swap_intent", "swapped":
		if checkUpgradeStartupDiskAt(o.roots.units, TeardownUnitDir, nil) != nil {
			return false
		}
	}
	return o.scanFiles(ctx, stage, current) && o.roots.intact() && !upgradeReviewExpired(ctx)
}

func (o *stageObserver) scanFiles(ctx context.Context, stage string, current *upgradeJournalSnapshot) bool {
	installed := o.evidence.Installed
	files, err := o.roots.openForms(o.state.data, o.reviewed, installed.Forwarding != nil)
	if err != nil {
		return false
	}
	forms, err := files.scan(ctx)
	if files.backups.Close() != nil || err != nil {
		return false
	}
	var release interruptedReleaseStamps
	if stage != "plan" && stage != "intent" {
		release, err = o.roots.scanRelease(ctx, installed.Agent.SHA256, o.reviewed, current, stage == "staged")
		if err != nil {
			return false
		}
		if stage == "swapped" || stage == "candidate" || stage == "helper_started" || stage == "helper_verified" || (stage == "rollback_intent" && o.files.swapped) {
			// scanRelease checked the reviewed tail. Require a completed
			// swap before accepting replacement identities at any path.
			records := current.records[current.attempts[len(current.attempts)-1]]
			if records["swap_intent.json"] == "" || records["swapped.json"] == "" {
				return false
			}
			proof := upgradeHistoricalProof{upgradePlanEvidence: o.evidence}
			if _, err := compareUpgradeFileRecords(proof, records, o.initial, forms.files[0], forms.files[1], false); err != nil {
				return false
			}
		}
	}
	return o.files.accept(stage, forms, release) && !upgradeReviewExpired(ctx)
}

// Only the new record and the existing attempt directory's metadata
// may differ. Never normalize a replaced file with identical content.
func (o *stageObserver) acceptsAppend(next *upgradeJournalSnapshot, dir, stage string) bool {
	before := o.journal
	name := stage + ".json"
	path := o.state.data.Name() + "/service-upgrade/" + dir
	raw := next.records[dir][name]
	var rec upgradeJournalStage
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(next.records[dir]["plan.json"], &plan) || !canonicalUpgradeRecord(raw, &rec) {
		return false
	}
	binding := upgradeReplayBinding{FromReceiptSHA256: plan.Binding.FromReceiptSHA256, PlanSHA256: o.reviewed, AuthorizationSHA256: plan.Binding.AuthorizationSHA256}
	if rec != (upgradeJournalStage{stage, binding, o.previous}) {
		return false
	}
	parent := next.stamps[path]
	old := before.stamps[path]
	if parent.Dev != old.Dev || parent.Ino != old.Ino || parent.Ino == 0 || before.records[dir][name] != "" {
		return false
	}
	expected := *before
	expected.stamps = maps.Clone(before.stamps)
	expected.records = maps.Clone(before.records)
	expected.records[dir] = maps.Clone(before.records[dir])
	expected.records[dir][name] = raw
	expected.stamps[path] = parent
	expected.stamps[path+"/"+name] = next.stamps[path+"/"+name]
	expected.remaining -= int64(len(raw))
	return reflect.DeepEqual(&expected, next)
}

func (o *stageObserver) sample(ctx context.Context, stage string) (time.Time, error) {
	return o.sampleAt(ctx, stage, time.Time{})
}

func (o *stageObserver) sampleAt(ctx context.Context, stage string, remote time.Time) (time.Time, error) {
	return o.sampleRetained(ctx, stage, remote, nil)
}

// Only the supervisor can retain a reservation. The installer observes the
// returned timestamp independently and never receives a custody handle.
type retainUpgradeIntent func(context.Context, time.Time, string) error

func (o *stageObserver) sampleRetained(ctx context.Context, stage string, remote time.Time, retain retainUpgradeIntent) (time.Time, error) {
	if o == nil {
		return time.Time{}, ErrRecoveryRequired
	}
	refuse := func() (time.Time, error) { o.fail(); return time.Time{}, ErrRecoveryRequired }
	if !o.mu.TryLock() {
		return refuse()
	}
	defer o.mu.Unlock()
	if o.failed.Load() || o.complete || o.now == nil || o.protected == nil || upgradeReviewExpired(ctx) {
		return refuse()
	}
	n := len(o.times)
	proof := upgradeHistoricalProof{upgradePlanEvidence: o.evidence}
	rollback := stage == "rollback_intent"
	if o.journal == nil {
		if stage != "plan" {
			return refuse()
		}
	} else if rollback {
		if (n != 6 && n != 8) || activeRollbackPredecessor(proof, n) == "" {
			return refuse()
		}
	} else if n >= 8 || stage != upgradegrant.CompletedStages()[n] || (stage == "helper_started" && o.candidateFrom == 0) {
		return refuse()
	}
	stopped := n >= 2
	if stopped {
		o.admissionClosed.Store(true)
	}
	intact := func() bool {
		if upgradeReviewExpired(ctx) || o.guard(ctx, stopped) != nil || !o.state.intact(proof) || upgradeReviewExpired(ctx) {
			return false
		}
		if stopped {
			pin, err := o.state.identityPin()
			if err != nil {
				return false
			}
			if o.identity == (observerIdentity{}) {
				o.identity = pin
			}
			return o.identity == pin
		}
		return true
	}
	if !intact() {
		return refuse()
	}
	current, err := scanUpgradeRecords(o.state.data)
	if err != nil || len(current.attempts) == 0 {
		return refuse()
	}
	dir := current.attempts[len(current.attempts)-1]
	if dir[5:] != o.reviewed {
		return refuse()
	}
	at := o.now().UTC()
	if !remote.IsZero() {
		if remote.After(at) || remote.Location() != time.UTC {
			return refuse()
		}
		at = remote
	}
	if at.IsZero() || at.Before(o.last) {
		return refuse()
	}
	if stage == "plan" {
		raw := current.records[dir]["plan.json"]
		var plan upgradeJournalPlan
		if len(current.records[dir]) != 1 || hash([]byte(raw)) != o.reviewed || !canonicalUpgradeRecord(raw, &plan) || plan.Version != 1 {
			return refuse()
		}
		auth, err := json.Marshal(plan.Authorization)
		prior := *current
		prior.attempts = prior.attempts[:len(prior.attempts)-1]
		if err != nil || !prior.readyForFreeze(o.evidence, plan.Binding) || validateUpgradePlanAuthority(plan.Binding, auth, o.evidence, at) != nil {
			return refuse()
		}
		proof.IntentTime = at
		body, err := json.Marshal(proof)
		if err != nil || len(body) > 128<<10 {
			return refuse()
		}
		o.historical = string(body)
		o.previous = o.reviewed
	} else {
		if !o.acceptsAppend(current, dir, stage) {
			return refuse()
		}
		o.previous = hash([]byte(current.records[dir][stage+".json"]))
	}
	if !o.observeFiles(ctx, stage, current) || !intact() {
		return refuse()
	}
	confirmed := func() bool {
		confirm, err := scanUpgradeRecords(o.state.data)
		return err == nil && reflect.DeepEqual(current, confirm) && intact() && !upgradeReviewExpired(ctx) && !o.failed.Load()
	}
	if !confirmed() {
		return refuse()
	}
	if stage == "plan" && retain != nil {
		// Custody can block. Repeat the original-file continuity check used
		// at intent and confirm the same plan-only journal before replying.
		if !remote.IsZero() || retain(ctx, at, o.historical) != nil || !intact() ||
			!o.observeFiles(ctx, "intent", current) || !confirmed() {
			return refuse()
		}
	}
	if stage == "helper_started" && !o.dispatchTick(ctx, o.candidateFrom) {
		return refuse()
	}
	o.journal = current
	// The pre-append reservation is the actual intent timestamp. Confirmation
	// checks the durable bytes and must never replace it with a later time.
	stamp := at
	if stage == "intent" {
		stamp = o.last
	}
	if stage != "plan" {
		o.times = append(o.times, stamp)
	}
	o.last = at
	o.complete = rollback
	return stamp, nil
}

// Keep the same stopped identity and journal through either dispatch
// and helper verification. The caller holds the observer lock.
func (o *stageObserver) stoppedIntact(ctx context.Context) bool {
	owned := func() bool {
		if o.failed.Load() || upgradeReviewExpired(ctx) || o.guard(ctx, true) != nil ||
			!o.state.intact(upgradeHistoricalProof{upgradePlanEvidence: o.evidence}) {
			return false
		}
		pin, err := o.state.identityPin()
		return err == nil && pin != (observerIdentity{}) && pin == o.identity && !upgradeReviewExpired(ctx) && !o.failed.Load()
	}
	if !owned() {
		return false
	}
	current, err := scanUpgradeRecords(o.state.data)
	return err == nil && reflect.DeepEqual(current, o.journal) && owned()
}

// Count all final file, owner and journal checks against the original
// helper budget. Neither peer may move its monotonic clock backwards.
func (o *stageObserver) dispatchTick(ctx context.Context, from uint64) bool {
	if from == 0 || o.clock == nil || o.failed.Load() || upgradeReviewExpired(ctx) {
		return false
	}
	now, err := o.clock()
	if err != nil || now < from || now < o.lastTick || now-from >= helperBudgetUsec ||
		!stagePeerLive(ctx) || o.failed.Load() || upgradeReviewExpired(ctx) {
		return false
	}
	o.lastTick = now
	return true
}

// The installer rechecks its mirror inside the service gate. A different
// phase or an elapsed observation cannot release the fleet lock.
func (o *stageObserver) dispatchActive(ctx context.Context, op string) bool {
	if o == nil || !o.mu.TryLock() {
		return false
	}
	defer o.mu.Unlock()
	if o.released || o.retired.Load() || !o.admissionClosed.Load() || o.journal == nil {
		return false
	}
	switch op {
	case "candidate":
		return !o.complete && len(o.times) == 7 && o.helperFrom == 0 && o.dispatchTick(ctx, o.candidateFrom)
	case "boundary":
		return o.complete && o.dispatchTick(ctx, o.helperFrom)
	}
	return false
}

// A healthy helper and a durable append do not buy a new reply window.
func (o *stageObserver) remainingCandidate(ctx context.Context, from uint64) time.Duration {
	if o == nil || !o.mu.TryLock() {
		return 0
	}
	defer o.mu.Unlock()
	if o.complete || o.released || o.retired.Load() || !o.admissionClosed.Load() || o.journal == nil ||
		len(o.times) != 8 || o.candidateFrom != from || !o.dispatchTick(ctx, from) {
		return 0
	}
	return time.Duration(helperBudgetUsec-(o.lastTick-from)) * time.Microsecond
}

func (o *stageObserver) boundary(ctx context.Context) (uint64, error) {
	return o.boundaryAt(ctx, "boundary", 0)
}

// A candidate starts from the swapped prefix. A restored helper starts
// only from a rollback intent, either before swap completed or after
// candidate startup. Only the restored time belongs to rollback readers.
func (o *stageObserver) boundaryAt(ctx context.Context, op string, remote uint64) (uint64, error) {
	if o == nil {
		return 0, ErrRecoveryRequired
	}
	if !o.mu.TryLock() {
		o.fail()
		return 0, ErrRecoveryRequired
	}
	defer o.mu.Unlock()
	refuse := func() (uint64, error) { o.fail(); return 0, ErrRecoveryRequired }
	candidate := op == "candidate" && !o.complete && len(o.times) == 7 && o.candidateFrom == 0
	restored := op == "boundary" && o.complete && ((len(o.times) == 7 && o.candidateFrom == 0) || (len(o.times) == 9 && o.candidateFrom != 0))
	if (!candidate && !restored) || o.helperFrom != 0 || o.released || !o.admissionClosed.Load() ||
		o.journal == nil || o.clock == nil || o.protected == nil || !o.stoppedIntact(ctx) {
		return refuse()
	}
	now, err := o.clock()
	from := now
	if remote != 0 {
		from = remote
	}
	if err != nil || from == 0 || from < o.lastTick || now < from || now-from >= helperBudgetUsec ||
		!stagePeerLive(ctx) || o.failed.Load() || upgradeReviewExpired(ctx) {
		return refuse()
	}
	o.lastTick = now
	if !o.observeFiles(ctx, op, o.journal) || !o.stoppedIntact(ctx) || !o.dispatchTick(ctx, from) {
		return refuse()
	}
	if candidate {
		o.candidateFrom = from
	} else {
		o.helperFrom = from
	}
	return from, nil
}

// release follows successful restored-helper verification. The supplied
// timestamp must be the one issued for that start, within its original budget.
func (o *stageObserver) release(ctx context.Context, from uint64) error {
	if o == nil {
		return ErrRecoveryRequired
	}
	if !o.mu.TryLock() {
		o.fail()
		return ErrRecoveryRequired
	}
	defer o.mu.Unlock()
	if o.complete && from != 0 && o.helperFrom == from && !o.released && o.protected != nil &&
		o.stoppedIntact(ctx) && o.dispatchTick(ctx, from) && o.observeFiles(ctx, "release", o.journal) &&
		o.stoppedIntact(ctx) && o.dispatchTick(ctx, from) {
		o.released = true
		o.signal()
		return nil
	}
	o.fail()
	return ErrRecoveryRequired
}

// wait is for independent consumers of this reviewed plan. The supervisor
// retires unused readers when the forward path wins. A guard cannot
// wait for its own callback to finish.
func (o *stageObserver) wait(ctx context.Context, reviewed string) (observedRollbackStages, error) {
	var zero observedRollbackStages
	if o == nil || o.done == nil || reviewed != o.reviewed || !validHash(reviewed) || upgradeReviewExpired(ctx) || ctx.Value(stageGuardKey{}) == o {
		return zero, ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, ErrRecoveryRequired
	}
	select {
	case <-ctx.Done():
		return zero, ErrRecoveryRequired
	case <-o.done:
	}
	r, err := o.result()
	if err != nil || upgradeReviewExpired(ctx) || o.failed.Load() {
		return zero, ErrRecoveryRequired
	}
	return r, nil
}

// Closing done publishes either failure or an immutable timeline. Readers
// never contend with each other or the writer for the observer lock.
func (o *stageObserver) result() (observedRollbackStages, error) {
	if o == nil {
		return observedRollbackStages{}, ErrRecoveryRequired
	}
	select {
	case <-o.done:
	default:
		return observedRollbackStages{}, ErrRecoveryRequired
	}
	if o.failed.Load() || !o.complete || !o.released {
		return observedRollbackStages{}, ErrRecoveryRequired
	}
	r := o.observedRollbackStages
	r.times = slices.Clone(r.times)
	j := *r.journal
	j.attempts = slices.Clone(j.attempts)
	j.install = maps.Clone(j.install)
	j.stamps = maps.Clone(j.stamps)
	j.records = maps.Clone(j.records)
	for dir, records := range j.records {
		j.records[dir] = maps.Clone(records)
	}
	r.journal = &j
	if o.failed.Load() {
		return observedRollbackStages{}, ErrRecoveryRequired
	}
	return r, nil
}

func (o *stageObserver) beginStages(ctx context.Context) bool {
	if !o.mu.TryLock() {
		return false
	}
	defer o.mu.Unlock()
	// The guard can revoke the source, and rechecking the source can
	// change installed state. Both peers finish with the same local checks.
	source := o.readySource.Load()
	return source != nil && o.pending(o.reviewed) && !o.complete && !o.released && o.journal == nil && len(o.times) == 0 &&
		o.now != nil && o.clock != nil && o.protected != nil && o.roots != nil && !upgradeReviewExpired(ctx) &&
		o.roots.intact() && o.guard(ctx, false) == nil && stagePeerLive(ctx) && source.live(ctx) &&
		o.state.intact(upgradeHistoricalProof{upgradePlanEvidence: o.evidence}) && o.roots.intact() &&
		stagePeerLive(ctx) && o.pending(o.reviewed) && !upgradeReviewExpired(ctx)
}

// Forward completion is a durable helper_verified append after helper_started.
// It retires the rollback waiters without publishing a rollback timeline.
func (o *stageObserver) forwardStages(ctx context.Context) bool {
	if !o.mu.TryLock() {
		return false
	}
	defer o.mu.Unlock()
	if o.complete || o.released || len(o.times) != 8 || o.journal == nil || !o.admissionClosed.Load() ||
		o.failed.Load() || upgradeReviewExpired(ctx) || o.roots == nil || !o.roots.intact() || o.guard(ctx, true) != nil {
		return false
	}
	return o.verifyForwardAppend(ctx)
}

func (o *stageObserver) verifyForwardAppend(ctx context.Context) bool {
	current, err := scanUpgradeRecords(o.state.data)
	if err != nil || len(current.attempts) == 0 {
		return false
	}
	dir := current.attempts[len(current.attempts)-1]
	if dir[5:] != o.reviewed || !o.acceptsAppend(current, dir, "helper_verified") {
		return false
	}
	o.journal = current
	return o.stoppedIntact(ctx) && o.observeFiles(ctx, "helper_verified", current) && o.stoppedIntact(ctx) &&
		o.dispatchTick(ctx, o.candidateFrom)
}

// One packet stream owns the observer. The caller retains the socket.
// Release publishes before replying, so a lost acknowledgement must never
// invalidate observations already delivered to independent consumers.
func (o *stageObserver) serveStages(ctx context.Context, socket *os.File, pid int, image upgradeJournalStamp, retain retainUpgradeIntent) error {
	if o == nil || !o.pending(o.reviewed) || !o.serving.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	var begun, terminal, forward bool
	handle := func(step context.Context, op string, from uint64) (string, error) {
		if terminal || begun == (op == "begin") || (op != "release" && from != 0) {
			return "", ErrRecoveryRequired
		}
		switch op {
		case "begin":
			source := o.readySource.Load()
			if source == nil || !source.live(step) || !o.beginStages(step) {
				return "", ErrRecoveryRequired
			}
			begun = true
			return source.digest, nil
		case "candidate", "boundary":
			start, err := o.boundaryAt(step, op, 0)
			if err != nil {
				return "", ErrRecoveryRequired
			}
			return strconv.FormatUint(start, 10), nil
		case "release":
			if o.release(step, from) != nil {
				return "", ErrRecoveryRequired
			}
			terminal = true
		case "forward":
			if !o.forwardStages(step) {
				return "", ErrRecoveryRequired
			}
			forward = true
			terminal = true
		default:
			if op == "plan" && retain == nil {
				return "", ErrRecoveryRequired
			}
			at, err := o.sampleRetained(step, op, time.Time{}, retain)
			if err != nil {
				return "", ErrRecoveryRequired
			}
			return at.UTC().Format(time.RFC3339Nano), nil
		}
		return "ok", nil
	}
	err := serveStagePackets(ctx, socket, pid, image, o.reviewed, o.evidence.Generation.BootID, handle)
	if !terminal || forward && err != nil {
		o.fail()
		return ErrRecoveryRequired
	}
	// Wake unused readers only after the forward reply was sent. A
	// release may already have published even when its reply is lost.
	if forward {
		o.retire()
	}
	return err
}
