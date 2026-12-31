//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// The caller proves the injected interruption, reaps the installer and joins
// both readers before calling. Retain the outer owner context, original pins
// and independent custodian. An empty reason is only a stopped diagnosis.
// Neither this check nor a vacant flock settles the occupied attempt.
func (trial *ins01SwappedTrial) readback(ctx context.Context, s *ins01LaunchSession, lost <-chan struct{}, terminal upgradegrant.Terminal) string {
	if ctx == nil || lost == nil || upgradeReviewExpired(ctx) || terminal != (upgradegrant.Terminal{}) ||
		s == nil || !s.started.Load() || !s.announced.Load() || s.ended.Load() || !s.failed.Load() ||
		s.barrier == nil || s.barrier.used.Load() || s.barrier.start == nil || s.barrier.start.requested.Load() ||
		s.barrier.start.reading.Load() || s.barrier.start.finished.Load() {
		return "interrupt-session"
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, h := s.timeline, s.holder.Load()
	if t == nil || !t.failed.Load() || t.draft == nil || t.root == nil || t.pin.occupied == nil || !t.pin.occupied.Load() ||
		t.slot.Load() == nil || t.record.Load() == nil || h == nil || h.pid <= 1 || h.data.Load() == nil || h.agent.Load() == nil {
		return "interrupt-pins"
	}
	d, o, slot := t.draft, t.stage.Load(), *t.slot.Load()
	if o == nil || o != h.stage.Load() || h.reviewed != d.reviewed || h.state != d.in.state ||
		d.in.protected == nil || d.in.witness.Fetch == nil || d.in.catalog.Fetch == nil ||
		d.scope.intent != (writerIntentPermit{}) || d.scope.reviewed != d.reviewed || d.scope.dataDir != ins01InstallerData ||
		!validHash(t.trust) || slot.raw == "" || slot.raw != string(d.scope.ownerRecord(t.trust, t.pin.dir, t.pin.file, t.pin.empty)) ||
		!o.mu.TryLock() {
		return "interrupt-owner"
	}
	defer o.mu.Unlock()
	proof, ok := ins01InterruptObservation(d, o, t.trust, *t.record.Load())
	if !ok {
		return "interrupt-observation"
	}

	// The failed launch guard is intentionally unusable. The owner's
	// independent guard remains live across both read-only comparisons.
	r := occupiedUpgradeReview{root: t.root, pin: t.pin, scope: d.scope, trust: t.trust, lost: lost, check: d.in.protected}
	in := d.in.cloneTrust()
	if r.check(ctx) != nil || !in.state.intact(proof) || !in.roots.intact() {
		return "interrupt-guard"
	}
	// The two archive loads challenge the operator twice each. This review
	// also verifies both histories, release bytes and the consumed grant.
	disposition, present, err := r.review(ctx, in.roots.opt, in.witness, in.catalog, in.prior, in.rows, d.next.Observation, t.archive)
	if err != nil || disposition != upgradeInspectBackups || !present || !r.pin.occupied.Load() || r.check(ctx) != nil {
		return "interrupt-reservation"
	}
	if why := trial.interruptFiles(ctx, r, slot, h, o, proof, in); why != "" {
		return why
	}
	if !r.pin.occupied.Load() || t.slot.Load() == nil || *t.slot.Load() != slot || r.check(ctx) != nil || upgradeReviewExpired(ctx) {
		return "interrupt-final"
	}
	select {
	case <-lost:
		return "interrupt-lost"
	default:
		return ""
	}
}

// The launch-time observer is only a comparison pin. Its final failed bit
// must stay set. Do not call its live guard or publish a rollback timeline.
func ins01InterruptStopped(o *stageObserver, at, now, forward time.Time) bool {
	if o == nil || !o.serving.Load() || !o.failed.Load() || o.retired.Load() || !o.admissionClosed.Load() || o.complete || o.released ||
		o.candidateFrom != 0 || o.helperFrom != 0 || !o.files.swapped || o.files.restored || !o.files.releases.targetPresent ||
		o.identity == (observerIdentity{}) || !validHash(o.identity.digest) || len(o.times) != 7 || o.times[0] != at || o.last != o.times[6] {
		return false
	}
	for i, stamp := range o.times {
		if stamp.IsZero() || stamp.Location() != time.UTC || stamp.After(now) || !stamp.Before(forward) || i > 0 && stamp.Before(o.times[i-1]) {
			return false
		}
	}
	return true
}

func ins01InterruptObservation(d *ins01LaunchDraft, o *stageObserver, trust string, record reservedUpgradeIntent) (upgradeHistoricalProof, bool) {
	var zero upgradeHistoricalProof
	if !ins01InterruptStopped(o, record.At, time.Now(), d.scope.forward) || o.reviewed != d.reviewed ||
		o.roots == nil || *o.roots != d.in.roots || o.state != d.in.state ||
		o.initial != (upgradeInitialInstall{Plan: d.in.catalog.Initial.Plan, HelperPreflight: d.in.catalog.Initial.HelperPreflight}) ||
		o.evidence.Installed.Forwarding != nil || o.evidence.Installed.Agent.SHA256 != ins01CycleAgent ||
		d.in.trustDigest(o.evidence.Installed.NodeCA.SHA256) != trust {
		return zero, false
	}
	raw, err := json.Marshal(o.evidence)
	if err != nil || string(raw) != d.next.Observation || hash(raw) != d.scope.observation || o.evidence.NodeID != d.scope.node {
		return zero, false
	}
	proof := upgradeHistoricalProof{upgradePlanEvidence: o.evidence, IntentTime: o.times[0]}
	raw, err = json.Marshal(proof)
	want := reservedUpgradeIntent{1, d.scope.node, d.reviewed, hash(d.scope.admissionTicket(trust)), d.scope.observation, hash(raw), proof.IntentTime}
	if err != nil || string(raw) != o.historical || record != want || !ins01InterruptPrefix(o.journal, proof, d.reviewed, d.next.Plan, o.previous) {
		return zero, false
	}
	return proof, true
}

func ins01InterruptPrefix(j *upgradeJournalSnapshot, proof upgradeHistoricalProof, reviewed, plan, last string) bool {
	dir := "0001-" + reviewed
	if j == nil || len(j.attempts) != 1 || j.attempts[0] != dir || len(j.records) != 1 {
		return false
	}
	records := j.records[dir]
	if len(records) != 8 || records["plan.json"] != plan || records["swapped.json"] == "" || hash([]byte(records["swapped.json"])) != last {
		return false
	}
	prior := upgradeReplayHistory{InstallReceiptSHA256: proof.HeadReceiptSHA256, Attempts: []upgradeReplayAttempt{}, PendingResolved: true}
	tail := upgradeInterruptedTail{NodeID: proof.NodeID, Reviewed: reviewed, Directory: dir, Proof: proof, Records: records,
		Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	disposition, err := classifyUpgradeInterruption(prior, tail)
	return err == nil && disposition == upgradeInspectBackups
}

// The reservation path deliberately excludes file callbacks. Reacquire the
// original owner and DATA locks in that order, then protect the installed
// directories and agent. Compare against the pre-exit stamps throughout.
func (trial *ins01SwappedTrial) interruptFiles(ctx context.Context, r occupiedUpgradeReview, slot ownerAttempt, h *ins01StageHolders, o *stageObserver, proof upgradeHistoricalProof, in installedObservationInput) (why string) {
	fd, err := lockUpgradeServiceOwner(r.root, r.pin)
	if err != nil {
		return "interrupt-owner-lock"
	}
	owned := func() bool {
		select {
		case <-r.lost:
			return false
		default:
			return !upgradeReviewExpired(ctx) && r.pin.occupied.Load() && ownerSlotIntact(r.root, fd, r.pin.dir, r.pin.file, slot)
		}
	}
	defer func() {
		ok := owned()
		if unix.Close(fd) != nil || !ok {
			why = "interrupt-owner-release"
		}
	}()
	if !owned() || r.check(ctx) != nil || !owned() {
		return "interrupt-owner-changed"
	}
	data, err := lockData(r.scope.dataDir)
	if err != nil {
		return "interrupt-data-lock"
	}
	defer func() {
		if data.Close() != nil {
			why = "interrupt-data-release"
		}
	}()
	stamp, err := lockedUpgradeDataStamp(data)
	dl, al := h.data.Load(), h.agent.Load()
	if err != nil || dl == nil || al == nil || stamp.Dev != r.scope.data.DataDevice || stamp.Ino != r.scope.data.DataInode ||
		dl.pid != h.pid || al.pid != h.pid || dl.dev != stamp.Dev || dl.ino != stamp.Ino || !owned() {
		return "interrupt-data-changed"
	}
	roots, err := lockUpgradeServiceRoots(data, in.roots.units, in.roots.config, TeardownUnitDir, configRoot)
	if err != nil {
		return "interrupt-root-lock"
	}
	defer roots.close()
	lock, err := pinUpgradeAgentLock(in.state.agent)
	if err != nil {
		return "interrupt-agent-lock"
	}
	defer func() {
		if lock.close() != nil {
			why = "interrupt-agent-release"
		}
	}()
	stable := func() bool {
		if !owned() || r.check(ctx) != nil || !owned() || !roots.intact() || !in.roots.intact() || !in.state.intact(proof) ||
			lock.file.Dev != al.dev || lock.file.Ino != al.ino || !lock.matches(in.state.agent) {
			return false
		}
		id, err := in.state.identityPin()
		return err == nil && id == o.identity && owned()
	}
	if !stable() {
		return "interrupt-identity"
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || !ins01InterruptJournal(before, o.journal, data.Name(), lock.parent) {
		return "interrupt-journal"
	}
	first, err := observeStoppedGroups(ctx, in.root, proof)
	if err != nil || !trial.sameStop(ctx, first) || !stable() {
		return "interrupt-stopped"
	}
	// Reuse the installed candidate-boundary comparison on a private copy
	// of the pins. It checks both release identities, every backup and all
	// three replacement forms without advancing or dispatching a stage.
	probe := &stageObserver{roots: &in.roots, state: restoredObserverState{data: data, agent: in.state.agent},
		reviewed: r.scope.reviewed, evidence: proof.upgradePlanEvidence, initial: o.initial}
	probe.files = o.files
	if !probe.observeFiles(ctx, "candidate", before) || probe.files != o.files || !stable() {
		return "interrupt-forms"
	}
	second, err := observeStoppedGroups(ctx, in.root, proof)
	if err != nil || second != first || !trial.sameStop(ctx, second) || !stable() {
		return "interrupt-stopped-changed"
	}
	after, err := scanUpgradeJournal(data, nil)
	if err != nil || !reflect.DeepEqual(before, after) || !probe.observeFiles(ctx, "candidate", after) ||
		probe.files != o.files || !stable() {
		return "interrupt-files-changed"
	}
	return ""
}

// scanUpgradeJournal(data, nil) also verifies an empty publication stage
// and the absence of pending reports and health acknowledgements. Compare
// its two additional directory stamps separately from the compact observer.
func ins01InterruptJournal(full, observed *upgradeJournalSnapshot, data string, agent upgradeJournalStamp) bool {
	state, stage := data+"/service-agent", data+"/"+terminalStageName
	if full == nil || observed == nil || agent.Ino == 0 || full.stamps[state] != agent || full.stamps[stage].Ino == 0 {
		return false
	}
	compact := *full
	compact.stamps = maps.Clone(full.stamps)
	delete(compact.stamps, state)
	delete(compact.stamps, stage)
	return reflect.DeepEqual(&compact, observed)
}
