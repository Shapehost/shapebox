package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Retained by the independent supervisor before the installer exits. The
// original stopped sample and unit references must survive that exit. Never
// reconstruct these inputs from a diagnosis or the interrupted journal.
type occupiedSwapped struct {
	slot                     ownerAttempt
	record                   reservedUpgradeIntent
	authorization, lastStage string
	agentDev, agentIno       uint64
	stopped                  stoppedGroupSample
	refs                     *upgradeUnitRefs
	observer                 *stageObserver
}

// Read-only comparison after reaping the installer and joining both readers.
// The original launch stays failed. The caller independently excludes service,
// fleet and namespace changes and closes lost on any break. The comparison
// releases its locks. Recovery needs a fresh external decision and a new
// comparison under continuous exclusion through the authorized operation.
func (r occupiedUpgradeReview) reviewSwapped(ctx context.Context, in installedObservationInput, plan, observation string, a upgradeIntentArchive, retained occupiedSwapped) error {
	if upgradeReviewExpired(ctx) || r.check == nil || r.lost == nil || r.pin.occupied == nil || !r.pin.occupied.Load() ||
		in.root == nil || in.state.data == nil || in.state.agent == nil || in.protected == nil || in.stages != nil ||
		!in.roots.intact() || !stoppedUpgradeRoot(in.root) {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, ok := retained.bind(r, in, plan, observation, time.Now())
	if !ok {
		return ErrRecoveryRequired
	}
	_, err := r.inspectBound(ctx, c.in.roots.opt, c.in.witness, c.in.catalog, c.in.prior, c.in.rows, observation, a, nil, nil, nil, &c)
	return err
}

type swappedComparison struct {
	slot               ownerAttempt
	agentDev, agentIno uint64
	stopped            stoppedGroupSample
	refs               *upgradeUnitRefs
	in                 installedObservationInput
	proof              upgradeHistoricalProof
	plan               upgradeJournalPlan
	historical         string
	lastStage          string
	lastTime           time.Time
	stageTimes         [7]time.Time
	journal            *upgradeJournalSnapshot
	files              observedFilePins
	identity           observerIdentity
}

// The signed grant is checked at the independently retained intent time.
// The recovery clock can be later than the old forward window. A missing
// helper_started never excludes an unrecorded start at swapped.
func (p occupiedSwapped) bind(r occupiedUpgradeReview, in installedObservationInput, plan, observation string, now time.Time) (swappedComparison, bool) {
	var zero swappedComparison
	s, o := r.scope, p.observer
	if o == nil || p.refs == nil || p.agentDev == 0 || p.agentIno == 0 || s.intent != (writerIntentPermit{}) ||
		r.pin.occupied == nil || !r.pin.occupied.Load() || p.slot.stamp.Dev != r.pin.empty.Dev || p.slot.stamp.Ino != r.pin.empty.Ino ||
		p.slot.commitment() == "" || p.slot.raw != string(s.ownerRecord(r.trust, r.pin.dir, r.pin.file, r.pin.empty)) ||
		len(plan) > maxJSON || len(observation) > 128<<10 || hash([]byte(plan)) != s.reviewed ||
		hash([]byte(observation)) != s.observation || !validHash(p.authorization) || !validHash(p.lastStage) ||
		!o.mu.TryLock() {
		return zero, false
	}
	defer o.mu.Unlock()
	if !o.serving.Load() || !o.failed.Load() || o.retired.Load() || !o.admissionClosed.Load() || o.complete || o.released ||
		o.candidateFrom != 0 || o.helperFrom != 0 || !o.files.swapped || o.files.restored || !o.files.releases.targetPresent ||
		o.state != in.state || o.roots == nil || *o.roots != in.roots || o.reviewed != s.reviewed ||
		o.initial != (upgradeInitialInstall{Plan: in.catalog.Initial.Plan, HelperPreflight: in.catalog.Initial.HelperPreflight}) ||
		o.identity.state.Ino == 0 || o.identity.file.Ino == 0 || !validHash(o.identity.digest) ||
		o.previous != p.lastStage || len(o.times) != 7 || o.last != o.times[6] || o.times[0] != p.record.At ||
		o.journal == nil || len(o.journal.attempts) == 0 || len(o.journal.attempts) > 1024 ||
		len(o.journal.records) != len(o.journal.attempts) {
		return zero, false
	}
	records := o.journal.records[o.journal.attempts[len(o.journal.attempts)-1]]
	if len(records) != 8 || records["plan.json"] != plan || records["swapped.json"] == "" ||
		hash([]byte(records["swapped.json"])) != p.lastStage {
		return zero, false
	}
	for i, at := range o.times {
		if at.IsZero() || at.Location() != time.UTC || at.After(now) || !at.Before(s.forward) || i > 0 && at.Before(o.times[i-1]) {
			return zero, false
		}
	}
	var parsed upgradeJournalPlan
	var evidence upgradePlanEvidence
	next := upgradeProposal{Plan: plan, Observation: observation}
	if !next.canonicalRecords(&parsed, &evidence) || !o.acceptsProposal(plan, s.node, p.record.At) ||
		parsed.Binding.AuthorizationSHA256 != p.authorization || parsed.Binding.GenerationSHA256 != s.generation ||
		!o.last.Before(parsed.Authorization.Payload.ExpiresAt) || evidence.CertificateExpires.Before(o.last.Add(30*time.Minute)) ||
		evidence.NodeID != s.node || in.catalog.NodeID != s.node || s.data != evidence.Host.DataIdentity() ||
		s.boot != s.data.BootID || s.boot != evidence.Generation.BootID || s.dataDir != evidence.Host.DataDir ||
		s.installation != evidence.Installed.Digest || s.generation != evidence.Generation.SHA256() ||
		!validHash(r.trust) || in.trustDigest(evidence.Installed.NodeCA.SHA256) != r.trust {
		return zero, false
	}
	var units [3]string
	copy(units[:], installationUnits(evidence.Installed))
	raw, err := json.Marshal(o.evidence)
	if err != nil || string(raw) != observation || s.units != units || !p.stoppedAt(s.boot) {
		return zero, false
	}
	proof := upgradeHistoricalProof{upgradePlanEvidence: evidence, IntentTime: p.record.At}
	encoded, err := json.Marshal(proof)
	want := reservedUpgradeIntent{1, s.node, s.reviewed, hash(s.admissionTicket(r.trust)), s.observation, hash(encoded), p.record.At}
	if err != nil || p.record != want || string(encoded) != o.historical || len(encoded) > 128<<10 {
		return zero, false
	}
	// Own every mutable input before calling the external owner or custody.
	j := *o.journal
	j.attempts = slices.Clone(j.attempts)
	j.install = maps.Clone(j.install)
	j.stamps = maps.Clone(j.stamps)
	j.records = maps.Clone(j.records)
	for name, records := range j.records {
		j.records[name] = maps.Clone(records)
	}
	c := swappedComparison{slot: p.slot, agentDev: p.agentDev, agentIno: p.agentIno, refs: p.refs, stopped: p.stopped,
		in: in.cloneTrust(), proof: proof, plan: parsed, historical: o.historical, lastStage: p.lastStage,
		lastTime: o.last, stageTimes: [7]time.Time(o.times), journal: &j, files: o.files, identity: o.identity}
	return c, true
}

func (c *swappedComparison) sameStop(ctx context.Context, sample stoppedGroupSample) bool {
	return sample == c.stopped && c.refs.check(ctx) == nil
}

func (p occupiedSwapped) stoppedAt(boot string) bool {
	u := p.stopped.units
	return boot != "" && u.bootID == boot && u.nodeChanged != 0 && u.helperChanged != 0 &&
		p.stopped.groups[0] != 0 && p.stopped.groups[1] != 0
}

// scanUpgradeJournal(data, nil) also rejects pending, acknowledgements
// and partial publication. Require the reserved empty stage to still exist.
func (c *swappedComparison) matchesJournal(j *upgradeJournalSnapshot, data string) bool {
	state, stage := data+"/service-agent", data+"/"+terminalStageName
	if j == nil || c.journal == nil || j.stamps[state] != c.identity.state || j.stamps[stage].Ino == 0 {
		return false
	}
	compact := *j
	compact.stamps = maps.Clone(j.stamps)
	delete(compact.stamps, state)
	delete(compact.stamps, stage)
	return reflect.DeepEqual(&compact, c.journal)
}

// Signed public facts only. None is a grant, a stage clock or a writer.
type swappedOwnerHistory struct {
	pins    upgradeHistoryPins
	head    upgradeIssuerHead
	settled upgradeReplayHistory
}

func (c *swappedComparison) authenticate(ctx context.Context, j *upgradeJournalSnapshot, reviewed string) error {
	_, err := c.signedHistory(ctx, j, reviewed)
	return err
}

// Check the settled prefix, all seven links and the consumed authorization
// against the signed releases, independently challenged inventory and issuer.
// Require a source explicitly pinned for the controlled rollback protocol.
func (c *swappedComparison) signedHistory(ctx context.Context, j *upgradeJournalSnapshot, reviewed string) (swappedOwnerHistory, error) {
	if j == nil || len(j.attempts) == 0 || len(j.attempts) > 1024 || len(j.records) != len(j.attempts) {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	dir := j.attempts[len(j.attempts)-1]
	records := j.records[dir]
	if len(records) != 8 || records["swapped.json"] == "" || hash([]byte(records["swapped.json"])) != c.lastStage ||
		hash([]byte(records["plan.json"])) != reviewed {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	in, proof := c.in, c.proof
	tail := upgradeInterruptedTail{NodeID: in.catalog.NodeID, Reviewed: reviewed, Directory: dir, Proof: proof,
		Records: records, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	var settled upgradeReplayHistory
	scan := func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		before := interruptedJournal{upgradeJournalSnapshot: j}
		h, err := before.settledPrefix(s, proof.HeadReceiptSHA256, verify)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		disposition, err := classifyUpgradeInterruption(h, tail)
		if err != nil || disposition != upgradeInspectBackups {
			return nil, ErrRecoveryRequired
		}
		settled = h
		return consumedUpgradeAuthorizations(h, s.HeadSHA256)
	}
	pins, head, err := in.witness.verifyIntentHistory(ctx, in.catalog, scan, in.prior, in.rows, records["plan.json"], reviewed, proof)
	if err != nil || head.Count <= len(proof.Consumed) || !in.catalog.modernSource(pins.manifestSHA256).matches(pins, proof, c.plan) {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	return swappedOwnerHistory{pins, head, settled}, nil
}

// Reuse the installed candidate-boundary comparison on a private copy.
// This checks original backups, every replacement and both release pins.
// No stage clock, dispatch, publication or failed launch guard is invoked.
func (c *swappedComparison) matchesFiles(ctx context.Context, data *os.File, reviewed string, j *upgradeJournalSnapshot) bool {
	in := c.in
	probe := stageObserver{roots: &in.roots, state: restoredObserverState{data: data, agent: in.state.agent},
		reviewed: reviewed, evidence: c.proof.upgradePlanEvidence, initial: in.catalog.Initial}
	probe.files = c.files
	return probe.scanFiles(ctx, "candidate", j) && probe.files == c.files
}

// The owner and DATA locks are already held. Keep both service roots and
// the original agent lock pinned across all four read-only custody requests,
// the two history witnesses and both stopped service observations.
func (c *swappedComparison) compare(ctx context.Context, data *os.File, scope upgradeLaunchScope, observation, admission string, a upgradeIntentArchive, intact func() bool) (err error) {
	in := c.in
	if !intact() || !in.roots.intact() || !in.state.intact(c.proof) || a.owner != c.slot.commitment() {
		return ErrRecoveryRequired
	}
	held, err := lockUpgradeServiceRoots(data, in.roots.units, in.roots.config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		ok := held.intact()
		configErr := held.config.held.Close()
		if held.units.held.Close() != nil || configErr != nil || !ok || !intact() {
			err = ErrRecoveryRequired
		}
	}()
	lock, err := pinUpgradeAgentLock(in.state.agent)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		ok := lock.matches(in.state.agent)
		if lock.close() != nil || !ok {
			err = ErrRecoveryRequired
		}
	}()
	stable := func() bool {
		now := time.Now()
		return intact() && !now.Before(c.lastTime) && now.Before(c.proof.CertificateExpires) &&
			held.intact() && in.roots.intact() && in.state.intact(c.proof) && stoppedUpgradeRoot(in.root) &&
			lock.file.Dev == c.agentDev && lock.file.Ino == c.agentIno && lock.parent == c.identity.state &&
			lock.matches(in.state.agent) && rollbackSelectorClear(upgradegrant.ReadRollbackSelector) && intact()
	}
	pins, err := startHealthPins(ctx, data, c.proof, c.plan, []byte(in.catalog.Initial.NodeConfig), in.ca, in.enrolled)
	if err != nil || !pins.pending.Valid() || pins.pending.Plan != scope.reviewed || !stable() {
		return ErrRecoveryRequired
	}
	identity := func() bool {
		id, err := lockedReopenIdentity(ctx, data, pins, lock)
		if err != nil {
			return false
		}
		seen := observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}
		id.close()
		return seen == c.identity && stable()
	}
	stopped := func() bool {
		if !stable() || c.refs.check(ctx) != nil {
			return false
		}
		sample, err := observeStoppedGroups(ctx, in.root, c.proof)
		return err == nil && c.sameStop(ctx, sample) && identity()
	}
	return c.compareEvidence(ctx, data, scope, observation, admission, a, stable, stopped)
}

// Only the lock holder supplies these probes. Repeat the stopped unit and
// identity checks after the closing custody challenge. A byte-identical
// replacement at the same path must invalidate the entire result.
func (c *swappedComparison) compareEvidence(ctx context.Context, data *os.File, scope upgradeLaunchScope, observation, admission string, a upgradeIntentArchive, stable, stopped func() bool) error {
	_, err := c.checkedEvidence(ctx, data, scope, observation, admission, a, stable, stopped)
	return err
}

func (c *swappedComparison) checkedEvidence(ctx context.Context, data *os.File, scope upgradeLaunchScope, observation, admission string, a upgradeIntentArchive, stable, stopped func() bool) (swappedOwnerHistory, error) {
	if data == nil || stable == nil || stopped == nil || upgradeReviewExpired(ctx) || a.owner == "" ||
		a.owner != c.slot.commitment() || a.pin.Node != scope.node || a.pin.Plan != scope.reviewed || !stable() {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || !c.matchesJournal(before, data.Name()) || !stopped() ||
		!c.matchesFiles(ctx, data, scope.reviewed, before) || !stable() {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	reservation, err := a.reservation(ctx, data, observation, admission)
	if err != nil || reservation.confirm == nil || reservation.historical != c.historical || !stable() {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	history, err := c.signedHistory(ctx, before, scope.reviewed)
	if err != nil || !stable() {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	// Only hash executable contents after authenticating the signed pair.
	releases, err := c.in.roots.scanRelease(ctx, c.proof.Installed.Agent.SHA256, scope.reviewed, before, true)
	if err != nil || releases != c.files.releases || !stable() || reservation.confirm(ctx) != nil ||
		!stopped() || !c.matchesFiles(ctx, data, scope.reviewed, before) {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	after, err := scanUpgradeJournal(data, nil)
	if err != nil || !reflect.DeepEqual(before, after) || !stable() || upgradeReviewExpired(ctx) {
		return swappedOwnerHistory{}, ErrRecoveryRequired
	}
	return history, nil
}
