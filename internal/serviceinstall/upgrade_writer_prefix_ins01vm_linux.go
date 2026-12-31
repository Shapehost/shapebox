//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

// Independently provisioned for the single, signed decision. The peer
// checks custody, observes the plan and originals itself, retains its own
// timestamp, then reads the reservation back via the recovery endpoint.
// No stage selector, time, paths or proposed proof cross this interface.
type ins01WriterPeer struct {
	stage   func(context.Context, ins01StageBoundary) error
	monitor ins01WriterMonitor
	check   func(context.Context) error
	reserve func(context.Context) (reservedUpgradeIntent, error)
}

// A comparison ticket or the signature on the occupied slot cannot opt
// into a write. Bind a separate owner decision to this exact live claim.
func ins01WriterMessage(c *writerJournalClaim) []byte {
	if c == nil || c.ctx == nil || c.cancel == nil || c.stop == nil || c.reservation.life == nil {
		return nil
	}
	l, v := c.reservation.life, c.transport
	s, a := v.scope, v.scope.intent.approval
	p, _ := c.ctx.Value(ins01WriterPrefixKey{}).(*ins01WriterPrefix)
	watch, _ := c.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch)
	if p == nil || p.failed.Load() || p.result.Load() != nil || watch == nil || watch.forward != l.forward || watch.bound != c.ctx ||
		!watch.accepts(c.ctx) || l.lease == nil || l.ctx == nil || !l.waitedAt.IsZero() || os.Getpid() <= 1 ||
		s.dataDir != "/var/lib/shapebox" || a.source.Version != ins01R1 || a.operator.Release.Version != ins01R2 ||
		a.sourceAgent != ins01CycleAgent || !c.held() || !c.reservation.holds(l.forward, v) ||
		len(c.slot) != 64 || c.permit.pins.slot(v) != c.slot || len(c.binding) != 64 ||
		c.permit.matchedBinding(c.ctx, v, c.ticket) != c.binding {
		return nil
	}
	until, ok := supervisorDeadline(l.ctx, s.reviewed, s.boot)
	if !ok || !until.Equal(s.until) || !watch.accepts(c.ctx) || !c.held() {
		return nil
	}
	const domain = "shapebox/ins01-writer-prefix/v1\x00first-plan-backups-retained-intent-stop\x00"
	return []byte(domain + hash(c.ticket) + c.slot + c.binding)
}

func checkINS01WriterReceipt(s upgradeLaunchScope, proof upgradeHistoricalProof, got reservedUpgradeIntent, requested, now time.Time) bool {
	at := got.At
	if s.intent == (writerIntentPermit{}) || !proof.IntentTime.IsZero() || proof.NodeID != s.node ||
		requested.IsZero() || at.Location() != time.UTC || at.Before(requested) || at.After(now) || !at.Before(s.forward) {
		return false
	}
	admission := s.admissionTicket(s.intent.approval.trust)
	original, err := json.Marshal(proof.upgradePlanEvidence)
	if len(admission) == 0 || err != nil || hash(original) != s.observation {
		return false
	}
	proof.IntentTime = at
	historical, err := json.Marshal(proof)
	return err == nil && len(historical) <= 128<<10 &&
		got == (reservedUpgradeIntent{1, s.node, s.reviewed, hash(admission), s.observation, hash(historical), at})
}

// The caller keeps the original DATA lock, fleet, occupied owner, process
// watches and exec-cycle exclusion. It must finish the claim even on error.
// Any error can leave durable state. No continuation, retry or cleanup.
func (p *ins01WriterPrefix) write(window context.Context, c *writerJournalClaim, source writerJournalSource, signature []byte, peer ins01WriterPeer) (observed time.Time, result error) {
	var zero time.Time
	// Consume the latch on the claim itself, including if the caller
	// mistakenly supplied a different writer for this invocation.
	bound := p
	if c != nil && c.ctx != nil {
		if active, _ := c.ctx.Value(ins01WriterPrefixKey{}).(*ins01WriterPrefix); active != nil {
			bound = active
		}
	}
	if bound == nil || !bound.used.CompareAndSwap(false, true) {
		return zero, ErrRecoveryRequired
	}
	if bound != p {
		bound.failed.Store(true)
		return zero, ErrRecoveryRequired
	}
	defer func() {
		if result != nil || observed.IsZero() || p.failed.Load() || upgradeReviewExpired(window) || !c.held() {
			p.failed.Store(true)
			observed, result = zero, ErrRecoveryRequired
		}
	}()
	message := ins01WriterMessage(c)
	if window == nil || upgradeReviewExpired(window) || len(message) == 0 || len(signature) != ed25519.SignatureSize ||
		c.ctx.Value(ins01WriterPrefixKey{}) != p || c.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch).receipt != window ||
		peer.monitor.worker == nil || peer.check == nil || peer.reserve == nil || source.data == nil || source.fleet == nil ||
		!ed25519.Verify(c.transport.key[:], message, signature) {
		return zero, ErrRecoveryRequired
	}
	end, ok := window.Deadline()
	if !ok || time.Until(end) > 25*time.Second || p.view.Load() != nil || p.result.Load() != nil {
		return zero, ErrRecoveryRequired
	}
	v, permit, ticket := c.transport, c.permit, bytes.Clone(c.ticket)
	s, next := v.scope, v.review.proposal
	ctx, cancel := context.WithDeadline(window, s.forward)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	v.review.input = v.review.input.cloneTrust()
	in, data := v.review.input, source.data
	var plan upgradeJournalPlan
	var proof upgradeHistoricalProof
	if !next.canonicalRecords(&plan, &proof.upgradePlanEvidence) || data.Name() != s.dataDir {
		return zero, ErrRecoveryRequired
	}
	e := proof.upgradePlanEvidence
	timer := upgradeReviewClock{clock: func() time.Time { return time.Now().UTC() }}
	live := func(step context.Context) bool {
		return step == ctx && !upgradeReviewExpired(step) && !upgradeReviewExpired(c.ctx) &&
			source.fleet.Intact() && p.guard(data) == nil && peer.check(step) == nil &&
			peer.monitor.sample(step, c, source, e.Installed) && peer.check(step) == nil && source.fleet.Intact() &&
			v.source.process.holdsFleet(step, source.fleet.HeldBy) && in.roots.intact() && in.state.intact(proof) &&
			reflect.DeepEqual(in.catalog.Releases, c.transport.review.input.catalog.Releases) &&
			reflect.DeepEqual(v.review.pins, c.transport.review.pins) && bytes.Equal(message, ins01WriterMessage(c)) &&
			!timer.sample().IsZero() && timer.check(step, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires) == nil
	}
	if !live(ctx) {
		return zero, ErrRecoveryRequired
	}
	closeFile := func(f *os.File) {
		if f.Close() != nil || upgradeReviewExpired(ctx) {
			observed, result = zero, ErrRecoveryRequired
		}
	}
	root, err := freshWriterJournalRoot(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	// Open the writer's own unit and configuration pins and locks.
	units, err := os.Open(TeardownUnitDir)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(units)
	config, err := os.Open(configRoot)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(config)
	initial := in.catalog.Initial
	sample, err := scanWriterJournalInputs(ctx, data, observationRoots{in.roots.opt, units, config}, in.catalog, s.intent.approval, proof)
	if err != nil || sample.files.root != root {
		return zero, ErrRecoveryRequired
	}
	first, originals := sample.files, sample.forms
	// Bracket the production source verification with the exact stamps
	// held by this writer. It verifies both signed archives, original
	// history pins, process generation, systemd and the actual fleet lock.
	if source.verify(ctx, c.ctx, v, permit, ticket) != nil || !live(ctx) {
		return zero, ErrRecoveryRequired
	}
	last, err := scanWriterJournalInputs(ctx, data, observationRoots{in.roots.opt, units, config}, in.catalog, s.intent.approval, proof)
	if err != nil || !reflect.DeepEqual(sample, last) {
		return zero, ErrRecoveryRequired
	}
	pins := v.review.pins
	inspect := writerIntentInspection{approved: s.intent.approval}
	// Keep every original stamp, including the quiet agent.
	// prepareUpgradeRoots controls its own two DATA metadata changes.
	// publishUpgradePlan owns the only subsequent journal-root creation.
	base := first.journal
	var emptyStage upgradeJournalStamp
	checkFiles := func(step context.Context) error {
		if !live(step) || !rollbackRootMatches(units, TeardownUnitDir) || !rollbackRootMatches(config, configRoot) {
			return ErrRecoveryRequired
		}
		var current upgradeFormScan
		if _, err := scanUpgradeOriginals(step, units, config, proof, initial, &current); err != nil ||
			!reflect.DeepEqual(current, originals) {
			return ErrRecoveryRequired
		}
		got, err := inspect.files(step, data, in.roots.opt, in.catalog, e)
		if err != nil || got.destination != first.destination || !maps.Equal(got.archives, first.archives) ||
			!maps.Equal(got.journal.install, base.install) {
			return ErrRecoveryRequired
		}
		for path, stamp := range base.stamps {
			if got.journal.stamps[path] != stamp {
				return ErrRecoveryRequired
			}
		}
		if emptyStage.Ino != 0 && got.journal.stamps[filepath.Join(s.dataDir, terminalStageName)] != emptyStage {
			return ErrRecoveryRequired
		}
		if !permit.matches(c.ctx, v, ticket) || p.guard(data) != nil || !c.held() {
			return ErrRecoveryRequired
		}
		return timer.check(step, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires)
	}
	prepare := func(step context.Context) error {
		if checkFiles(step) != nil || requireNoUpgradeJournal(data) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root {
		return zero, ErrRecoveryRequired
	}
	staging, parent, err := prepareUpgradeRoots(ctx, data, prepare, (*os.File).Sync)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(staging)
	defer closeFile(parent)
	roots, err := lockUpgradeServiceRoots(data, units, config, TeardownUnitDir, configRoot)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(roots.units.held)
	defer closeFile(roots.config.held)
	if prepare(ctx) != nil || !roots.intact() {
		return zero, ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || len(before.attempts) != 0 || !before.readyForFreeze(e, plan.Binding) {
		return zero, ErrRecoveryRequired
	}
	emptyStage = before.stamps[staging.Name()]
	if stamp, ok := ownerDirectoryStamp(staging); !ok || stamp != emptyStage {
		return zero, ErrRecoveryRequired
	}
	archive, ok := ownerDirectoryStamp(parent)
	if !ok {
		return zero, ErrRecoveryRequired
	}
	check := func(step context.Context) error {
		if !roots.intact() || checkFiles(step) != nil || !roots.intact() {
			return ErrRecoveryRequired
		}
		current, valid := ownerDirectoryStamp(parent)
		if !valid || current != archive {
			return ErrRecoveryRequired
		}
		return nil
	}
	p.view.Store(&ins01WriterView{roots.stamp, before, ins01BeforeJournal})
	publishing := func(step context.Context) error {
		if p.advance(data, next.Plan, "") != nil {
			return ErrRecoveryRequired
		}
		return check(step)
	}
	// The production publisher compares its exact evolving prefix across
	// each create and sync. Never accept an existing journal on this path.
	planned, err := publishUpgradePlan(ctx, data, before, next.Plan, func(created bool) bool {
		return created && roots.afterPublish(true)
	}, publishing, (*os.File).Sync)
	name := "0001-" + s.reviewed
	if err != nil || p.view.Load().phase != ins01PlanOnly || len(planned.attempts) != 1 || planned.attempts[0] != name ||
		len(planned.records[name]) != 1 || planned.records[name]["plan.json"] != next.Plan {
		return zero, ErrRecoveryRequired
	}
	stage, err := pinTerminalStage(data, staging)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	planIntact := func(step context.Context) error {
		if !stage.intact() {
			return ErrRecoveryRequired
		}
		current, err := scanUpgradeRecords(data)
		if err != nil || !reflect.DeepEqual(current, planned) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	planOnly := func(step context.Context) error {
		if check(step) != nil {
			return ErrRecoveryRequired
		}
		return planIntact(step)
	}
	if planOnly(ctx) != nil || unix.Mkdirat(int(parent.Fd()), s.reviewed, 0700) != nil {
		return zero, ErrRecoveryRequired
	}
	// Only the new backup directory can change its parent's metadata.
	current, ok := ownerDirectoryStamp(parent)
	if !ok || current.Dev != archive.Dev || current.Ino != archive.Ino {
		return zero, ErrRecoveryRequired
	}
	archive = current
	names, err := journalNames(parent, 1)
	if err != nil || len(names) != 1 || names[0] != s.reviewed || planOnly(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	entries := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	backups, err := entries.open(parent, s.reviewed, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(backups)
	files := upgradeFormFiles{backups: backups, units: units, config: config}
	forms, err := publishUpgradeBackups(ctx, files, proof, initial, planOnly, (*os.File).Sync)
	if err != nil || parent.Sync() != nil || planOnly(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	stable := func(step context.Context) error {
		if check(step) != nil || !stage.intact() {
			return ErrRecoveryRequired
		}
		saved, liveForms, err := files.confirm(step, forms)
		if err != nil || !maps.Equal(saved, originals.files[1]) || !maps.Equal(liveForms, saved) ||
			!maps.Equal(forms.stamps[1], originals.stamps[1]) || !roots.intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Do not invent an observation time for the plan. The peer chooses
	// and archives exactly one instant while these files remain locked.
	if stable(ctx) != nil || planIntact(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	requested := timer.sample()
	if requested.IsZero() || timer.check(ctx, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires) != nil {
		return zero, ErrRecoveryRequired
	}
	receipt, err := peer.reserve(ctx)
	at := receipt.At
	if err != nil || !checkINS01WriterReceipt(s, proof, receipt, requested, timer.sample()) ||
		at.Before(pins.lastObservationFloor) || stable(ctx) != nil || planIntact(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	proof.IntentTime = at
	input := upgradeCompletionInput{pins: pins, initial: initial, backups: backups, prior: []time.Time{at}}
	prefix, err := liveAdmissionPrefix(data, before, proof, plan, 0)
	if err != nil || !reflect.DeepEqual(prefix, planned) || !input.validObservations(proof) {
		return zero, ErrRecoveryRequired
	}
	attempt, raw, err := nextStartRecord(data, planned, proof, plan, 0)
	if err != nil || attempt != name || len(raw) == 0 {
		return zero, ErrRecoveryRequired
	}
	recording := func(step context.Context) error {
		if p.advance(data, next.Plan, string(raw)) != nil {
			return ErrRecoveryRequired
		}
		return stable(step)
	}
	// recordUpgradeIntent checks the authenticated plan before the write
	// and its own expected linked prefix after both syncs. Stop there.
	advanced, err := recordUpgradeIntent(ctx, stage, planned, proof, plan, recording, (*os.File).Sync)
	if err != nil || p.view.Load().phase != ins01IntentOnly || stable(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	final, err := liveAdmissionPrefix(data, before, proof, plan, 1)
	if err != nil || !reflect.DeepEqual(final, advanced) || len(final.records[name]) != 2 ||
		final.records[name]["intent.json"] != string(raw) || !roots.intact() || !stage.intact() ||
		timer.check(ctx, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires) != nil {
		return zero, ErrRecoveryRequired
	}
	sealed := &ins01WriterResult{first, archive, forms, s.reviewed}
	if peer.stage != nil {
		// The separate owner decision and signed input must be verified
		// inside this claim while all original locks remain held.
		boundary := ins01StageBoundary{
			claim: c, source: source, stage: stage, proof: proof, plan: plan, before: before, intent: advanced,
			files: sealed, signature: signature, timer: &timer,
			roots: roots, backups: backups,
			originals: func(step context.Context) bool {
				if step != ctx || !roots.intact() || !stage.intact() || peer.check(step) != nil {
					return false
				}
				saved, active, err := files.confirm(step, forms)
				return err == nil && maps.Equal(saved, originals.files[1]) && maps.Equal(active, saved) &&
					maps.Equal(forms.stamps[1], originals.stamps[1]) && roots.intact() && stage.intact() && !upgradeReviewExpired(step)
			},
		}
		if peer.stage(ctx, boundary) != nil || peer.check(ctx) != nil || !c.held() || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		p.result.Store(sealed)
	} else {
		p.result.Store(sealed)
		if p.guard(data) != nil || !c.held() || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
	}
	return at, nil
}
