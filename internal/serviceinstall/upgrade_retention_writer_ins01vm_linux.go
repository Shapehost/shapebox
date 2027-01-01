//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"reflect"
	"time"
)

// INS01WriterEnabled requires the disposable VM, cycle and writer builds.
// The caller must separately approve this particular installation.
const INS01WriterEnabled = true

// The only implementation requires the additional ins01stage build tag.
// An intent-only claim neither constructs a stage nor invokes these methods.
type ins01WriterStage interface {
	input(context.Context, ins01VMFirst, upgradeReleaseArchive) error
	bind(context.Context) context.Context
	close(bool) error
	guard(*os.File) error
	copy(context.Context, ins01StageBoundary, ed25519.PrivateKey, upgradeStageClock) string
	confirmed(context.Context, *writerJournalClaim) bool
	sourceAfter(context.Context, *os.File, *os.File, writerIntentFiles) bool
	compare(context.Context) bool
	readback(context.Context, occupiedUpgradeReview, writerIntentRequest, upgradeIntentArchive) error
	final(*os.File) error
}

// All these descriptors and snapshots belong to the still-running writer.
// It closes them as soon as the single synchronous staging call returns.
type ins01StageBoundary struct {
	claim          *writerJournalClaim
	source         writerJournalSource
	stage          *terminalStage
	proof          upgradeHistoricalProof
	plan           upgradeJournalPlan
	before, intent *upgradeJournalSnapshot
	files          *ins01WriterResult
	signature      []byte
	timer          *upgradeReviewClock
	roots          *upgradeServiceRoots
	backups        *os.File
	originals      func(context.Context) bool
}

func (w *ins01InstalledWriter) staged() bool { return w.target != nil }

func (w *ins01InstalledWriter) input(ctx context.Context, first ins01VMFirst, a upgradeReleaseArchive, requested bool) error {
	if w.staged() != requested || w.pin == nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if w.staged() {
		ins01StopPoint(ctx, "target_input")
		return w.target.input(ctx, first, a)
	}
	return nil
}

func (w *ins01InstalledWriter) sourceAfter(ctx context.Context, data, opt *os.File, before writerIntentFiles) bool {
	return w.staged() && w.target.sourceAfter(ctx, data, opt, before)
}

func (w *ins01InstalledWriter) guard(data *os.File) error {
	if w.staged() {
		return w.target.guard(data)
	}
	return w.ins01WriterPrefix.guard(data)
}

// Keep the supervisor's descriptors open until the independent read of
// the occupied slot completes. Service control requires its own stop binding.
type ins01InstalledWriter struct {
	ins01WriterPrefix
	target             ins01WriterStage
	monitor            ins01WriterMonitor
	pin                *ins01Pin
	writer, reader     upgradeIntentArchive
	original, retained upgradeJournalStamp
	roots              observationRoots
	observer           *stageObserver
	record             reservedUpgradeIntent
	slot               string
	confirmed          bool
}

func newINS01Retention() ins01Retention { return new(ins01InstalledWriter) }

func (w *ins01InstalledWriter) open(ctx context.Context, node, plan string) (channels writerJournalChannels, dir *os.File, stamp upgradeJournalStamp, err error) {
	const path = "/root/ins01vm/intent-review"
	if w.pin != nil || reviewedINS01Retention(ctx) != w || rootPath(path, true) != nil {
		return channels, nil, stamp, ErrRecoveryRequired
	}
	defer func() {
		if err != nil {
			w.close(false)
		}
	}()
	for _, a := range []*upgradeIntentArchive{&w.writer, &w.reader} {
		a.dir, err = os.Open(path)
		if err != nil {
			return channels, nil, stamp, ErrRecoveryRequired
		}
		got, ok := ownerDirectoryStamp(a.dir)
		names, end := a.dir.Readdirnames(1)
		if !ok || len(names) != 0 || end != io.EOF || a == &w.reader && got != w.original {
			return channels, nil, stamp, ErrRecoveryRequired
		}
		w.original = got
	}
	w.pin, err = openINS01Pin(ctx, node, plan)
	if err != nil {
		return channels, nil, stamp, ErrRecoveryRequired
	}
	channels = w.pin.channels
	w.writer.pin = IntentPinClient{Node: node, Plan: plan, Open: channels.publisher.OpenCustody}
	w.reader.pin = IntentPinClient{Node: node, Plan: plan, Open: channels.recovery.OpenCustody}
	return channels, w.writer.dir, w.original, nil
}

func (w *ins01InstalledWriter) archive(stamp upgradeJournalStamp) bool {
	for _, dir := range []*os.File{w.writer.dir, w.reader.dir} {
		if s, ok := ownerDirectoryStamp(dir); !ok || s != stamp {
			return false
		}
	}
	return true
}

func (w *ins01InstalledWriter) close(success bool) error {
	var err error
	if success && (!w.confirmed || !w.archive(w.retained)) {
		err = ErrRecoveryRequired
	}
	if w.staged() && w.target.close(success && err == nil) != nil {
		err = ErrRecoveryRequired
	}
	if w.pin != nil && w.pin.close(success && err == nil) != nil {
		err = ErrRecoveryRequired
	}
	for _, f := range []*os.File{w.reader.dir, w.writer.dir, w.roots.units, w.roots.config} {
		if f != nil && f.Close() != nil {
			err = ErrRecoveryRequired
		}
	}
	return err
}

func (w *ins01InstalledWriter) prepare(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, ins01WriterPrefixKey{}, &w.ins01WriterPrefix)
	if w.staged() {
		return w.target.bind(ctx)
	}
	return ctx
}

func (w *ins01InstalledWriter) final(data *os.File) error {
	if !w.confirmed || w.failed.Load() || w.result.Load() == nil {
		return ErrRecoveryRequired
	}
	if w.staged() {
		return w.target.final(data)
	}
	return w.guard(data)
}

// The shorter receipt window governs all peer reads. Only the exact claim
// context can re-enter the transport. Keep the two lifetimes distinct.
func (w *ins01InstalledWriter) publish(window context.Context, c *writerJournalClaim, source writerJournalSource, key ed25519.PrivateKey) string {
	ins01StopPoint(window, "intent")
	message := ins01WriterMessage(c)
	if len(message) == 0 || len(key) != ed25519.PrivateKeySize || !w.archive(w.original) || w.observer != nil || reviewedINS01Retention(window) != w {
		return "writer-permission"
	}
	v, l := c.transport, c.reservation.life
	s, in := v.scope, v.review.input
	if w.original != c.permit.pins.archive || !w.writer.provisioned(s, l.lease.root) || !w.reader.provisioned(s, l.lease.root) || !c.intact() {
		return "writer-archive"
	}
	w.slot = c.slot
	var err error
	w.roots.opt = in.roots.opt
	w.roots.config, err = os.Open(configRoot)
	if err != nil {
		return "writer-config"
	}
	w.roots.units, err = os.Open(TeardownUnitDir)
	if err != nil {
		return "writer-units"
	}
	// Keep the worker, file identities and independent ownership under
	// observation while the same process performs the approved writes.
	check := func(step context.Context) error {
		if upgradeReviewExpired(step) || upgradeReviewExpired(window) || !c.held() || l.intact(step) != nil ||
			w.monitor.worker == nil || !w.monitor.worker() ||
			!w.roots.intact() || w.guard(in.state.data) != nil || !source.fleet.Intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	transition := reviewedINS01Stop(window)
	guard := func(step context.Context, stopped bool) error {
		if stopped != (transition != nil && transition.adopted()) ||
			check(step) != nil || v.review.input.protected(c.ctx) != nil || check(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	o, err := newInstalledStageObserver(in.state, s.reviewed, v.review.proposal.Observation, guard, w.roots, in.catalog.Initial)
	if err != nil || !o.acceptsProposal(v.review.proposal.Plan, s.node, time.Now().UTC()) {
		return "writer-observer"
	}
	w.observer = o
	var originals upgradeFormScan
	if _, err := scanUpgradeOriginals(window, w.roots.units, w.roots.config, upgradeHistoricalProof{upgradePlanEvidence: o.evidence}, in.catalog.Initial, &originals); err != nil {
		return "writer-originals"
	}
	peer := func(step context.Context) context.Context {
		return context.WithValue(step, stagePeerKey{}, func() bool { return check(step) == nil })
	}
	reason := "writer-prefix"
	reserve := func(step context.Context) (reservedUpgradeIntent, error) {
		reason = "writer-custody"
		return w.reserve(peer(step), c, originals)
	}
	// Authorize these bytes only. No child is spawned by this mode.
	sig := ed25519.Sign(key, message)
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	if ed25519.Verify(v.key[:], message, bad) || ed25519.Verify(v.key[:], message, c.permit.signature[:]) {
		return "writer-decision"
	}
	owner := ins01WriterPeer{check: check, reserve: reserve, monitor: w.monitor}
	if w.staged() {
		owner.stage = func(step context.Context, b ins01StageBoundary) error {
			ins01StopPoint(step, "stage")
			why := w.target.copy(step, b, key, func(inner context.Context, name string) (time.Time, error) {
				if inner != step || check(inner) != nil {
					return time.Time{}, ErrRecoveryRequired
				}
				return o.sample(peer(inner), name)
			})
			if why != "" {
				reason = why
				return ErrRecoveryRequired
			}
			reason = "stage-readback"
			return nil
		}
	}
	at, err := w.write(window, c, source, sig, owner)
	if w.staged() {
		held := func() bool {
			if transition != nil {
				return transition.heldAfterStop(window, c)
			}
			return c.intact()
		}
		if err != nil || at.IsZero() || w.record.At != at || !held() || !w.target.confirmed(window, c) {
			return reason
		}
		return ""
	}
	if err != nil || at.IsZero() || w.record.At != at || at != o.last || o.journal == nil || len(o.times) != 0 || !c.intact() {
		return reason
	}
	stamp, err := o.sample(peer(window), "intent")
	if err != nil || stamp != at || len(o.times) != 1 || o.times[0] != at || len(o.journal.attempts) != 1 || len(o.journal.records[o.journal.attempts[0]]) != 2 || o.complete || !w.archive(w.retained) || !c.intact() {
		return "writer-confirm"
	}
	return ""
}

func (w *ins01InstalledWriter) reserve(ctx context.Context, c *writerJournalClaim, originals upgradeFormScan) (reservedUpgradeIntent, error) {
	var zero reservedUpgradeIntent
	l, v, o := c.reservation.life, c.transport, w.observer
	s := v.scope
	ticket := s.admissionTicket(s.intent.approval.trust)
	if len(ticket) == 0 || w.record != zero || !w.archive(w.original) || !c.intact() {
		return zero, ErrRecoveryRequired
	}
	first, err := scanUpgradeRecords(o.state.data)
	if err != nil || len(first.attempts) != 1 || len(first.records[first.attempts[0]]) != 1 ||
		first.records[first.attempts[0]]["plan.json"] != v.review.proposal.Plan || !o.acceptsProposal(v.review.proposal.Plan, s.node, time.Now().UTC()) {
		return zero, ErrRecoveryRequired
	}
	files, err := w.roots.openForms(o.state.data, s.reviewed, false)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	forms, err := files.scan(ctx)
	if files.backups.Close() != nil || err != nil || !reflect.DeepEqual(forms.files[0], originals.files[1]) ||
		!reflect.DeepEqual(forms.files[1], originals.files[1]) || !reflect.DeepEqual(forms.stamps[1], originals.stamps[1]) || !c.intact() {
		return zero, ErrRecoveryRequired
	}
	retain := func(step context.Context, at time.Time, historical string) error {
		if !c.intact() || at.Before(v.review.pins.lastObservationFloor) || !at.Before(s.forward) ||
			w.reader.pin.Publish(step, hash([]byte("forbidden recovery publish"))) != ErrRecoveryRequired ||
			!w.archive(w.original) || !c.intact() || l.retainOwnedIntent(step, w.writer, hash(ticket), at, historical) != nil || !c.intact() {
			return ErrRecoveryRequired
		}
		stamp, ok := ownerDirectoryStamp(w.writer.dir)
		if !ok || stamp.Dev != w.original.Dev || stamp.Ino != w.original.Ino || stamp == w.original || !w.archive(stamp) {
			return ErrRecoveryRequired
		}
		w.retained = stamp
		a := w.reader
		a.owner = w.slot
		got, err := a.load(step)
		if err != nil || got != (reservedUpgradeIntent{1, s.node, s.reviewed, hash(ticket), s.observation, hash([]byte(historical)), at}) ||
			!w.archive(stamp) || !c.intact() {
			return ErrRecoveryRequired
		}
		w.record = got
		return nil
	}
	at, err := o.sampleRetained(ctx, "plan", time.Time{}, retain)
	if err != nil || at.IsZero() || at != o.last || at != w.record.At || !reflect.DeepEqual(first, o.journal) || !c.intact() {
		return zero, ErrRecoveryRequired
	}
	return w.record, nil
}

// The forward context has ended. Reacquire owner then DATA under the
// original observation window, keeping the worker, PID and service pins.
// Each explicit mode has a distinct terminal journal and target check.
func (w *ins01InstalledWriter) inspect(ctx context.Context, r writerIntentInspection, q writerIntentRequest, s upgradeLaunchScope) error {
	ins01StopPoint(ctx, "inspect")
	o := w.observer
	if o == nil || o.journal == nil || w.confirmed || w.record.At.IsZero() || w.slot == "" || w.result.Load() == nil || r.input.protected == nil || r.check == nil || w.roots.opt != q.opt || r.approved != s.intent.approval {
		return ErrRecoveryRequired
	}
	currentFiles := func(step context.Context) bool {
		if w.staged() {
			return w.target.compare(step)
		}
		return o.observeFiles(step, "intent", o.journal)
	}
	check := func(step context.Context) error {
		if upgradeReviewExpired(ctx) || upgradeReviewExpired(step) || r.check(step) != nil || !w.roots.intact() ||
			!w.archive(w.retained) || w.guard(o.state.data) != nil || r.input.protected(step) != nil ||
			!currentFiles(step) || !w.archive(w.retained) || w.guard(o.state.data) != nil ||
			upgradeReviewExpired(ctx) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	occupied := occupiedUpgradeReview{root: r.root, pin: r.pin, scope: s, trust: r.approved.trust, lost: r.lost, check: check}
	if check(ctx) != nil {
		return ErrRecoveryRequired
	}
	if w.staged() {
		if w.target.readback(ctx, occupied, q, w.reader) != nil || check(ctx) != nil {
			return ErrRecoveryRequired
		}
	} else {
		d, present, err := occupied.review(ctx, q.opt, q.issuer, q.catalog, q.prior, q.rows, q.next.Observation, w.reader)
		if err != nil || d != upgradeInspectStaging || present || check(ctx) != nil {
			return ErrRecoveryRequired
		}
	}
	ins01StopPoint(ctx, "recheck")
	a := w.reader
	a.owner = w.slot
	got, err := a.load(ctx)
	if err != nil || got != w.record || check(ctx) != nil {
		return ErrRecoveryRequired
	}
	current, err := scanUpgradeRecords(o.state.data)
	if err != nil || !reflect.DeepEqual(current, o.journal) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	w.confirmed = true
	return nil
}
