//go:build linux

package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// The isolated test supervisor retains the original installation scan,
// signer-independent custody channels and observer. No request can choose
// a path, supply historical bytes, select an operation or propose a time.
type testJournalKey struct{}
type testJournalCustody struct {
	writer, reader      upgradeIntentArchive
	publisher, recovery *testPinProcess
	permit              writerJournalPins
	observer            *stageObserver
	original            upgradeFormScan
	binding             string
	used                atomic.Bool
	inspected           atomic.Bool
	interrupt           context.CancelFunc // Optional fixture cancellation at the custody boundary.
}

func prepareTestJournal(ctx context.Context, t *testing.T, r writerIntentReservation, v writerIntentTransport) (context.Context, *os.File, writerJournalChannels) {
	t.Helper()
	l, s, in := r.life, v.scope, v.review.input
	binding := v.binding(ctx)
	if l == nil || !writerJournalSandbox(s) || !r.holds(l.forward, v) || l.intact(ctx) != nil || !v.intact(ctx, binding) {
		t.Fatal("unverified journal supervisor")
	}
	local, remote := rootFixture(t), rootFixture(t)
	publisher, send := startTestPin(t, ctx, s.node, s.reviewed, remote, testPublishCommand)
	recovery, read := startTestPin(t, ctx, s.node, s.reviewed, remote, testReadCommand)
	dir := openIntentFixtureDir(t, local)
	stamp, ok := ownerDirectoryStamp(dir)
	if !ok {
		t.Fatal("missing fresh custody directories")
	}
	claim := s.ownerRecord(s.intent.approval.trust, v.pin.dir, v.pin.file, v.pin.empty)
	occupied, ok := readOwnerAttempt(l.lease.root, string(claim))
	if !ok || len(claim) == 0 {
		t.Fatal("original claim changed")
	}
	channels, pins, ok := (writerJournalChannels{send, read}).prepare(in.enrolled, occupied, stamp)
	if !ok || !pins.matchesPendingFiles(r, v, dir, channels) {
		t.Fatal("custody endpoints do not match the lease")
	}
	writer := upgradeIntentArchive{dir: dir, pin: IntentPinClient{Node: s.node, Plan: s.reviewed, Open: channels.publisher.OpenCustody}}
	reader := upgradeIntentArchive{dir: openIntentFixtureDir(t, local), pin: IntentPinClient{Node: s.node, Plan: s.reviewed, Open: channels.recovery.OpenCustody}}
	if !writer.provisioned(s, l.lease.root) || !reader.provisioned(s, l.lease.root) {
		t.Fatal("invalid independent custody archives")
	}
	j := &testJournalCustody{writer: writer, reader: reader, publisher: publisher, recovery: recovery, permit: pins, binding: binding}
	guard := func(step context.Context, stopped bool) error {
		if stopped || !v.intact(step, binding) {
			return ErrRecoveryRequired
		}
		return nil
	}
	var err error
	j.observer, err = newInstalledStageObserver(in.state, s.reviewed, v.review.proposal.Observation, guard, in.roots, in.catalog.Initial)
	journalOK(t, err)
	e := j.observer.evidence
	if e.Installed.Forwarding != nil || !j.observer.acceptsProposal(v.review.proposal.Plan, s.node, time.Now().UTC()) {
		t.Fatal("unexpected installed proposal")
	}
	_, err = scanUpgradeOriginals(ctx, in.roots.units, in.roots.config, upgradeHistoricalProof{upgradePlanEvidence: e}, in.catalog.Initial, &j.original)
	journalOK(t, err)
	return context.WithValue(ctx, testJournalKey{}, j), dir, channels
}

func (j *testJournalCustody) unchanged(ctx context.Context, v writerIntentTransport, p writerJournalPermit) bool {
	if j == nil || j.permit != p.pins || !writerJournalSandbox(v.scope) ||
		len(p.ticket(ctx, v)) == 0 || !v.intact(ctx, j.binding) {
		return false
	}
	in := v.review.input
	var observed upgradeFormScan
	_, err := scanUpgradeOriginals(ctx, in.roots.units, in.roots.config, upgradeHistoricalProof{upgradePlanEvidence: j.observer.evidence}, in.catalog.Initial, &observed)
	return err == nil && reflect.DeepEqual(observed, j.original) && v.intact(ctx, j.binding)
}

// Read custody through the separately opened archive and a read-only TLS
// peer. The record's original admission and its owner's occupied inode are
// independent of the test-only journal permission.
func (j *testJournalCustody) retained(ctx context.Context, v writerIntentTransport, at time.Time, historical string) bool {
	s := v.scope
	a := j.reader
	a.owner = j.permit.slot(v)
	ticket := s.admissionTicket(s.intent.approval.trust)
	if a.owner == "" || len(ticket) == 0 || at.IsZero() || at.Location() != time.UTC || historical == "" {
		return false
	}
	got, err := a.load(ctx)
	return err == nil && got == (reservedUpgradeIntent{1, s.node, s.reviewed, hash(ticket), s.observation, hash([]byte(historical)), at})
}

func reserveTestJournal(ctx context.Context, r writerIntentReservation, v writerIntentTransport, permit writerJournalPermit, check func() error) (time.Time, error) {
	var zero time.Time
	j, _ := ctx.Value(testJournalKey{}).(*testJournalCustody)
	l, s := r.life, v.scope
	if j == nil || l == nil || check == nil || !j.used.CompareAndSwap(false, true) {
		return zero, ErrRecoveryRequired
	}
	live := func() bool {
		if check() != nil || !r.holds(l.forward, v) || l.intact(ctx) != nil {
			return false
		}
		l.mu.Lock()
		running := l.started && l.running
		l.mu.Unlock()
		return running && j.unchanged(ctx, v, permit) && l.intact(ctx) == nil && check() == nil
	}
	if !live() || !j.writer.provisioned(s, l.lease.root) {
		return zero, ErrRecoveryRequired
	}
	for _, f := range []*os.File{j.writer.dir, j.reader.dir} {
		if got, ok := ownerDirectoryStamp(f); !ok || got != j.permit.archive {
			return zero, ErrRecoveryRequired
		}
	}
	// No time comes from the child. First compare the exact plan, the
	// original installed identity and independent backup copies on disk.
	o := j.observer
	first, err := scanUpgradeRecords(o.state.data)
	if err != nil || len(first.attempts) != 1 || first.records[first.attempts[0]]["plan.json"] != v.review.proposal.Plan ||
		len(first.records[first.attempts[0]]) != 1 || !o.acceptsProposal(v.review.proposal.Plan, s.node, time.Now().UTC()) {
		return zero, ErrRecoveryRequired
	}
	files, err := o.roots.openForms(o.state.data, s.reviewed, false)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	scan, err := files.scan(ctx)
	if files.backups.Close() != nil || err != nil || !reflect.DeepEqual(scan.files[0], j.original.files[1]) ||
		!reflect.DeepEqual(scan.files[1], j.original.files[1]) || !reflect.DeepEqual(scan.stamps[1], j.original.stamps[1]) || !live() {
		return zero, ErrRecoveryRequired
	}
	ticket := s.admissionTicket(s.intent.approval.trust)
	if len(ticket) == 0 {
		return zero, ErrRecoveryRequired
	}
	step := context.WithValue(ctx, stagePeerKey{}, func() bool { return check() == nil })
	retain := func(step context.Context, at time.Time, historical string) error {
		if j.interrupt != nil {
			j.interrupt()
		}
		if !live() || at.Before(v.review.pins.lastObservationFloor) || !at.Before(s.forward) ||
			!testPinSend(j.recovery.control, []byte{'s'}) ||
			j.reader.pin.Publish(step, hash([]byte("forbidden recovery publish"))) != ErrRecoveryRequired ||
			testPinSignal(j.recovery.control) != 'd' || !live() ||
			!testPinSend(j.publisher.control, []byte{'s'}) ||
			l.retainOwnedIntent(step, j.writer, hash(ticket), at, historical) != nil ||
			!j.publisher.wait() || !live() || !j.retained(step, v, at, historical) || !live() {
			return ErrRecoveryRequired
		}
		return nil
	}
	at, err := o.sampleRetained(step, "plan", zero, retain)
	if err != nil || at != o.last || !reflect.DeepEqual(first, o.journal) || !live() {
		return zero, ErrRecoveryRequired
	}
	return at, nil
}

// The writer has exited. Verify exactly one new linked record, no target
// and no service changes. After closing the original lease, require a
// second owner-then-DATA review using the original signed history.
func inspectTestJournal(ctx context.Context, r writerIntentReservation, v writerIntentTransport, permit writerJournalPermit, issued time.Time) error {
	j, _ := ctx.Value(testJournalKey{}).(*testJournalCustody)
	l, s, in := r.life, v.scope, v.review.input
	if j == nil || l == nil || !j.used.Load() || !j.inspected.CompareAndSwap(false, true) || !r.holds(l.forward, v) || l.intact(ctx) != nil {
		return ErrRecoveryRequired
	}
	l.mu.Lock()
	reaped := l.started && !l.running
	l.mu.Unlock()
	o := j.observer
	if !reaped || issued.IsZero() || o.journal == nil || len(o.times) != 0 || o.last != issued ||
		!j.unchanged(ctx, v, permit) || !j.retained(ctx, v, issued, o.historical) {
		return ErrRecoveryRequired
	}
	stamp, err := o.sample(ctx, "intent")
	if err != nil || stamp != issued || len(o.times) != 1 || o.times[0] != issued || len(o.journal.attempts) != 1 || o.complete ||
		len(o.journal.records[o.journal.attempts[0]]) != 2 || !j.unchanged(ctx, v, permit) || l.intact(ctx) != nil {
		return ErrRecoveryRequired
	}
	root := l.lease.root
	// A busy or lost slot cannot be used for a second launch. The journal
	// permission does not replace the original admission for this review.
	occupied := occupiedUpgradeReview{root: root, pin: v.pin, scope: s, trust: s.intent.approval.trust, lost: v.lost, check: in.protected}
	if r.Close() != nil || !v.pin.occupied.Load() || !j.unchanged(ctx, v, permit) {
		return ErrRecoveryRequired
	}
	d, present, err := occupied.review(ctx, in.roots.opt, in.witness, in.catalog, in.prior, in.rows, v.review.proposal.Observation, j.reader)
	if err != nil || d != upgradeInspectStaging || present || !j.retained(ctx, v, issued, o.historical) || !j.recovery.wait() ||
		!j.unchanged(ctx, v, permit) || !o.observeFiles(ctx, "intent", o.journal) {
		return ErrRecoveryRequired
	}
	current, err := scanUpgradeRecords(in.state.data)
	if err != nil || !reflect.DeepEqual(current, o.journal) {
		return ErrRecoveryRequired
	}
	raw := s.ownerRecord(occupied.trust, v.pin.dir, v.pin.file, v.pin.empty)
	got, ok := readOwnerAttempt(root, string(raw))
	if !ok || got != permit.pins.occupied || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if _, err := pinUpgradeOwner(root); err != ErrRecoveryRequired || !j.unchanged(ctx, v, permit) {
		return ErrRecoveryRequired
	}
	return nil
}
