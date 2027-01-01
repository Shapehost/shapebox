//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Both staged and admission_closed classify as inspect-admission. Require
// the signed first staged append and nothing later, including on readback.
func (d ins01StageCommitment) exactStaged(j *upgradeJournalSnapshot, reviewed, plan string) bool {
	dir := "0001-" + reviewed
	if j == nil || len(j.attempts) != 1 || j.attempts[0] != dir || len(j.records) != 1 ||
		len(plan) == 0 || len(plan) > maxJSON || hash([]byte(plan)) != reviewed {
		return false
	}
	records := j.records[dir]
	intent, staged := records["intent.json"], records["staged.json"]
	var p upgradeJournalPlan
	var first, second upgradeJournalStage
	if len(records) != 3 || records["plan.json"] != plan || !canonicalUpgradeRecord(plan, &p) || p.Version != 1 ||
		!canonicalUpgradeRecord(intent, &first) || !canonicalUpgradeRecord(staged, &second) ||
		hash([]byte(intent)) != d.intent || hash([]byte(staged)) != d.staged {
		return false
	}
	b := upgradeReplayBinding{FromReceiptSHA256: p.Binding.FromReceiptSHA256, PlanSHA256: reviewed, AuthorizationSHA256: p.Binding.AuthorizationSHA256}
	return first == (upgradeJournalStage{"intent", b, reviewed}) && second == (upgradeJournalStage{"staged", b, d.intent})
}

// Only the opt-in stop build supplies this check. A journal, the original
// staged signature or a stopped service alone can never choose a new mode.
type ins01ClosedReadback interface {
	held(context.Context, *ins01StagedTarget, *ins01StageMirror) bool
}

type ins01ReadbackPrefix struct {
	stage   string
	journal *upgradeJournalSnapshot
	closed  ins01ClosedReadback
}

// Choose from the original receipt, not from disk or an observed exit.
func (t *ins01StagedTarget) readbackPrefix(m *ins01StageMirror) ins01ReadbackPrefix {
	if t == nil || t.ctx == nil || m == nil {
		return ins01ReadbackPrefix{}
	}
	if reviewedINS01Stop(t.ctx) == nil {
		return ins01ReadbackPrefix{"staged", m.after.Load(), nil}
	}
	return ins01ReadbackPrefix{"admission_closed", m.closed.Load(), t.closedReadback}
}

func (p ins01ReadbackPrefix) held(ctx context.Context, t *ins01StagedTarget, m *ins01StageMirror) bool {
	if ctx == nil || t == nil || t.ctx == nil || m == nil || p.journal == nil || m.claim == nil ||
		upgradeReviewExpired(ctx) || upgradeReviewExpired(t.ctx) || t.gate.mirror.Load() != m ||
		t.gate.writer == nil || t.gate.writer.target != t || t.gate.writer.failed.Load() ||
		reviewedINS01Retention(ctx) != t.gate.writer || reviewedINS01Retention(t.ctx) != t.gate.writer ||
		t.ctx.Done() == nil || t.ctx.Done() != m.claim.transport.lost || p != t.readbackPrefix(m) {
		return false
	}
	stop := reviewedINS01Stop(t.ctx)
	if stop != reviewedINS01Stop(ctx) {
		return false
	}
	if stop == nil {
		return p.stage == "staged" && t.closedReadback == nil && m.closed.Load() == nil
	}
	return p.stage == "admission_closed" && p.closed != nil && stop.adopted() && p.closed.held(ctx, t, m)
}

// The observer's compact scan omits the two guard directories. Keep the
// full scan untouched and compare every remaining stamp and exact byte.
func (p ins01ReadbackPrefix) observed(data *os.File, m *ins01StageMirror, o *stageObserver) bool {
	if data == nil || m == nil || m.files == nil || p.journal == nil || o == nil || o.journal == nil ||
		o.reviewed != m.files.reviewed || o.failed.Load() || o.retired.Load() || o.complete ||
		len(o.times) < 2 || o.times[0] != m.decision.receipt.At || o.times[1].Before(o.times[0]) ||
		o.last.Before(o.times[1]) || o.last.After(time.Now()) {
		return false
	}
	records := o.journal.records["0001-"+o.reviewed]
	switch p.stage {
	case "staged":
		if p.closed != nil || m.closed.Load() != nil || p.journal != m.after.Load() || o.admissionClosed.Load() ||
			len(records) != 3 || len(o.times) != 2 || o.last != o.times[1] || o.previous != m.decision.staged {
			return false
		}
	case "admission_closed":
		if p.closed == nil || p.journal != m.closed.Load() || !o.admissionClosed.Load() || o.identity == (observerIdentity{}) ||
			len(records) != 4 || records["admission_closed.json"] == "" || len(o.times) != 3 ||
			o.last != o.times[2] || o.previous != hash([]byte(records["admission_closed.json"])) {
			return false
		}
	default:
		return false
	}
	compact := *p.journal
	compact.stamps = maps.Clone(compact.stamps)
	delete(compact.stamps, data.Name()+"/service-agent")
	delete(compact.stamps, data.Name()+"/"+terminalStageName)
	return reflect.DeepEqual(&compact, o.journal)
}

// Compare named originals, copies and both release identities without
// consuming another observation. Only the original observer may record
// "staged". The witnessed interruption review hashes both agents.
func (g *ins01StageGate) stagedFiles(ctx context.Context, data *os.File, m *ins01StageMirror, s upgradeLaunchScope, plan string, releases interruptedReleaseStamps) bool {
	// The separate stop domain still requires an intact three-record
	// staged view before dispatch. It cannot consume a closed readback.
	return g.observedFiles(ctx, data, m, s, plan, releases, ins01ReadbackPrefix{"staged", m.after.Load(), nil})
}

func (g *ins01StageGate) observedFiles(ctx context.Context, data *os.File, m *ins01StageMirror, s upgradeLaunchScope, plan string, releases interruptedReleaseStamps, p ins01ReadbackPrefix) bool {
	w, o := g.writer, g.writer.observer
	d, j := m.decision, m.after.Load()
	target, _ := w.target.(*ins01StagedTarget)
	if !p.observed(data, m, o) || o.reviewed != s.reviewed || o.roots == nil || *o.roots != w.roots || !w.roots.intact() ||
		!o.last.Before(s.forward) || hash([]byte(o.historical)) != d.receipt.Historical ||
		!d.exactStaged(j, s.reviewed, plan) || !releases.targetPresent || o.files.releases != releases ||
		releases.installed != m.files.original.destination.installed || g.guard(data) != nil {
		return false
	}
	// The full scan in guard also requires an empty terminal directory.
	// Verify that it is the one pinned before staging.
	path := data.Name() + "/" + terminalStageName
	stamp, pinned := m.base.journal.stamps[path]
	if !pinned || stamp.Ino == 0 || j.stamps[path] != stamp || p.journal.stamps[path] != stamp {
		return false
	}
	current, err := scanUpgradeRecords(data)
	if err != nil || !reflect.DeepEqual(current, o.journal) ||
		(p.stage == "staged" && !d.exactStaged(current, s.reviewed, plan)) ||
		(p.stage == "admission_closed" && !p.held(ctx, target, m)) {
		return false
	}
	got, err := w.roots.scanRelease(ctx, s.intent.approval.sourceAgent, s.reviewed, current, false)
	if err != nil || got != releases {
		return false
	}
	files, err := w.roots.openForms(data, s.reviewed, false)
	if err != nil {
		return false
	}
	originals, live, err := files.confirm(ctx, m.files.forms)
	if files.backups.Close() != nil || err != nil || !maps.Equal(originals, live) || len(originals) != 3 {
		return false
	}
	return w.roots.intact() && w.archive(w.retained) && g.guard(data) == nil && !upgradeReviewExpired(ctx)
}

// This diagnostic starts after the synchronous writer and its original
// reservation have both retired. Never reacquire through the old lifetime.
func (g *ins01StageGate) retiredClaim(c *writerJournalClaim, r occupiedUpgradeReview) bool {
	if c == nil || c.ctx == nil || c.ctx.Err() != context.Canceled || c.ctx.Value(ins01StageKey{}) != g ||
		c.ctx.Value(ins01WriterPrefixKey{}) != &g.writer.ins01WriterPrefix || c.slot != g.writer.slot ||
		c.transport.scope != r.scope || c.transport.pin != r.pin || c.transport.lost != r.lost ||
		c.transport.owner == nil || c.transport.key != r.scope.intent.key || c.reservation.life == nil {
		return false
	}
	l := c.reservation.life
	watch, _ := c.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch)
	if watch == nil || watch.bound != c.ctx || watch.forward != l.forward || watch.receipt == nil ||
		watch.receipt.Done() != r.lost || upgradeReviewExpired(watch.receipt) {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.lease
	if !l.started || l.running || !l.waitedAt.IsZero() || l.scope != r.scope || l.lost != r.lost ||
		l.ctx == nil || l.ctx.Err() != context.Canceled || l.forward == nil || l.forward.Err() != context.Canceled || p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.self == p && p.root == r.root && p.active == nil && p.held == nil && !p.failed &&
		p.occupied == r.pin.occupied && p.occupied != nil && p.occupied.Load() && p.attempt.commitment() == c.slot
}

// Independent same-boot diagnosis for the separately signed VM stage.
// No production readback, admission, completion, rollback or slot clearing.
func (g *ins01StageGate) reviewStaged(ctx context.Context, r occupiedUpgradeReview, q writerIntentRequest, a upgradeIntentArchive, proof upgradeHistoricalProof, signature []byte, releases interruptedReleaseStamps) (err error) {
	if g == nil || g.writer == nil || !g.reviewed.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	reader := g.reader.Swap(nil)
	w, m, s := g.writer, g.mirror.Load(), r.scope
	target, _ := w.target.(*ins01StagedTarget)
	prefix := target.readbackPrefix(m)
	defer func() {
		if err != nil {
			w.failed.Store(true)
		}
	}()
	if ctx == nil || upgradeReviewExpired(ctx) || !g.used.Load() || !w.used.Load() || w.failed.Load() || w.confirmed ||
		reader == nil || reader.owner != s.intent.key || reader.stage != prefix.stage || reader.fetch == nil ||
		!prefix.held(ctx, target, m) ||
		m == nil || m.base == nil || m.base.phase != ins01IntentOnly || m.base.journal == nil ||
		m.files == nil || m.files.reviewed != s.reviewed || w.result.Load() != m.files || w.view.Load() != m.base ||
		w.pin == nil || w.pin.closed.Load() || a.dir != w.reader.dir || !a.valid() ||
		r.check == nil || r.lost == nil || r.root == nil || r.pin.empty.Size != 0 || !g.retiredClaim(m.claim, r) ||
		s.intent == (writerIntentPermit{}) || !s.until.Equal(s.forward.Add(upgradeCleanupGrace)) ||
		q.path != s.dataDir || q.opt == nil || q.opt != w.roots.opt || q.forward != s.forward ||
		len(q.next.Observation) > 128<<10 || hash([]byte(q.next.Observation)) != s.observation ||
		q.next.history != nil || len(q.next.Review) > maxUpgradeReview ||
		hash([]byte(q.next.Review)) != s.intent.approval.sealed ||
		len(q.issuer.Key) != ed25519.PublicKeySize || !q.catalog.boundedPins() || q.catalog.NodeID != s.node ||
		len(q.rows) != 1 || q.prior != s.intent.approval.prior || len(signature) != ed25519.SignatureSize {
		return ErrRecoveryRequired
	}
	v, d, after := m.claim.transport, m.decision, m.after.Load()
	end, ok := supervisorDeadline(ctx, s.reviewed, s.boot)
	if !ok || time.Until(end) > 25*time.Second || !d.exactStaged(after, s.reviewed, q.next.Plan) ||
		!d.verifies(s, proof, signature) || !v.review.input.matchesInstaller(q.issuer, q.catalog, q.prior, q.rows) ||
		!reflect.DeepEqual(q.catalog.Releases, v.review.input.catalog.Releases) ||
		!v.expected.matches(v.owner, r.lost, time.Now().UTC(), s.intent.approval, v.review) {
		return ErrRecoveryRequired
	}
	scope, e := deriveInstalledScope(s.reviewed, q.next.Plan, q.next.Observation, q.forward, s.intent)
	raw := s.ownerRecord(r.trust, r.pin.dir, r.pin.file, r.pin.empty)
	ticket := s.admissionTicket(r.trust)
	if e != nil || scope != s || len(raw) == 0 || len(ticket) == 0 || hash(ticket) != d.receipt.Admission {
		return ErrRecoveryRequired
	}

	// Freeze borrowed public material before the first owner callback.
	q.issuer.Key, q.catalog, q.rows = slices.Clone(q.issuer.Key), q.catalog.clonePins(), slices.Clone(q.rows)
	signature = slices.Clone(signature)
	// Never reuse the retired forward guard or its closed descriptors.
	// Keep the provisioned CA and enrollment and the fresh receipt guard.
	in := v.review.input.cloneTrust()
	in.witness, in.catalog, in.rows = q.issuer, q.catalog, q.rows
	in.roots, in.protected = w.roots, r.check
	ctx, cancel := context.WithDeadline(ctx, s.forward)
	stop := context.AfterFunc(v.owner, cancel)
	done := make(chan struct{})
	defer func() {
		stop()
		cancel()
		<-done
	}()
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-r.lost:
			cancel()
		}
	}()
	live := func() bool {
		select {
		case <-r.lost:
			return false
		default:
			return !upgradeReviewExpired(ctx) && !upgradeReviewExpired(v.owner) && r.pin.occupied.Load() &&
				!w.failed.Load() && !w.confirmed && g.mirror.Load() == m && m.decision == d &&
				m.after.Load() == after && w.result.Load() == m.files && w.view.Load() == m.base &&
				prefix.held(ctx, target, m)
		}
	}
	if !live() || r.check(ctx) != nil || !live() || !a.separate(s, r.root) || rootPath(s.dataDir, true) != nil {
		return ErrRecoveryRequired
	}
	fd, e := lockUpgradeServiceOwner(r.root, r.pin)
	if e != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if unix.Close(fd) != nil || !live() {
			err = ErrRecoveryRequired
		}
	}()
	var fs unix.Statfs_t
	if !live() || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC || uint32(fs.Type) == unix.RAMFS_MAGIC {
		return ErrRecoveryRequired
	}
	stamp, matches := readOwnerAttempt(r.root, string(raw))
	slot := ownerAttempt{stamp: stamp, raw: string(raw)}
	a.owner = slot.commitment()
	if !matches || stamp.Dev != r.pin.empty.Dev || stamp.Ino != r.pin.empty.Ino ||
		a.owner == "" || a.owner != w.slot || a.owner != m.claim.permit.pins.slot(v) {
		return ErrRecoveryRequired
	}
	owner := func() bool {
		return live() && ownerSlotIntact(r.root, fd, r.pin.dir, r.pin.file, slot) && live()
	}
	if !owner() {
		return ErrRecoveryRequired
	}
	data, e := lockData(s.dataDir)
	if e != nil {
		return ErrRecoveryRequired
	}
	intact := func() bool {
		root, e := lockedUpgradeDataStamp(data)
		return e == nil && root == m.base.root && root.Dev == s.data.DataDevice && root.Ino == s.data.DataInode &&
			owner() && g.guard(data) == nil && w.archive(w.retained) && w.observer != nil &&
			w.observer.state.intact(proof) && live()
	}
	defer func() {
		ok := intact()
		if data.Close() != nil || !ok || !owner() {
			err = ErrRecoveryRequired
		}
	}()
	if !intact() || !g.observedFiles(ctx, data, m, s, q.next.Plan, releases, prefix) {
		return ErrRecoveryRequired
	}
	// Bind fresh recovery streams to the originally approved role pins.
	// Never dial the publisher or a caller-selected replacement callback.
	channels, pins, ok := w.pin.channels.prepare(v.review.input.enrolled, stamp, w.original)
	if !ok || pins != m.claim.permit.pins {
		return ErrRecoveryRequired
	}
	opens := 0
	a.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		// The readback wraps each open in intact / in.protected / intact.
		if opens >= 4 || !intact() || upgradeReviewExpired(step) {
			return nil, ErrRecoveryRequired
		}
		opens++
		return channels.recovery.OpenCustody(step)
	}
	// Same four recovery connections and historical challenge, now
	// under both service locks and the two owner comparisons as well.
	ins01StopPoint(ctx, "locked_review")
	if reader.reviewLocked(ctx, data, s, in, q.next, a, intact) != nil || opens != 4 || !intact() ||
		!g.observedFiles(ctx, data, m, s, q.next.Plan, releases, prefix) || !d.verifies(s, proof, signature) || !intact() {
		return ErrRecoveryRequired
	}
	return nil
}
