//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"time"
)

// Provision exactly one gate, in the same context as the writer prefix,
// before claiming the slot. There is deliberately no constructor from a
// journal or a spent reservation. No normal writer installs this value.
type ins01StageKey struct{}

type ins01StageGate struct {
	writer   *ins01InstalledWriter
	used     atomic.Bool
	reviewed atomic.Bool
	mirror   atomic.Pointer[ins01StageMirror]
	reader   atomic.Pointer[writerPrefixReadback]
}

type ins01StageDecisionInput struct {
	data      *os.File
	proof     upgradeHistoricalProof
	files     *ins01WriterResult
	source    upgradeJournalStamp // independently verified candidate descriptor
	signature []byte              // original prefix decision
}

type ins01StageCommitment struct {
	prefix, intent, staged, files string
	receipt                       reservedUpgradeIntent
}

func (a ins01StageCommitment) message(s upgradeLaunchScope, proof upgradeHistoricalProof) []byte {
	now := time.Now().UTC()
	at := proof.IntentTime
	proof.IntentTime = time.Time{}
	if !now.Before(s.forward) || at != a.receipt.At || !checkINS01WriterReceipt(s, proof, a.receipt, at, now) {
		return nil
	}
	for _, digest := range []string{a.prefix, a.intent, a.staged, a.files} {
		if !validHash(digest) || digest == hash(nil) {
			return nil
		}
	}
	raw, err := json.Marshal(a.receipt)
	if err != nil {
		return nil
	}
	const domain = "shapebox/ins01-staging/v1\x00first-retained-intent-stage-r2-staged-stop\x00"
	return []byte(domain + a.prefix + a.intent + a.staged + a.files + hash(raw))
}

// The baseline stays immutable. Keep the staged view separate so the
// ordinary prefix guard still rejects a third record, even on this build.
type ins01StageMirror struct {
	claim    *writerJournalClaim
	stop     ins01StageStop
	base     *ins01WriterView
	files    *ins01WriterResult
	source   upgradeJournalStamp
	decision ins01StageCommitment
	after    atomic.Pointer[upgradeJournalSnapshot]
	closed   atomic.Pointer[upgradeJournalSnapshot] // populated solely by the separately approved node stop
}

func (m *ins01StageMirror) fileDigest(w *ins01InstalledWriter) string {
	r, j := m.files, m.base.journal
	d := r.original.destination
	raw, err := json.Marshal([]any{m.source, d.parents, d.installed, r.original.root, r.original.archives,
		w.slot, w.original, w.retained, r.reviewed, r.parent, r.forms.dirs, r.forms.stamps, m.base.root, j.stamps, j.remaining})
	if err != nil {
		return ""
	}
	return hash(raw)
}

// The owner independently checks these inputs before signing. Rebuild the
// same bytes on consumption. Only the original live claim supplies a key.
// Call synchronously after observing intent and before storing the result.
func (g *ins01StageGate) proposal(c *writerJournalClaim, in ins01StageDecisionInput) *ins01StageMirror {
	if g == nil || g.writer == nil || c == nil || c.ctx == nil || c.ctx.Value(ins01StageKey{}) != g ||
		c.ctx.Value(ins01WriterPrefixKey{}) != &g.writer.ins01WriterPrefix || in.data == nil || in.files == nil {
		return nil
	}
	w, s := g.writer, c.transport.scope
	msg := ins01WriterMessage(c)
	if len(msg) == 0 || !ed25519.Verify(c.transport.key[:], msg, in.signature) ||
		!w.used.Load() || w.confirmed || w.slot != c.slot || w.original != c.permit.pins.archive ||
		w.retained == w.original || w.retained.Dev != w.original.Dev || w.retained.Ino != w.original.Ino ||
		!w.archive(w.retained) || !w.roots.intact() || in.files.reviewed != s.reviewed || !in.files.backups(in.data) {
		return nil
	}
	watch := c.ctx.Value(ins01JournalKey{}).(*ins01JournalWatch) // checked by ins01WriterMessage
	step, cancel := context.WithDeadline(watch.receipt, s.forward)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	base, o := w.view.Load(), w.observer
	if base == nil || base.phase != ins01IntentOnly || base.journal == nil || w.ins01WriterPrefix.guard(in.data) != nil ||
		o == nil || o.failed.Load() || o.retired.Load() || o.complete || o.admissionClosed.Load() || o.reviewed != s.reviewed ||
		o.roots == nil || *o.roots != w.roots || o.state.data != c.transport.review.input.state.data ||
		o.journal == nil || len(o.journal.attempts) != 1 || o.files.releases.targetPresent ||
		len(o.times) != 1 || o.times[0] != w.record.At || hash([]byte(o.historical)) != w.record.Historical {
		return nil
	}
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(c.transport.review.proposal.Plan, &plan) ||
		in.source.Dev == 0 || in.source.Ino == 0 || in.source.Changed.Sec <= 0 ||
		in.source.Size != plan.Binding.TargetAgentSize || !c.held() {
		return nil
	}
	dir, raw, err := nextStartRecord(in.data, o.journal, in.proof, plan, 1)
	if err != nil || dir != "0001-"+s.reviewed || len(raw) == 0 || !w.roots.intact() {
		return nil
	}
	intent := hash([]byte(o.journal.records[dir]["intent.json"]))
	first := in.files.original
	inspect := writerIntentInspection{approved: s.intent.approval}
	current, err := inspect.files(step, in.data, w.roots.opt, c.transport.review.input.catalog, in.proof.upgradePlanEvidence)
	if err != nil || first.journal == nil || len(first.journal.attempts) != 0 || current.root != base.root ||
		current.root.Dev != first.root.Dev || current.root.Ino != first.root.Ino || current.destination != first.destination ||
		!maps.Equal(current.archives, first.archives) || !maps.Equal(current.journal.install, first.journal.install) ||
		!reflect.DeepEqual(current.journal, base.journal) || intent != o.previous || !o.observeFiles(step, "intent", o.journal) ||
		!c.held() || !w.archive(w.retained) || w.view.Load() != base || upgradeReviewExpired(step) {
		return nil
	}
	m := &ins01StageMirror{claim: c, base: base, files: in.files, source: in.source}
	if transition := reviewedINS01Stop(watch.receipt); transition != nil {
		stop, ok := transition.(ins01StageStop)
		if !ok || stop.adopted() {
			return nil
		}
		m.stop = stop
	}
	m.decision = ins01StageCommitment{hash(msg), intent, hash(raw), m.fileDigest(w), w.record}
	return m
}

func (g *ins01StageGate) message(c *writerJournalClaim, in ins01StageDecisionInput) []byte {
	if g == nil || g.used.Load() {
		return nil
	}
	m := g.proposal(c, in)
	if m == nil || g.used.Load() {
		return nil
	}
	return m.decision.message(c.transport.scope, in.proof)
}

func (a ins01StageCommitment) verifies(s upgradeLaunchScope, proof upgradeHistoricalProof, signature []byte) bool {
	msg := a.message(s, proof)
	return len(msg) > 0 && ed25519.Verify(s.intent.key[:], msg, signature)
}

// Only this method consumes the additional signature. Spend the latch even
// on a mismatched gate or rejected signature. A replay grants nothing.
func (g *ins01StageGate) authorize(c *writerJournalClaim, in ins01StageDecisionInput, signature []byte) error {
	if c == nil || c.ctx == nil {
		return ErrRecoveryRequired
	}
	bound, _ := c.ctx.Value(ins01StageKey{}).(*ins01StageGate)
	if bound == nil || !bound.used.CompareAndSwap(false, true) || bound.writer == nil {
		return ErrRecoveryRequired
	}
	m := g.proposal(c, in)
	if bound != g || m == nil || !m.decision.verifies(c.transport.scope, in.proof, signature) ||
		!c.intact() || !m.live(c, g.writer) || !g.mirror.CompareAndSwap(nil, m) || g.guard(in.data) != nil || !g.active(c) {
		bound.writer.failed.Store(true)
		return ErrRecoveryRequired
	}
	return nil
}

func (m *ins01StageMirror) live(c *writerJournalClaim, w *ins01InstalledWriter) bool {
	return m != nil && c != nil && m.claim == c && w.view.Load() == m.base && !w.failed.Load() &&
		w.record == m.decision.receipt && hash(ins01WriterMessage(c)) == m.decision.prefix &&
		m.fileDigest(w) == m.decision.files && w.archive(w.retained) && w.roots.intact()
}

func (g *ins01StageGate) active(c *writerJournalClaim) bool {
	return g != nil && g.writer != nil && c != nil && c.ctx != nil && c.ctx.Value(ins01StageKey{}) == g &&
		c.ctx.Value(ins01WriterPrefixKey{}) == &g.writer.ins01WriterPrefix && g.mirror.Load().live(c, g.writer)
}

// Observe only the writer's exact expectation from appendCheckedJournal
// (next=1, rollback=false). Its compact snapshot omits the two guard
// directories. The independent full scan must also preserve both stamps.
func (m *ins01StageMirror) observe(data *os.File, expected, current *upgradeJournalSnapshot) bool {
	if data == nil || expected == nil || current == nil || m.base == nil || m.base.journal == nil ||
		m.base.phase != ins01IntentOnly || m.files == nil || !validHash(m.files.reviewed) {
		return false
	}
	compact := *current
	compact.stamps = maps.Clone(current.stamps)
	delete(compact.stamps, filepath.Join(data.Name(), "service-agent"))
	delete(compact.stamps, filepath.Join(data.Name(), terminalStageName))
	if !reflect.DeepEqual(&compact, expected) {
		return false
	}
	if after := m.after.Load(); after != nil {
		return reflect.DeepEqual(current, after)
	}
	before := m.base.journal
	if reflect.DeepEqual(current, before) {
		return true
	}
	dir := "0001-" + m.files.reviewed
	path := filepath.Join(data.Name(), "service-upgrade", dir, "staged.json")
	body, stamp := current.records[dir]["staged.json"], current.stamps[path]
	if len(before.attempts) != 1 || before.attempts[0] != dir || len(before.records[dir]) != 2 ||
		hash([]byte(before.records[dir]["intent.json"])) != m.decision.intent ||
		body == "" || hash([]byte(body)) != m.decision.staged || stamp.Dev != m.base.root.Dev ||
		stamp.Ino == 0 || stamp.Size != int64(len(body)) || before.stamps[path].Ino != 0 {
		return false
	}
	o := stageObserver{state: restoredObserverState{data: data}, reviewed: m.files.reviewed, previous: m.decision.intent}
	o.journal = before
	return o.acceptsAppend(current, dir, "staged") && m.after.CompareAndSwap(nil, current)
}

// The writer alone calls advance, on both sides of the actual append.
// No callback can use guard to advance the mirror.
func (g *ins01StageGate) advance(c *writerJournalClaim, data *os.File, expected *upgradeJournalSnapshot) error {
	if g == nil || g.writer == nil {
		return ErrRecoveryRequired
	}
	if g.active(c) && data != nil {
		m := g.mirror.Load()
		root, err := lockedUpgradeDataStamp(data)
		if err == nil && root == m.base.root {
			current, err := scanUpgradeJournal(data, nil)
			if err == nil && m.observe(data, expected, current) && g.guard(data) == nil && g.active(c) {
				return nil
			}
		}
	}
	g.writer.failed.Store(true)
	return ErrRecoveryRequired
}

// Read-only across claim retirement. No service, release or independent
// custody evidence is inferred from this journal comparison.
func (g *ins01StageGate) guard(data *os.File) error {
	if g == nil || g.writer == nil || data == nil || g.writer.failed.Load() {
		return ErrRecoveryRequired
	}
	m, w := g.mirror.Load(), g.writer
	if m == nil {
		return w.ins01WriterPrefix.guard(data)
	}
	r := w.result.Load()
	if w.view.Load() != m.base || r != nil && r != m.files || m.fileDigest(w) != m.decision.files ||
		w.record != m.decision.receipt || !m.files.backups(data) {
		w.failed.Store(true)
		return ErrRecoveryRequired
	}
	adopted := m.stop != nil && m.stop.adopted()
	closed := m.closed.Load()
	if adopted != (closed != nil) || closed != nil && m.after.Load() == nil {
		w.failed.Store(true)
		return ErrRecoveryRequired
	}
	if m.after.Load() == nil {
		return w.ins01WriterPrefix.guard(data)
	}
	root, ok := ownerDirectoryStamp(data)
	current, err := scanUpgradeJournal(data, nil)
	matches := func() bool {
		if adopted {
			return m.stop.closedState(m, data, current)
		}
		return reflect.DeepEqual(current, m.after.Load())
	}
	if ok && root == m.base.root && err == nil && matches() && !w.failed.Load() {
		if end, ok := ownerDirectoryStamp(data); ok && end == root {
			return nil
		}
	}
	w.failed.Store(true)
	return ErrRecoveryRequired
}
