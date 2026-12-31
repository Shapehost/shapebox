//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

// INS01StageEnabled permits a separate, test-only owner decision after
// intent confirmation. It does not expose a production service command.
const INS01StageEnabled = true

// A stop is available only in the separately compiled and selected
// fixture. The staged receipt alone cannot authorize an admission change.
type ins01StageStop interface {
	ins01VMStop
	finishStage(context.Context, *ins01StagedTarget, ins01StageBoundary, ed25519.PrivateKey, upgradeStageClock) bool
	closedState(*ins01StageMirror, *os.File, *upgradeJournalSnapshot) bool
}

type ins01StagedTarget struct {
	gate     ins01StageGate
	ctx      context.Context
	asset    *ins01StageInput
	proof    upgradeHistoricalProof
	permit   []byte
	releases interruptedReleaseStamps
	at       time.Time

	// Only the separately built stop path can retain the adopted descriptors.
	closedReadback ins01ClosedReadback
}

func newINS01StageRetention() ins01Retention {
	w := new(ins01InstalledWriter)
	t := new(ins01StagedTarget)
	t.gate.writer = w
	w.target = t
	return w
}

func (t *ins01StagedTarget) input(ctx context.Context, first ins01VMFirst, a upgradeReleaseArchive) error {
	if t.ctx != nil || t.asset != nil || t.gate.writer == nil || reviewedINS01Retention(ctx) != t.gate.writer {
		return ErrRecoveryRequired
	}
	t.ctx = ctx
	var err error
	t.asset, err = prepareINS01StageInput(ctx, first, a)
	return err
}
func (t *ins01StagedTarget) bind(ctx context.Context) context.Context {
	return context.WithValue(ctx, ins01StageKey{}, &t.gate)
}
func (t *ins01StagedTarget) close(success bool) error {
	pending := t.gate.reader.Swap(nil)
	ok := !success || pending == nil && t.gate.reviewed.Load() && t.asset != nil && t.asset.intact(t.ctx) && !t.at.IsZero()
	if t.asset != nil && t.asset.close() != nil || !ok {
		return ErrRecoveryRequired
	}
	return nil
}
func (t *ins01StagedTarget) guard(data *os.File) error { return t.gate.guard(data) }

// Do not reopen an interrupted attempt. This callback runs synchronously
// before the writer publishes its terminal result or drops any locks.
func (t *ins01StagedTarget) copy(ctx context.Context, b ins01StageBoundary, key ed25519.PrivateKey, clock upgradeStageClock) string {
	g := &t.gate
	w, c := g.writer, b.claim
	if w == nil || w.target != t || w.observer == nil || b.intent == nil || b.before == nil || b.files == nil ||
		b.stage == nil || b.source.data == nil || b.stage.data != b.source.data || b.source.fleet == nil ||
		c == nil || c.ctx == nil || c.ctx.Value(ins01StageKey{}) != g || g.used.Load() || t.permit != nil ||
		len(key) != ed25519.PrivateKeySize || clock == nil || b.originals == nil || b.timer == nil ||
		!t.asset.intact(ctx) || !b.originals(ctx) || !c.intact() {
		return "stage-scope"
	}
	o, proof, plan := w.observer, b.proof, b.plan
	data := b.source.data
	if proof.IntentTime.IsZero() || w.record.At != proof.IntentTime || o.last != proof.IntentTime || len(o.times) != 0 ||
		len(b.intent.attempts) != 1 || !w.archive(w.retained) {
		return "stage-reservation"
	}
	intent, err := clock(ctx, "intent")
	if err != nil || intent != proof.IntentTime || len(o.times) != 1 || o.times[0] != intent ||
		!reflect.DeepEqual(o.journal, b.intent) || !b.originals(ctx) {
		return "stage-intent"
	}
	records := b.intent.records[b.intent.attempts[0]]
	cp, err := t.asset.begin(ctx, w.roots.opt, proof, b.files.original.destination, b.files.reviewed, records)
	if err != nil {
		return "stage-descriptor"
	}
	in := ins01StageDecisionInput{data: data, proof: proof, files: b.files, source: t.asset.stamp, signature: b.signature}
	message := g.message(c, in)
	if len(message) == 0 || ed25519.Verify(c.transport.key[:], message, b.signature) ||
		ed25519.Verify(c.transport.key[:], message, c.permit.signature[:]) || !b.originals(ctx) {
		return "stage-decision"
	}
	t.proof = proof
	t.permit = ed25519.Sign(key, message)
	if g.authorize(c, in, t.permit) != nil || !g.active(c) || !b.originals(ctx) {
		return "stage-authority"
	}

	// The copier compares the partially written file and its parents. Keep
	// the approved forms, live worker, original helper and signed decision
	// across every callback, including those guarding the three real syncs.
	check := func(step context.Context) error {
		v := c.transport
		if step != ctx || upgradeReviewExpired(step) || !g.active(c) || !t.asset.intact(step) || !b.originals(step) ||
			!c.reservation.holds(c.reservation.life.forward, v) || !b.source.fleet.Intact() ||
			!v.source.process.holdsFleet(step, b.source.fleet.HeldBy) || !w.archive(w.retained) ||
			!ins01StageArchives(b.files.original) || b.timer.sample().IsZero() {
			return ErrRecoveryRequired
		}
		live, err := w.observe(step, proof.Installed, proof.Installed.Agent.SHA256)
		if err != nil || live != w.monitor.live || requireINS01Current(step, proof.Installed, w.staged()) != nil ||
			!b.originals(step) || !g.active(c) || !w.roots.intact() || !b.stage.intact() {
			return ErrRecoveryRequired
		}
		return b.timer.check(step, plan.Authorization.Payload.ExpiresAt, proof.CertificateExpires)
	}
	writing := func(step context.Context) error {
		if check(step) != nil {
			return ErrRecoveryRequired
		}
		now, err := scanUpgradeRecords(data)
		if err != nil || !reflect.DeepEqual(now, b.intent) {
			return ErrRecoveryRequired
		}
		return cp.check(step)
	}
	syncFile := func(file *os.File) error {
		if cp.observeSync(ctx, file) != nil || file.Sync() != nil || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		return nil
	}
	spec := plan.Binding
	target, err := stageUpgradeRelease(ctx, w.roots.opt, cp.source, proof.Installed, spec.TargetAgentSHA256, spec.TargetAgentSize, writing, syncFile)
	if err != nil {
		return "stage-copy"
	}
	pins, err := cp.confirm(ctx, target)
	if err != nil || !c.intact() || !pins.targetPresent || pins.installed[1] != w.monitor.live.process.executable {
		return "stage-release"
	}
	t.releases = pins
	stable := func(step context.Context) error {
		if check(step) != nil {
			return ErrRecoveryRequired
		}
		now, err := cp.scan(step, false)
		if err != nil || now != pins || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// This is the exact staged-record primitive. The callback also receives
	// the publisher's expected snapshot, never a choice of stage or rollback.
	appendGuard := func(step context.Context, expected *upgradeJournalSnapshot) error {
		if g.advance(c, data, expected) != nil {
			return ErrRecoveryRequired
		}
		return stable(step)
	}
	advanced, marker, err := appendCheckedJournal(ctx, b.stage, b.intent, proof, plan, 1, false, appendGuard, (*os.File).Sync, nil)
	if err != nil || marker != nil || g.mirror.Load().after.Load() == nil || stable(ctx) != nil {
		return "stage-journal"
	}
	current, err := stagedAdmission(data, b.before, proof, plan)
	if err != nil || !reflect.DeepEqual(current, advanced) {
		return "stage-prefix"
	}
	at, err := sampleStageTime(ctx, clock, "staged", intent, func(step context.Context) error {
		if stable(step) != nil {
			return ErrRecoveryRequired
		}
		got, err := scanUpgradeRecords(data)
		if err != nil || !reflect.DeepEqual(got, advanced) || !b.stage.intact() {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || at.IsZero() || !at.Before(c.transport.scope.forward) || at != o.last || len(o.times) != 2 ||
		o.times[0] != intent || o.times[1] != at || !reflect.DeepEqual(o.journal, advanced) ||
		o.files.releases != pins || o.complete || o.failed.Load() || o.admissionClosed.Load() ||
		!g.active(c) || !c.intact() || !b.originals(ctx) {
		return "stage-observation"
	}
	t.at = at
	if transition := reviewedINS01Stop(ctx); transition != nil {
		stop, ok := transition.(ins01StageStop)
		if !ok || stop != g.mirror.Load().stop || !stop.finishStage(ctx, t, b, key, clock) {
			return "stage-admission"
		}
	} else if g.mirror.Load().stop != nil || !t.rememberStaged(ctx, b, key) {
		return "stage-observation"
	}
	return ""
}

// Preserve every signed archive path and original inode. The ordinary
// writerIntentInspection.files requires an absent target and remains
// unchanged for the comparison and intent-only observations.
func ins01StageArchives(before writerIntentFiles) bool {
	if len(before.archives) != 6 {
		return false
	}
	for path, stamp := range before.archives {
		var st unix.Stat_t
		if rootPath(path, false) != nil || unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
			st.Nlink != 1 || st.Size <= 0 || interruptedStamp(st) != stamp {
			return false
		}
	}
	return true
}
func (t *ins01StagedTarget) matches(ctx context.Context, data, opt *os.File, verify bool) bool {
	g := &t.gate
	w := g.writer
	if w == nil || w.target != t || w.observer == nil || data == nil || opt == nil || !rollbackRootMatches(opt, "/opt") ||
		t.at.IsZero() || !g.used.Load() || !t.releases.targetPresent || upgradeReviewExpired(ctx) {
		return false
	}
	o, m, r := w.observer, g.mirror.Load(), w.result.Load()
	if m == nil || r == nil || m.files != r || m.after.Load() == nil || o.journal == nil || len(o.journal.attempts) != 1 ||
		len(o.times) < 2 || o.times[0] != t.proof.IntentTime || o.times[1] != t.at ||
		o.retired.Load() || o.complete || o.failed.Load() || o.files.releases != t.releases ||
		!ins01StageArchives(r.original) || g.guard(data) != nil {
		return false
	}
	prefix := t.readbackPrefix(m)
	if !prefix.held(ctx, t, m) || !prefix.observed(data, m, o) {
		return false
	}
	name := "0001-" + r.reviewed
	records := o.journal.records[name]
	if o.journal.attempts[0] != name || hash([]byte(records["plan.json"])) != r.reviewed ||
		hash([]byte(records["intent.json"])) != m.decision.intent || hash([]byte(records["staged.json"])) != m.decision.staged {
		return false
	}
	roots := interruptedReleases{opt: opt}
	got, err := roots.scanRecords(ctx, t.proof.Installed.Agent.SHA256, r.reviewed, records, verify)
	if err != nil || got != t.releases {
		return false
	}
	fresh, err := scanUpgradeRecords(data)
	return err == nil && reflect.DeepEqual(fresh, o.journal) && g.guard(data) == nil && prefix.held(ctx, t, m) && !upgradeReviewExpired(ctx)
}
func (t *ins01StagedTarget) confirmed(ctx context.Context, c *writerJournalClaim) bool {
	m, w := t.gate.mirror.Load(), t.gate.writer
	return m != nil && m.claim == c && w != nil && c != nil && c.held() && t.asset.intact(ctx) &&
		m.decision.verifies(c.transport.scope, t.proof, t.permit) && w.archive(w.retained) && t.compare(ctx)
}
func (t *ins01StagedTarget) sourceAfter(ctx context.Context, data, opt *os.File, before writerIntentFiles) bool {
	w := t.gate.writer
	if w == nil || w.roots.opt != opt || !w.changed(before.root, before.journal) {
		return false
	}
	r := w.result.Load()
	return r != nil && reflect.DeepEqual(r.original, before) && t.matches(ctx, data, opt, true)
}
func (t *ins01StagedTarget) compare(ctx context.Context) bool {
	w := t.gate.writer
	if w == nil || w.observer == nil || !w.roots.intact() || !t.asset.intact(ctx) ||
		!t.matches(ctx, w.observer.state.data, w.roots.opt, false) {
		return false
	}
	// A second staged observation would attempt to advance the observer.
	// Compare the saved live forms and pins directly instead.
	files, err := w.roots.openForms(w.observer.state.data, w.observer.reviewed, false)
	if err != nil {
		return false
	}
	_, _, err = files.confirm(ctx, w.result.Load().forms)
	return files.backups.Close() == nil && err == nil && w.roots.intact() && !upgradeReviewExpired(ctx)
}
func (t *ins01StagedTarget) readback(ctx context.Context, r occupiedUpgradeReview, q writerIntentRequest, a upgradeIntentArchive) error {
	return t.gate.reviewStaged(ctx, r, q, a, t.proof, t.permit, t.releases)
}
func (t *ins01StagedTarget) final(data *os.File) error {
	// The initial observer has closed its extra descriptors. Reopen by
	// name under the original worker watch and compare with its saved pins.
	if !t.gate.reviewed.Load() || upgradeReviewExpired(t.ctx) || rootPath("/opt", true) != nil {
		return ErrRecoveryRequired
	}
	opt, err := os.Open("/opt")
	if err != nil {
		return ErrRecoveryRequired
	}
	ok := t.matches(t.ctx, data, opt, true)
	if opt.Close() != nil || !ok {
		return ErrRecoveryRequired
	}
	return nil
}
