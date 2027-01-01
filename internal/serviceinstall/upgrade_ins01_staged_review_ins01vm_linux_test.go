//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"maps"
	"os"
	"testing"
	"time"
)

func TestINS01StagedReviewPrefix(t *testing.T) {
	a, review, _ := writerIntentFixture(t)
	plan := review.proposal.Plan
	var p upgradeJournalPlan
	if !canonicalUpgradeRecord(plan, &p) {
		t.Fatal("invalid fixture plan")
	}
	b := upgradeReplayBinding{FromReceiptSHA256: p.Binding.FromReceiptSHA256, PlanSHA256: a.journal, AuthorizationSHA256: p.Binding.AuthorizationSHA256}
	record := func(stage, previous string) string {
		return string(upgradeJSON(t, upgradeJournalStage{stage, b, previous}))
	}
	intent := record("intent", a.journal)
	staged := record("staged", hash([]byte(intent)))
	d := ins01StageCommitment{intent: hash([]byte(intent)), staged: hash([]byte(staged))}
	dir := "0001-" + a.journal
	files := map[string]string{"plan.json": plan, "intent.json": intent, "staged.json": staged}
	j := &upgradeJournalSnapshot{attempts: []string{dir}, records: map[string]map[string]string{dir: files}}
	if !d.exactStaged(j, a.journal, plan) || d.exactStaged(nil, a.journal, plan) {
		t.Fatal("wrong staged boundary")
	}
	for _, name := range []string{"attempt", "plan", "intent", "absent", "link", "wrong-stage", "admission", "digest"} {
		t.Run(name, func(t *testing.T) {
			got, changed := d, maps.Clone(files)
			view := &upgradeJournalSnapshot{attempts: []string{dir}, records: map[string]map[string]string{dir: changed}}
			switch name {
			case "attempt":
				view.attempts = append(view.attempts, "0002-"+a.journal)
			case "plan":
				changed["plan.json"] += "\n"
			case "intent":
				changed["intent.json"] = record("intent", d.staged)
				got.intent = hash([]byte(changed["intent.json"]))
				changed["staged.json"] = record("staged", got.intent)
				got.staged = hash([]byte(changed["staged.json"]))
			case "absent":
				delete(changed, "staged.json")
			case "link":
				changed["staged.json"] = record("staged", a.journal)
				got.staged = hash([]byte(changed["staged.json"]))
			case "wrong-stage":
				changed["staged.json"] = record("admission_closed", d.intent)
				got.staged = hash([]byte(changed["staged.json"]))
			case "admission":
				changed["admission_closed.json"] = record("admission_closed", d.staged)
			case "digest":
				got.staged = d.intent
			}
			if got.exactStaged(view, a.journal, plan) {
				t.Fatal("accepted a different staged prefix")
			}
		})
	}
}

func TestINS01StagedReviewCanceled(t *testing.T) {
	w := new(ins01InstalledWriter)
	g := &ins01StageGate{writer: w}
	g.reader.Store(&writerPrefixReadback{stage: "staged", fetch: func(context.Context, writerPrefixChallenge) ([]byte, error) {
		t.Fatal("canceled or repeated diagnostic reached retained owner")
		return nil, ErrRecoveryRequired
	}})
	g.used.Store(true)
	w.used.Store(true)
	r := occupiedUpgradeReview{check: func(context.Context) error {
		t.Fatal("canceled or repeated diagnostic reached owner")
		return nil
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, step := range []context.Context{ctx, t.Context()} {
		if g.reviewStaged(step, r, writerIntentRequest{}, upgradeIntentArchive{}, upgradeHistoricalProof{}, nil, interruptedReleaseStamps{}) != ErrRecoveryRequired ||
			!g.reviewed.Load() || g.reader.Load() != nil || !g.used.Load() || !w.used.Load() || !w.failed.Load() || w.confirmed {
			t.Fatal("cancellation or replay left the diagnostic reusable")
		}
	}
}

func ins01ReadbackTestTarget(t *testing.T, ctx context.Context) (*ins01StagedTarget, *ins01StageMirror, *os.File) {
	t.Helper()
	data, err := os.Open(t.TempDir())
	journalOK(t, err)
	t.Cleanup(func() { journalOK(t, data.Close()) })
	w := newINS01StageRetention().(*ins01InstalledWriter)
	target := w.target.(*ins01StagedTarget)
	target.ctx = context.WithValue(ctx, ins01RetentionKey{}, w)
	plan := hash([]byte("plan"))
	name := "0001-" + plan
	records := map[string]string{"plan.json": "plan", "intent.json": "intent", "staged.json": "staged"}
	compact := &upgradeJournalSnapshot{
		attempts: []string{name}, records: map[string]map[string]string{name: records},
		stamps: map[string]upgradeJournalStamp{data.Name() + "/entry": {Ino: 5}},
	}
	full := *compact
	full.stamps = maps.Clone(compact.stamps)
	full.stamps[data.Name()+"/service-agent"] = upgradeJournalStamp{Ino: 7}
	full.stamps[data.Name()+"/"+terminalStageName] = upgradeJournalStamp{Ino: 8}
	m := &ins01StageMirror{files: &ins01WriterResult{reviewed: plan}, claim: new(writerJournalClaim)}
	m.claim.transport.lost = ctx.Done()
	m.after.Store(&full)
	target.gate.mirror.Store(m)
	target.gate.used.Store(true)
	w.used.Store(true)
	at := time.Now().UTC().Add(-time.Second)
	m.decision.receipt.At, m.decision.staged = at, hash([]byte("staged"))
	w.observer = &stageObserver{reviewed: plan, last: at, previous: m.decision.staged}
	w.observer.times, w.observer.journal = []time.Time{at, at}, compact
	return target, m, data
}

func TestINS01StagedReadbackMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	target, m, data := ins01ReadbackTestTarget(t, ctx)
	g, step := &target.gate, target.ctx
	p := target.readbackPrefix(m)
	if p.stage != "staged" || !p.held(step, target, m) || !p.observed(data, m, g.writer.observer) {
		t.Fatal("lost original staged view")
	}
	m.closed.Store(m.after.Load())
	if p.held(step, target, m) || p.observed(data, m, g.writer.observer) || target.readbackPrefix(m).stage != "staged" {
		t.Fatal("a later disk view selected a new authority")
	}
	g.reader.Store(&writerPrefixReadback{stage: "admission_closed", fetch: func(context.Context, writerPrefixChallenge) ([]byte, error) {
		t.Fatal("cross-mode challenge")
		return nil, ErrRecoveryRequired
	}})
	for range 2 {
		if g.reviewStaged(step, occupiedUpgradeReview{}, writerIntentRequest{}, upgradeIntentArchive{}, upgradeHistoricalProof{}, nil, interruptedReleaseStamps{}) != ErrRecoveryRequired ||
			!g.reviewed.Load() || g.reader.Load() != nil || !g.writer.failed.Load() {
			t.Fatal("refusal must consume the readback")
		}
	}
}
