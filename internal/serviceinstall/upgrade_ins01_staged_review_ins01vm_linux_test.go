//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"maps"
	"testing"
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
