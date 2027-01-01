//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01ObservationJournal(t *testing.T) {
	f := newUpgradeFixture(t)
	_, tail := interruptedUpgradeFixture(t, f, 11)
	obs := ins01ForwardObserver{in: INS01ObservationInput{PlanSHA256: tail.Reviewed, InstallSHA256: f.b.FromReceiptSHA256}, proof: tail.Proof}
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &obs.plan) {
		t.Fatal("missing fixture plan")
	}
	dir := tail.Directory
	active := "/data/service-upgrade/" + dir
	snapshot := func() *upgradeJournalSnapshot {
		return &upgradeJournalSnapshot{attempts: []string{dir}, install: map[string]string{
			"complete.json": "fixture", "intent.json": string(installIntentBytes(f.e.Installed)),
		}, records: map[string]map[string]string{dir: maps.Clone(tail.Records)},
			stamps: map[string]upgradeJournalStamp{active: {Dev: 10, Ino: 20}, active + "/intent.json": {Dev: 10, Ino: 21}}}
	}
	ok := snapshot()
	if !obs.validateJournal(ok, true) || obs.validateJournal(ok, false) {
		t.Fatal("invalid forward classification")
	}
	start := snapshot()
	for _, stage := range upgradegrant.CompletedStages()[3:] {
		delete(start.records[dir], stage+".json")
	}
	if !obs.validateJournal(start, false) || obs.validateJournal(start, true) || !ins01ObservationExtends("/data", start, ok) {
		t.Fatal("invalid admission boundary")
	}
	for name, alter := range map[string]func(*upgradeJournalSnapshot){
		"wrong installation":   func(j *upgradeJournalSnapshot) { j.install["complete.json"] = "other" },
		"truncated":            func(j *upgradeJournalSnapshot) { delete(j.records[dir], "node_started.json") },
		"changed plan":         func(j *upgradeJournalSnapshot) { j.records[dir]["plan.json"] += "\n" },
		"broken previous link": func(j *upgradeJournalSnapshot) { j.records[dir]["swapped.json"] = j.records[dir]["intent.json"] },
		"rollback": func(j *upgradeJournalSnapshot) {
			j.records[dir]["rollback_intent.json"] = j.records[dir]["intent.json"]
		},
		"extra attempt": func(j *upgradeJournalSnapshot) { j.attempts = append(j.attempts, dir) },
	} {
		t.Run(name, func(t *testing.T) {
			j := snapshot()
			alter(j)
			if obs.validateJournal(j, true) {
				t.Fatal("invalid journal accepted")
			}
		})
	}
	replaced := snapshot()
	replaced.stamps[active+"/intent.json"] = upgradeJournalStamp{Dev: 10, Ino: 22}
	if ins01ObservationExtends("/data", start, replaced) {
		t.Fatal("replaced record accepted")
	}
	diff := snapshot()
	diff.records[dir]["intent.json"] += " "
	if ins01ObservationExtends("/data", start, diff) {
		t.Fatal("changed prefix accepted")
	}
	want := upgradegrant.Pending{Plan: tail.Reviewed, Authorization: f.b.AuthorizationSHA256}
	if obs.pending() != want {
		t.Fatal("pending pair drift")
	}
	obs.plan.Binding.AuthorizationSHA256 = hash([]byte("other"))
	if obs.pending() == want {
		t.Fatal("authorization not bound")
	}
}

func TestINS01ObservationContinuity(t *testing.T) {
	var u runningUpgradeUnits
	u.helper.started, u.helper.changed, u.helper.invocation = 12, 14, strings.Repeat("a", 32)
	u.node.started, u.node.changed, u.node.invocation = 16, 18, strings.Repeat("b", 32)
	o := ins01ForwardObserver{closed: 10, started: 20, units: u}
	if !o.sameProcess(u) {
		t.Fatal("same invocation refused")
	}
	for name, alter := range map[string]func(*runningUpgradeUnits){
		"node invocation": func(r *runningUpgradeUnits) { r.node.invocation = strings.Repeat("c", 32) },
		"helper start":    func(r *runningUpgradeUnits) { r.helper.started++ },
		"cgroup":          func(r *runningUpgradeUnits) { r.cgroupInode++ },
		"process":         func(r *runningUpgradeUnits) { r.nodeProcess.pid++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := u
			alter(&changed)
			if o.sameProcess(changed) {
				t.Fatal("changed process accepted")
			}
		})
	}
	o.closed = 17
	if o.sameProcess(u) {
		t.Fatal("pre-existing node accepted")
	}
	o.closed, o.started = 10, 15
	if o.sameProcess(u) {
		t.Fatal("late start accepted")
	}
}

func TestINS01ObservationDeadlines(t *testing.T) {
	now := time.Now().UTC()
	after := func(n int) time.Time { return now.Add(time.Duration(n) * time.Second) }
	for _, tc := range []struct{ approved, deadline, grant, review, end int }{
		{0, 240, 600, 30, 180}, {4, 240, 600, 4, 180}, {0, 10, 600, 10, 10}, {0, 240, 6, 6, 6},
		{-1, 60, 600, -1, 60}, {0, 0, 600, 0, 0}, {0, 240, -1, -1, -1},
	} {
		var approved time.Time
		if tc.approved != 0 {
			approved = after(tc.approved)
		}
		review, end, ok := ins01ObservationTimes(now, approved, after(tc.deadline), after(tc.grant))
		if review != after(tc.review) || end != after(tc.end) || ok != (tc.review > 0) {
			t.Fatalf("window changed for %+v", tc)
		}
	}
}

func TestINS01ObservationSubmit(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := hash([]byte("target"))
	a := upgradegrant.HeartbeatAttempt{Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 23,
		Generation: h, Pending: upgradegrant.Pending{Plan: hash([]byte("plan")), Authorization: hash([]byte("authorization"))}}
	r := upgradegrant.HeartbeatRegistration{HeartbeatAttempt: a, Intent: now, SourceGeneration: hash([]byte("source")), TargetManifest: hash([]byte("manifest")), TargetHelper: h}
	base := machines.UpgradeHeartbeatEvidence{ReviewUntil: now.Add(30 * time.Second), Forward: &r}
	for _, name := range []string{"success", "expired", "lost during submit", "changed after submit", "wrong direction", "lost reply"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			e := base
			if name == "expired" {
				e.ReviewUntil = now
			}
			if name == "wrong direction" {
				e.Rollback = &machines.UpgradeRollbackEvidence{}
			}
			calls := 0
			cancelled := false
			submit := func(c context.Context, got machines.UpgradeHeartbeatEvidence) error {
				calls++
				if got.Forward == nil || *got.Forward != r || got.Forward == &r {
					return ErrRecoveryRequired
				}
				got.Forward.Sequence++
				if name == "lost during submit" {
					<-c.Done()
					cancelled = c.Err() == context.Canceled
					return c.Err()
				}
				if name == "lost reply" {
					return ErrRecoveryRequired
				}
				return nil
			}
			checked := false
			err := ins01SubmitObserved(ctx, e, submit, func(_ context.Context, confirmed bool) bool {
				checked = confirmed
				return name != "lost during submit" && name != "changed after submit"
			})
			expectedCalls := 1
			if name == "expired" || name == "wrong direction" {
				expectedCalls = 0
			}
			if (err == nil) != (name == "success") || calls != expectedCalls || r.Sequence != 23 || cancelled != (name == "lost during submit") ||
				(name == "success" || name == "changed after submit") && !checked {
				t.Fatal("unexpected submission or confirmation outcome")
			}
		})
	}
}

func TestINS01ObservationMarkerExchange(t *testing.T) {
	o := ins01ForwardObserver{in: INS01ObservationInput{PlanSHA256: hash([]byte("plan"))}}
	o.plan.Binding.AuthorizationSHA256 = hash([]byte("authorization"))
	pending := upgradeJSON(t, o.pending())
	before := upgradeJournalStamp{Dev: 1, Ino: 2}
	after := upgradeJournalStamp{Dev: 1, Ino: 3}
	report := upgradegrant.Terminal{Plan: o.in.PlanSHA256, Authorization: o.plan.Binding.AuthorizationSHA256, Receipt: hash([]byte("receipt")), Outcome: "completed"}
	raw := upgradeJSON(t, report)
	wrong := report
	wrong.Authorization = hash([]byte("other"))
	if o.acceptMarker(raw, after, true) || o.acceptMarker(upgradeJSON(t, wrong.Pending()), before, true) ||
		!o.acceptMarker(pending, before, true) || o.acceptMarker(pending, after, false) || o.acceptMarker(raw, after, false) {
		t.Fatal("invalid pre-registration marker decision")
	}
	o.generation = hash([]byte("live"))
	if o.acceptMarker(raw, before, false) || o.acceptMarker(upgradeJSON(t, wrong), after, false) ||
		!o.acceptMarker(raw, after, false) || !o.acceptMarker(raw, after, false) || o.acceptMarker(pending, before, false) {
		t.Fatal("invalid terminal exchange")
	}
	after.Ino++
	if o.acceptMarker(raw, after, false) {
		t.Fatal("replaced terminal accepted")
	}
}

func TestINS01ObservationTerminalReceipt(t *testing.T) {
	r, e := completionFixture(t)
	records := maps.Clone(r.journal.records[r.attempt])
	stage, raw, err := e.build(records)
	journalOK(t, err)
	records["completed.json"], records["receipt.json"] = string(stage), string(raw)
	j := &upgradeJournalSnapshot{attempts: []string{r.attempt}, install: r.journal.install,
		records: map[string]map[string]string{r.attempt: records}}
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) {
		t.Fatal("fixture plan")
	}
	o := ins01ForwardObserver{in: INS01ObservationInput{PlanSHA256: hash([]byte(records["plan.json"])), InstallSHA256: e.proof.HeadReceiptSHA256,
		TargetSHA256: plan.Binding.TargetAgentSHA256}, proof: e.proof, plan: plan, generation: e.generation, forms: e.forms}
	o.releases.target[1] = e.target
	if !o.matchesCompletion(j, e.observed) {
		t.Fatal("complete tail with pending marker refused")
	}
	o.terminal = upgradegrant.Terminal{Plan: o.in.PlanSHA256, Authorization: plan.Binding.AuthorizationSHA256, Receipt: hash(raw), Outcome: "completed"}
	if !o.matchesCompletion(j, e.observed) || o.matchesCompletion(j, e.observed.Add(-time.Nanosecond)) {
		t.Fatal("invalid terminal receipt clock")
	}
	for name, alter := range map[string]func(*ins01ForwardObserver){
		"wrong digest":        func(a *ins01ForwardObserver) { a.terminal.Receipt = hash(nil) },
		"changed generation":  func(a *ins01ForwardObserver) { a.generation = hash(nil) },
		"changed intent":      func(a *ins01ForwardObserver) { a.proof.IntentTime = a.proof.IntentTime.Add(time.Nanosecond) },
		"replaced executable": func(a *ins01ForwardObserver) { a.releases.target[1].Ino++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := o
			alter(&other)
			if other.matchesCompletion(j, e.observed) {
				t.Fatal("changed evidence accepted")
			}
		})
	}
	delete(records, "node_verified.json")
	if o.matchesCompletion(j, e.observed) {
		t.Fatal("unlinked completed journal accepted")
	}
}
