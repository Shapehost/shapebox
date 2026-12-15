package soak

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The clock is synthetic. A peer can provide shared leak observations,
// but cannot establish another run's drain or erase its interruption.
func soakPair() (fakeRun, fakeRun) {
	a, b := overlapping()
	a.drain = a.steady + 72*60
	b.drain = b.steady + 72*60
	a.final, a.finished, a.finalReserved = []int{a.drain + 1}, a.drain+2, a.baselineReserved
	b.final, b.finished = []int{b.drain + 1}, b.drain+2
	return a, b
}

func TestDrainMetadataRequired(t *testing.T) {
	a, b := soakPair()
	db := writeRun(t, b)
	for name, substitute := range map[string]string{
		"missing count":         "",
		"null count":            `"drain_remaining":null,`,
		"negative count":        `"drain_remaining":-1,`,
		"repeated count":        `"drain_remaining":1,"drain_remaining":0,`,
		"repeated interruption": `"drain_remaining":0,"interrupted":true,"interrupted":false,`,
		"orphan failure":        `"drain_remaining":0,"preserved_failure":true,`,
		"orphan labels":         `"drain_remaining":0,"preserve_on_failure":true,"preserved":["m00001"],`,
	} {
		t.Run(name, func(t *testing.T) {
			da := writeRun(t, a)
			p := filepath.Join(da, RunFile)
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.Replace(raw, []byte(`"drain_remaining":0,`), []byte(substitute), 1)
			if bytes.Equal(raw, changed) {
				t.Fatal("fixture field missing")
			}
			if err := os.WriteFile(p, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if rep, err := BuildReport(da); err == nil || rep.Pass {
				t.Errorf("accepted invalid metadata, pass=%v", rep.Pass)
			}
			if rep, err := Combine([]string{db, da}); err == nil || rep.Pass {
				t.Errorf("pooled invalid metadata, pass=%v", rep.Pass)
			}
		})
	}
}

func TestDrainTotalCannotWrap(t *testing.T) {
	a, b := soakPair()
	a.drainRemaining, b.drainRemaining = math.MaxInt, math.MaxInt
	c := a
	c.id, c.drainRemaining = "C", 2
	if rep, err := Combine([]string{writeRun(t, a), writeRun(t, b), writeRun(t, c)}); err == nil || rep.Pass {
		t.Fatalf("accepted overflowing drain total, pass=%v", rep.Pass)
	}
}

func TestDrainObservationWindow(t *testing.T) {
	for _, tc := range []struct {
		name              string
		offset            int
		interrupted, pass bool
	}{
		{"before drain", -1, false, false},
		{"at drain", 0, false, true},
		{"at finish", 2, false, true},
		{"after finish", 3, false, false},
		{"interrupted but drained", 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := soakPair()
			a.final, a.interrupted = []int{a.drain + tc.offset}, tc.interrupted
			checkDrainReports(t, a, b, tc.pass)
		})
	}
}

func TestCleanupEventsBeforeFinal(t *testing.T) {
	for _, tc := range []struct {
		name, action, phase, outcome string
		offset                       int
		pass                         bool
	}{
		{"machine left", "drain_delete", PhaseDrain, "failure", 0, false},
		{"snapshot left", "drain_snapshot_delete", PhaseDrain, "failure", 0, false},
		{"missing outcome", "drain_delete", PhaseDrain, "", 0, false},
		{"wrong phase", "drain_delete", PhaseSteady, "success", 0, false},
		{"early delete", "drain_delete", PhaseDrain, "success", -1, false},
		{"after final", "drain_delete", PhaseDrain, "success", 2, false},
		{"at final", "drain_delete", PhaseDrain, "success", 1, true},
		{"resume failed before deletion", "drain_resume", PhaseDrain, "failure", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := soakPair()
			a.events = []Event{
				{Time: at(a.steady), Phase: PhaseSteady, Action: "create", Outcome: "success"},
				{Time: at(a.drain + tc.offset), Phase: tc.phase, Action: tc.action, Outcome: tc.outcome},
			}
			if tc.action == "drain_resume" {
				a.events = append(a.events, Event{Time: at(a.drain + 1), Phase: PhaseDrain, Action: "drain_delete", Outcome: "success"})
			}
			checkDrainReports(t, a, b, tc.pass)
		})
	}
}

func checkDrainReports(t *testing.T, a, b fakeRun, pass bool) {
	t.Helper()
	da, db := writeRun(t, a), writeRun(t, b)
	single, err := BuildReport(da)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := Combine([]string{db, da})
	if err != nil {
		t.Fatal(err)
	}
	for _, rep := range []Report{single, pair} {
		c := check(rep, "recorded_run")
		if c == nil || c.Target != "A" || c.Status != statusOf(pass) || rep.Pass != pass {
			t.Errorf("wrong verdict for %s: pass=%v recorded_run=%+v", rep.RunID, rep.Pass, c)
		}
		if a.interrupted && (check(rep, "run_complete").Status != "fail" || check(rep, "drain_complete").Status != "pass") {
			t.Error("interruption and drain must be independent")
		}
	}
}

// A real action followed by a contradictory row used to pass recorded_run.
// The extra success could dilute the failure ratio even after cleanup began.
func TestWorkloadEvidenceChecksEveryEvent(t *testing.T) {
	a, b := soakPair()
	real := Event{Time: at(a.steady), Phase: PhaseSteady, Action: "create", Outcome: "failure", Error: "timeout"}
	valid := Event{Time: at(a.drain), Phase: PhaseSteady, Action: "exec", Outcome: "success"}
	for name, edit := range map[string]func(*Event){
		"before steady":       func(e *Event) { e.Time = at(a.steady).Add(-time.Nanosecond) },
		"after drain":         func(e *Event) { e.Time = at(a.drain).Add(time.Nanosecond) },
		"cleanup phase":       func(e *Event) { e.Phase = PhaseDrain },
		"conflicting success": func(e *Event) { e.Error = "timeout" },
		"missing action":      func(e *Event) { e.Action = "" },
		"missing outcome":     func(e *Event) { e.Outcome = "" },
	} {
		t.Run(name, func(t *testing.T) {
			run := a
			extra := valid
			edit(&extra)
			run.events = []Event{real, extra}
			checkDrainReports(t, run, b, false)
		})
	}
	a.events = []Event{real, valid}
	checkDrainReports(t, a, b, true)
}
