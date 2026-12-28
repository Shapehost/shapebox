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
			a.explicitDrain = true
			a.events = []Event{
				{Time: at(a.steady), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"},
				{Time: at(a.drain + tc.offset), Machine: "m00001", Phase: tc.phase, Action: tc.action, Outcome: tc.outcome},
			}
			if tc.action == "drain_resume" || tc.action == "drain_snapshot_delete" {
				a.events = append(a.events, Event{Time: at(a.drain + 1), Machine: "m00001", Phase: PhaseDrain, Action: "drain_delete", Outcome: "success"})
			}
			checkDrainReports(t, a, b, tc.pass)
		})
	}
}

func TestDrainResumeNeedsOwnMachineDelete(t *testing.T) {
	a, b := soakPair()
	a.explicitDrain, b.explicitDrain = true, true
	create := Event{Time: at(a.steady), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"}
	resume := Event{Time: at(a.drain), Phase: PhaseDrain, Machine: "m00001", Action: "drain_resume", Outcome: "success"}
	del := resume
	del.Action = "drain_delete"
	b.events = []Event{
		{Time: at(b.steady), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"},
		{Time: at(b.drain), Phase: PhaseDrain, Machine: del.Machine, Action: del.Action, Outcome: "success"},
	}
	failed, later, other, snapshot, unnamed, malformed := resume, resume, del, del, resume, del
	failed.Outcome = "failure"
	later.Time = later.Time.Add(time.Second)
	other.Machine = "m00002"
	snapshot.Action = "drain_snapshot_delete"
	unnamed.Machine = ""
	malformed.Machine = "m1"
	for _, tc := range []struct {
		name   string
		events []Event
		pass   bool
	}{
		{"interleaved equal timestamps", []Event{resume, other, del}, true},
		{"failed then deleted", []Event{failed, del}, true},
		{"peer only", []Event{resume}, false},
		{"both rows omitted", nil, false},
		{"another machine only", []Event{other}, false},
		{"snapshot delete only", []Event{snapshot}, false},
		{"failure without deletion", []Event{failed}, false},
		{"different machine", []Event{resume, other}, false},
		{"snapshot only", []Event{resume, snapshot}, false},
		{"reversed rows", []Event{del, resume}, false},
		{"reversed timestamps", []Event{later, del}, false},
		{"duplicate resume", []Event{resume, resume, del}, false},
		{"duplicate delete", []Event{resume, del, del}, false},
		{"no label", []Event{unnamed, del}, false},
		{"bad label", []Event{malformed}, false},
		{"unknown action", []Event{{Time: del.Time, Machine: del.Machine, Phase: PhaseDrain, Action: "drain_deltee", Outcome: "failure"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := a
			run.events = append([]Event{create}, tc.events...)
			checkDrainReports(t, run, b, tc.pass)
		})
	}

	// Legacy readers tolerate a torn last row. The visible resume still
	// requires cleanup even when the summary claims no machines remain.
	a.events = []Event{create, resume, del}
	da := writeRun(t, a)
	path := filepath.Join(da, EventsFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, int64(len(raw)-2)); err != nil {
		t.Fatal(err)
	}
	checkDrainFiles(t, da, writeRun(t, b), false, false)
}

func TestDrainSnapshotOrdering(t *testing.T) {
	a, b := soakPair()
	a.explicitDrain = true
	create := Event{Time: at(a.steady), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"}
	snap := Event{Time: at(a.drain), Phase: PhaseDrain, Action: "drain_snapshot_delete", Outcome: "success"}
	del := Event{Time: snap.Time, Phase: PhaseDrain, Action: "drain_delete", Machine: create.Machine, Outcome: "success"}
	resume, other, late, laterDelete, malformed := del, del, snap, del, snap
	resume.Action = "drain_resume"
	other.Machine = "m00002"
	late.Time = snap.Time.Add(time.Second)
	laterDelete.Time = late.Time
	malformed.Machine = "m00000"
	for _, tc := range []struct {
		name   string
		events []Event
		pass   bool
	}{
		{"equal times", []Event{snap, snap, resume, del}, true},
		{"concurrent machine workers", []Event{snap, laterDelete, other}, true},
		{"after resume", []Event{resume, snap, del}, false},
		{"after other machine", []Event{other, snap, del}, false},
		{"reversed snapshot times", []Event{late, snap, laterDelete}, false},
		{"early machine delete", []Event{late, del}, false},
		{"early machine resume", []Event{late, resume, laterDelete}, false},
		{"malformed owner", []Event{malformed, del}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := a
			run.events = append([]Event{create}, tc.events...)
			checkDrainReports(t, run, b, tc.pass)
		})
	}
}

func TestDrainPreservedSnapshot(t *testing.T) {
	info := RunInfo{DrainStart: at(1), Finished: at(2), PreserveOnFailure: true, PreservedFailure: true, Preserved: []string{"m00001"}}
	kept := Event{Time: at(1), Phase: PhaseDrain, Action: "drain_snapshot_delete", Machine: "m00001", Outcome: "failure"}
	if problem := info.drainProblem(nil, []Event{kept}); problem != "" {
		t.Fatal(problem)
	}
	for _, owner := range []string{"", "m00002"} {
		other := kept
		other.Machine = owner
		events := []Event{kept, other}
		info.DrainRemaining = 0
		if info.drainProblem(nil, events) == "" {
			t.Fatal("preserved machine hid another failed snapshot cleanup")
		}
		info.DrainRemaining = 1
		if problem := info.drainProblem(nil, events); problem != "" {
			t.Fatal(problem)
		}
	}
}

func TestDrainKnownMachines(t *testing.T) {
	info := RunInfo{DrainStart: at(2), Finished: at(3)}
	work := Event{Time: at(1), Phase: PhaseSteady, Machine: "m00001", Outcome: "failure"}
	del := Event{Time: at(2), Phase: PhaseDrain, Machine: work.Machine, Action: "drain_delete", Outcome: "success"}
	for _, action := range []string{"create", "snapshot_restore", "publication_restore", "delete", "suspend", "session"} {
		work.Action = action
		if info.drainProblem(nil, []Event{work}) == "" || info.drainProblem(nil, []Event{work, del}) != "" {
			t.Errorf("lost machine after failed %s", action)
		}
	}
	work.Action, work.Machine = "create", ""
	if info.drainProblem(nil, []Event{work}) != "" {
		t.Fatal("rejected admission has no machine")
	}
	work.Outcome = "success"
	if info.drainProblem(nil, []Event{work}) == "" {
		t.Fatal("successful create lacks label")
	}
	work.Machine = del.Machine
	for _, action := range []string{"create", "publication_restore", "snapshot_restore"} {
		again := work
		again.Action = action
		if info.drainProblem(nil, []Event{work, again, del}) == "" {
			t.Errorf("accepted reused label for %s", action)
		}
	}
	for _, label := range []string{"", "incorrect"} {
		if info.drainProblem(nil, []Event{{Action: "stop", Machine: label, Outcome: "success"}}) == "" {
			t.Error("accepted stop without valid label")
		}
	}
	done := work
	done.Action = "delete"
	if info.drainProblem(nil, []Event{work, done}) != "" || info.drainProblem(nil, []Event{work, done, del}) == "" {
		t.Fatal("steady deletion must retire exactly one machine")
	}
	info.PreserveOnFailure, info.PreservedFailure, info.Preserved = true, true, []string{work.Machine}
	work.Outcome = "failure"
	if info.drainProblem(nil, []Event{work}) != "" {
		t.Fatal("preserved machine required cleanup")
	}
	work.Machine = "m00002"
	if info.drainProblem(nil, []Event{work}) == "" {
		t.Fatal("preservation hid a different machine")
	}
}

func TestDrainPreservedResume(t *testing.T) {
	info := RunInfo{DrainStart: at(1), Finished: at(2), PreserveOnFailure: true, PreservedFailure: true, Preserved: []string{"m00001"}}
	e := Event{Time: at(1), Phase: PhaseDrain, Machine: "m00001", Action: "drain_resume", Outcome: "failure"}
	if problem := info.drainProblem(nil, []Event{e}); problem != "" {
		t.Fatal(problem)
	}
	e.Machine = "m00002"
	if info.drainProblem(nil, []Event{e}) == "" {
		t.Fatal("preserved another machine")
	}
	e.Machine, e.Outcome = "m00001", "success"
	if info.drainProblem(nil, []Event{e}) == "" {
		t.Fatal("preserved successful resume")
	}
}

func checkDrainReports(t *testing.T, a, b fakeRun, pass bool) {
	t.Helper()
	checkDrainFiles(t, writeRun(t, a), writeRun(t, b), a.interrupted, pass)
}

func checkDrainFiles(t *testing.T, da, db string, interrupted, pass bool) {
	t.Helper()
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
		if interrupted && (check(rep, "run_complete").Status != "fail" || check(rep, "drain_complete").Status != "pass") {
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
