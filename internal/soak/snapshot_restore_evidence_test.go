package soak

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotRestoreRequiresOwnCapture(t *testing.T) {
	info := RunInfo{RunID: "A", Workers: 2, StateCanary: true, SteadyStart: at(2), DrainStart: at(10)}
	capture := Event{Time: at(5), Action: "snapshot_create", Operation: "00000000000000000000000000000001", Machine: "m00001", Phase: PhaseSteady, Worker: 1, Outcome: "success"}
	fork := capture
	fork.Time, fork.Action, fork.Operation, fork.Machine = at(6), "snapshot_restore", "00000000000000000000000000000002", "m00002"
	verify := fork
	verify.Time, verify.Action, verify.Step, verify.Operation = at(7), ActionCanaryVerify, "snapshot_restore", ""
	peer := Event{Time: at(6), Action: "create", Machine: "m00003", Phase: PhaseSteady, Worker: 2, Outcome: "success"}
	for name, modify := range map[string]func([]Event) []Event{
		"capture alone":            func(es []Event) []Event { return es[:1] },
		"orphan restore":           func(es []Event) []Event { return es[1:] },
		"missing verification":     func(es []Event) []Event { return es[:2] },
		"failed capture":           func(es []Event) []Event { es[0].Outcome = "failure"; return es },
		"failed restore":           func(es []Event) []Event { es[1].Error = "timeout"; return es },
		"missing operation":        func(es []Event) []Event { es[1].Operation = ""; return es },
		"same operation":           func(es []Event) []Event { es[1].Operation = es[0].Operation; return es },
		"source reused":            func(es []Event) []Event { es[1].Machine, es[2].Machine = capture.Machine, capture.Machine; return es },
		"existing fork":            func(es []Event) []Event { e := peer; e.Machine = fork.Machine; return append([]Event{e}, es...) },
		"wrong worker":             func(es []Event) []Event { es[1].Worker = 2; return es },
		"earlier restore":          func(es []Event) []Event { es[1].Time = at(4); return es },
		"after drain":              func(es []Event) []Event { es[2].Time = at(11); return es },
		"wrong verification step":  func(es []Event) []Event { es[2].Step = "stop_start"; return es },
		"wrong verification guest": func(es []Event) []Event { es[2].Machine = peer.Machine; return es },
		"source interruption": func(es []Event) []Event {
			e := peer
			e.Machine = capture.Machine
			return []Event{capture, fork, e, verify}
		},
		"fork interruption": func(es []Event) []Event {
			e := peer
			e.Machine = fork.Machine
			return []Event{capture, fork, e, verify}
		},
		"worker interruption": func(es []Event) []Event { e := peer; e.Worker = 1; return []Event{capture, e, fork, verify} },
		"concurrent success":  func(es []Event) []Event { return []Event{capture, peer, fork, verify} },
	} {
		t.Run(name, func(t *testing.T) {
			c := runSnapshotRestoreCheck(info, modify([]Event{capture, fork, verify}))
			if c.Status != statusOf(name == "concurrent success") {
				t.Fatalf("restore check %+v", c)
			}
		})
	}
}

func TestSnapshotRestorePerTenant(t *testing.T) {
	a, b := overlapping()
	a.snapshot, b.snapshot, a.finalReserved = true, true, 1
	capture := Event{Time: at(6), Action: "snapshot_create", Operation: "00000000000000000000000000000001", Machine: "m00001", Phase: PhaseSteady, Worker: 1, Outcome: "success"}
	fork := capture
	fork.Time, fork.Action, fork.Operation, fork.Machine = at(7), "snapshot_restore", "00000000000000000000000000000002", "m00002"
	a.events, b.events = []Event{capture}, []Event{capture, fork}
	write := func(r fakeRun) string {
		dir := writeRun(t, r)
		info, err := readRunInfo(dir)
		if err != nil {
			t.Fatal(err)
		}
		info.Mix.SnapshotRestore, info.SnapshotAttempts = 1, 1
		data, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, RunFile), data, 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	da, db := write(a), write(b)
	single, err := BuildReport(da)
	if err != nil {
		t.Fatal(err)
	}
	both, err := Combine([]string{db, da})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Report{single, both} {
		c := check(r, "run_snapshot_restores")
		if r.Pass || c == nil || c.Target != "A" || c.Status != "fail" || c.Final != 0 {
			t.Fatalf("%s restore check %+v", r.RunID, c)
		}
	}
	a.events = b.events
	both, err = Combine([]string{db, write(a)})
	if err != nil || !both.Pass {
		t.Fatalf("complete restores: %v %+v", err, both.Checks)
	}
}

func TestSnapshotRestoreRunnerEvidence(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		r, cfg := canaryRunner(t, newFakeCluster(), false)
		if !enabled {
			r.Cfg.StateCanary = nil
		}
		r.phase.Store(PhaseSteady)
		r.steadyClock = time.Now()
		info := RunInfo{Workers: cfg.Workers, Mix: Mix{SnapshotRestore: 1}, StateCanary: enabled, SteadyStart: r.steadyClock.UTC()}
		mustRun(t, r, "create")
		mustRun(t, r, "snapshot_restore")
		mustRun(t, r, "snapshot_restore")
		info.DrainStart = time.Now().UTC()
		events := eventsOf(t, cfg.OutputDirectory)
		if c := check(Evaluate(info, nil, events), "run_snapshot_restores"); c == nil || c.Status != "pass" || c.Final != 2 {
			t.Fatalf("canaries=%v restore=%+v", enabled, c)
		}
	}
}
