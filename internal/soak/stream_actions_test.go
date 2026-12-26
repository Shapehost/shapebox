package soak

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/streamdriver"
)

func TestStreamActionReconciliation(t *testing.T) {
	a, b := overlapping()
	a.finalReserved = a.baselineReserved
	ok := StreamRecord{Time: at(6), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}
	failed := StreamRecord{Time: at(6), Phase: PhaseSteady, Worker: 2, Machine: "m00002", Result: streamdriver.Result{Kind: streamdriver.File, Error: "capacity"}}
	b.streams = []StreamRecord{ok}
	peer := writeRun(t, b)
	for name, edit := range map[string]func(*fakeRun){
		"interleaved":           nil,
		"missing_failed_action": func(r *fakeRun) { r.events = r.events[1:] },
		"missing_stream":        func(r *fakeRun) { r.streams = r.streams[:1] },
		"wrong_machine":         func(r *fakeRun) { r.events[1].Machine = "m00003" },
		"wrong_worker":          func(r *fakeRun) { r.events[1].Worker = 2 },
		"wrong_kind":            func(r *fakeRun) { r.events[1].Action = "stream_desktop" },
		"wrong_error":           func(r *fakeRun) { r.events[0].Error = "stream_timeout" },
		"hidden_failure":        func(r *fakeRun) { r.events[0].Error = ""; r.events[0].Outcome = "success" },
		"early_action":          func(r *fakeRun) { r.events[1].Time = at(6).Add(-time.Nanosecond) },
		"duplicate_action":      func(r *fakeRun) { r.events = append(r.events, r.events[1]) },
		"duplicate_attempt":     func(r *fakeRun) { r.streams = append(r.streams, ok) },
		"same_worker_reversed":  func(r *fakeRun) { r.events[0].Worker = 1; r.streams[1].Worker = 1 },
		"unexpected_operation":  func(r *fakeRun) { r.events[1].Operation = "op" },
	} {
		t.Run(name, func(t *testing.T) {
			r := a
			r.explicitStreamEvents = true
			r.streams = []StreamRecord{ok, failed}
			r.events = []Event{
				{Time: at(6), Worker: 2, Phase: PhaseSteady, Machine: "m00002", Action: "stream_file", Outcome: "failure", Error: "stream_capacity"},
				{Time: at(6).Add(time.Millisecond), Worker: 1, Phase: PhaseSteady, Machine: "m00001", Action: "stream_terminal", Outcome: "success"},
			}
			if edit != nil {
				edit(&r)
			}
			dir := writeRun(t, r)
			single, err := BuildReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{peer, dir})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{single, both} {
				c := check(rep, "stream_actions")
				want := edit == nil
				if c == nil || c.Target != "A" || c.Status != statusOf(want) || rep.Pass != want || len(rep.Streams) == 0 {
					t.Fatalf("unexpected result %+v", rep.Checks)
				}
			}
		})
	}
}
