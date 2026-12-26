package soak

import (
	"math"
	"testing"

	"github.com/shapehost/shapebox/internal/streamdriver"
)

func testStepLatency(steps int) streamdriver.Histogram {
	var h streamdriver.Histogram
	for range steps {
		h.Observe(0.001)
	}
	return h
}

func TestStreamTransferAndLatencyReplay(t *testing.T) {
	a, b := overlapping()
	a.finalReserved = a.baselineReserved
	a.streamKinds, b.streamKinds = []string{"file"}, []string{"file"}
	session := func() StreamRecord {
		return StreamRecord{Time: at(6), Worker: 1, Machine: "m00001", Phase: PhaseSteady,
			Result: streamdriver.Result{Kind: streamdriver.File, Streams: 2, Steps: 2, Bytes: 128 << 10, Latency: testStepLatency(2)}}
	}
	b.streams = []StreamRecord{session()}
	peer := writeRun(t, b)
	for name, mutate := range map[string]func(*StreamRecord){
		"upload_and_download": nil,
		"upload_only": func(s *StreamRecord) {
			s.Steps, s.Streams, s.Bytes, s.Latency = 1, 1, 64<<10, testStepLatency(1)
		},
		"one_stream":     func(s *StreamRecord) { s.Streams = 1 },
		"short_download": func(s *StreamRecord) { s.Bytes-- },
		"too_many_transfers": func(s *StreamRecord) {
			s.Steps, s.Streams, s.Bytes, s.Latency = 33, 33, 33<<16, testStepLatency(33)
		},
		"missing_histogram": func(s *StreamRecord) { s.Latency = streamdriver.Histogram{} },
		"short_histogram":   func(s *StreamRecord) { s.Latency.Counts = s.Latency.Counts[:1] },
		"missing_step":      func(s *StreamRecord) { s.Latency.Counts[0]-- },
		"negative_bucket":   func(s *StreamRecord) { s.Latency.Counts[0], s.Latency.Counts[1] = -1, 3 },
		"wrapped_count": func(s *StreamRecord) {
			s.Latency.Counts[0], s.Latency.Counts[1], s.Latency.Counts[2] = math.MaxInt64, math.MaxInt64, 4
		},
		"wrong_max_bucket": func(s *StreamRecord) { s.Latency.Max = 0.002 },
		"negative_sum":     func(s *StreamRecord) { s.Latency.Sum = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			run := a
			run.streams = []StreamRecord{session(), session()}
			run.streams[1].Time = at(7)
			if mutate != nil {
				mutate(&run.streams[1])
			}
			dir := writeRun(t, run)
			single, err := BuildReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{peer, dir})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{single, both} {
				want := mutate == nil
				if c := check(rep, "stream_actions"); c == nil || c.Target != "A" || c.Status != statusOf(want) || rep.Pass != want {
					t.Fatalf("stream evidence: %+v", rep.Checks)
				}
				if rep.Observation == nil || len(rep.Observation.Browser) == 0 {
					t.Fatal("missing coverage")
				}
				completions := 0
				if want {
					completions = 2
				}
				if row := rep.Observation.Browser[0]; row.RunID != "A" || row.Completions != completions {
					t.Fatal(row)
				}
			}
		})
	}
}

func TestStreamConfiguredTransferEvidence(t *testing.T) {
	info := RunInfo{Workers: 1, SteadyStart: at(1), DrainStart: at(10), Mix: Mix{Stream: 1},
		Stream: &StreamConfig{Kinds: []string{"file"}, PayloadBytes: 17, MaxTransfers: 2}}
	s := StreamRecord{Time: at(6), Worker: 1, Machine: "m00001", Phase: PhaseSteady,
		Result: streamdriver.Result{Kind: streamdriver.File, Streams: 2, Steps: 2, Bytes: 34, Latency: testStepLatency(2)}}
	e := Event{Time: s.Time, Worker: 1, Phase: PhaseSteady, Machine: s.Machine, Action: "stream_file", Outcome: "success"}
	verify := func(want bool) {
		t.Helper()
		if c := info.CheckStreamActions([]Event{e}, []StreamRecord{s}); c.Status != statusOf(want) {
			t.Fatal(c)
		}
	}
	verify(true)
	s.Steps, s.Streams, s.Bytes, s.Latency = 3, 3, 51, testStepLatency(3)
	verify(false)
	// The upload completed and the download failed after attachment.
	s.Steps, s.Streams, s.Bytes, s.Latency = 1, 2, 17, testStepLatency(1)
	s.Error, e.Outcome, e.Error = "timeout", "failure", "stream_timeout"
	verify(true)
	if s.verifiedTraffic() {
		t.Fatal("partial failure earned session credit")
	}
}

func TestCombinedStreamLatencyOverflow(t *testing.T) {
	a, b := overlapping()
	h := testStepLatency(1)
	h.Counts[0] = math.MaxInt
	h.Sum = float64(math.MaxInt) * h.Max
	a.streams = []StreamRecord{{Time: at(6), Worker: 1, Machine: "m00001", Phase: PhaseSteady,
		Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: math.MaxInt, Latency: h}}}
	b.streams = []StreamRecord{{Time: at(6), Worker: 1, Machine: "m00001", Phase: PhaseSteady,
		Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}}
	r, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if c := check(r, "stream_latency"); err != nil || r.Pass || c == nil || c.Status != "fail" {
		t.Fatal(err, r.Checks)
	}
}
