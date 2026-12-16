package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReviewLoopbackTerminal(t *testing.T) {
	g, ca := newGateway(t)
	code, r, raw := runWith(t, g, ca, nil)
	var out bytes.Buffer
	if code != 0 || invoke([]string{"--check-terminal-receipt", "5"}, strings.NewReader(raw), &out) != 0 {
		t.Fatal("valid client receipt refused")
	}
	var got latencyRanks
	if json.Unmarshal(out.Bytes(), &got) != nil || got.Count != 5 || got.P50 != r.Summary.P50NS || got.P95 != r.Summary.MaxNS || got.P99 != r.Summary.P99NS || strings.Contains(out.String(), g.srv.URL) {
		t.Fatal("unexpected output", out.String())
	}
	for _, args := range [][]string{{"--check-terminal-receipt", "4"}, {"--check-terminal-receipt", "0"}, {"--check-terminal-receipt"}, {"--check-terminal-receip", "5"}} {
		out.Reset()
		if invoke(args, strings.NewReader(raw), &out) == 0 || out.Len() != 0 {
			t.Fatal("accepted", args)
		}
	}
}

func TestReviewTerminalRanksAndEvidence(t *testing.T) {
	r := Receipt{Schema: Schema, Mode: "terminal", Completed: true, Stage: "done", Origin: "https://cp.example", Project: "p", Machine: "m", Session: "s",
		Client:    map[string]any{"clock": "monotonic", "go": "go1.27.3", "os": "linux", "arch": "arm64"},
		Requested: 100, Warmup: 1, IntervalMS: 20, StartedAt: "2026-12-15T00:00:00Z", FinishedAt: "2026-12-15T00:00:10Z", Method: terminalMethod, Limitations: slices.Concat(commonLimits, terminalLimits)}
	for i := range 101 {
		r.Samples = append(r.Samples, Sample{Index: i, Warmup: i == 0, LatencyNS: int64(101-i) * 1000, AckNS: 400, LastPollNS: 600, Polls: 1})
	}
	r.Samples[0].LatencyNS = int64(5 * time.Second)
	r.Summary = summarize(r.Samples)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := reviewTerminal(bytes.NewReader(data), 100); !ok || got != (latencyRanks{100, 50000, 95000, 99000}) {
		t.Fatal(got, ok)
	}
	for name, change := range map[string]func(*Receipt){
		"partial":           func(r *Receipt) { r.Completed = false },
		"close unconfirmed": func(r *Receipt) { r.Stage = "close" },
		"missing sample":    func(r *Receipt) { r.Samples = r.Samples[:100] },
		"duplicate index":   func(r *Receipt) { r.Samples[2].Index = 1 },
		"hidden sample":     func(r *Receipt) { r.Samples[1].Warmup = true },
		"late warmup":       func(r *Receipt) { r.Samples[0].LatencyNS++ },
		"overlap":           func(r *Receipt) { r.Samples[100].AckNS++ },
		"overflow":          func(r *Receipt) { r.Samples[100].LastPollNS = 1<<63 - 1 },
		"no polls":          func(r *Receipt) { r.Samples[2].Polls = 0 },
		"wrong summary":     func(r *Receipt) { r.Summary.P90NS++ },
		"short window":      func(r *Receipt) { r.FinishedAt = "2026-12-15T00:00:07Z" },
		"wrong mode":        func(r *Receipt) { r.Mode = "desktop" },
		"desktop traffic":   func(r *Receipt) { r.Samples[2].Cycle = &rfbCycle{1e9, 1, 18} },
		"desktop field":     func(r *Receipt) { r.Samples[2].Updates = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			v := r
			v.Samples = slices.Clone(r.Samples)
			change(&v)
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := reviewTerminal(bytes.NewReader(b), 100); ok {
				t.Fatal("accepted altered receipt")
			}
		})
	}
	for _, s := range []string{
		strings.Replace(string(data), `"index":0,`, "", 1),
		strings.Replace(string(data), `"index":0`, `"index":null`, 1),
		strings.Replace(string(data), `"index":0`, `"index":0,"index":0`, 1),
		string(data) + strings.Repeat(" ", 1<<20),
		string(data) + "{}",
	} {
		if _, ok := reviewTerminal(strings.NewReader(s), 100); ok {
			t.Fatal("accepted ambiguous receipt")
		}
	}
}

func TestReviewTerminalLifetime(t *testing.T) {
	// The receipt starts before login. Its wall window may exceed an hour
	// even though every sample and sleep fits inside the terminal session.
	r := Receipt{Schema: Schema, Mode: "terminal", Completed: true, Stage: "done", Origin: "https://cp.example", Project: "p", Machine: "m", Session: "s",
		Client:    map[string]any{"clock": "monotonic", "go": "go1.27.3", "os": "linux", "arch": "amd64"},
		Requested: 359, Warmup: 1, StartedAt: "2026-12-15T00:00:00Z", FinishedAt: "2026-12-15T01:00:05Z",
		Method: terminalMethod, Limitations: slices.Concat(commonLimits, terminalLimits)}
	for i := range 360 {
		r.Samples = append(r.Samples, Sample{Index: i, Warmup: i == 0, LatencyNS: 5_000_000, AckNS: 1_000_000, LastPollNS: 3_000_000, Polls: 1})
	}
	r.Summary = summarize(r.Samples)
	// Including the warmup and the final sleep gives minimum elapsed times
	// of 3598.2, 3600 and 3601.8 seconds respectively.
	for _, interval := range []int{9990, 9995, 10000} {
		r.IntervalMS = interval
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		code := invoke([]string{"--check-terminal-receipt", "359"}, bytes.NewReader(data), &out)
		if interval == 9990 {
			if code != 0 || out.Len() == 0 {
				t.Fatal("long setup invalidated an in-budget session")
			}
		} else if code != 1 || out.Len() != 0 {
			t.Errorf("interval %d ms: expected lifetime refusal without ranks, got exit %d", interval, code)
		}
	}
}
