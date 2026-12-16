package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReviewLoopbackDesktop(t *testing.T) {
	g, ca := newGateway(t)
	g.rfb.w, g.rfb.h = maxDesktopWidth, maxDesktopHeight
	code, r, raw := runWith(t, g, ca, map[string]any{"mode": "desktop", "samples": 4, "warmup": 1})
	var out bytes.Buffer
	if code != 0 || invoke([]string{"--check-desktop-receipt", "4"}, strings.NewReader(raw), &out) != 0 {
		t.Fatal("valid desktop refused", code, r.Stage)
	}
	var got desktopRanks
	if json.Unmarshal(out.Bytes(), &got) != nil || got.Header.Count != 4 || got.Complete.Count != 4 ||
		got.Header.P50 != r.Summary.P50NS || got.Header.P95 != r.Summary.MaxNS || got.Complete.P50 != r.CompleteSummary.P50NS ||
		got.Complete.P99 != r.CompleteSummary.MaxNS || strings.Contains(out.String(), g.srv.URL) {
		t.Fatal(out.String())
	}
	for _, args := range [][]string{{"--check-terminal-receipt", "4"}, {"--check-desktop-receipt", "3"}, {"--check-desktop-receipt", "0"}, {"--check-desktop-receipt"}} {
		out.Reset()
		if invoke(args, strings.NewReader(raw), &out) == 0 || out.Len() != 0 {
			t.Fatal(args)
		}
	}
}

func desktopFixture() Receipt {
	revoked := true
	r := Receipt{Schema: Schema, Mode: "desktop", Completed: true, Stage: "done", Origin: "https://cp.example", Project: "p", Machine: "m", Session: "s", Revoked: &revoked,
		Client:    map[string]any{"clock": "monotonic", "go": "go1.27.3", "os": "linux", "arch": "amd64"},
		Requested: 100, Warmup: 1, IntervalMS: 20, StartedAt: "2026-12-16T00:00:00Z", FinishedAt: "2026-12-16T00:00:24Z", Method: desktopMethod, Limitations: slices.Concat(commonLimits, desktopLimits),
		Display: map[string]any{"bits_per_pixel": 16, "width": 640, "height": 480, "updates": 102, "bytes_read": 640*480*2 + 12 + 101*14 + 102*4}}
	r.Samples = []Sample{{Index: 0, Warmup: true, LatencyNS: 1e9, CompleteNS: 5e9, Updates: 1}}
	for i := 1; i <= 100; i++ {
		r.Samples = append(r.Samples, Sample{Index: i, LatencyNS: int64(i) * 1000, CompleteNS: int64(201-i) * 1000, Updates: 1})
	}
	r.Summary = summarize(r.Samples)
	full := summarizeBy(r.Samples, func(s Sample) int64 { return s.CompleteNS })
	r.CompleteSummary = &full
	return r
}

func TestReviewDesktopEvidence(t *testing.T) {
	data, err := json.Marshal(desktopFixture())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := reviewDesktop(bytes.NewReader(data), 100); !ok || got.Header != (latencyRanks{100, 50000, 95000, 99000}) || got.Complete != (latencyRanks{100, 150000, 195000, 199000}) {
		t.Fatal(got, ok)
	}
	for name, change := range map[string]func(*Receipt){
		"revocation absent":       func(r *Receipt) { r.Revoked = nil },
		"revocation failed":       func(r *Receipt) { *r.Revoked = false },
		"missing completion":      func(r *Receipt) { r.CompleteSummary = nil },
		"wrong completion":        func(r *Receipt) { r.CompleteSummary.P99NS++ },
		"wrong header":            func(r *Receipt) { r.Summary.P99NS++ },
		"late warmup":             func(r *Receipt) { r.Samples[0].CompleteNS++ },
		"header after pixels":     func(r *Receipt) { r.Samples[0].CompleteNS = int64(time.Millisecond) },
		"missing update":          func(r *Receipt) { r.Samples[0].Updates = 0 },
		"no initial update":       func(r *Receipt) { r.Display["updates"] = 101 },
		"impossible update count": func(r *Receipt) { r.Samples[0].Updates = int(^uint(0) >> 1) },
		"incomplete pixels":       func(r *Receipt) { r.Display["bytes_read"] = r.Display["bytes_read"].(int) - 1 },
		"no movement":             func(r *Receipt) { r.Display["width"] = 1 },
		"too narrow":              func(r *Receipt) { r.Display["width"] = 240 },
		"oversize":                func(r *Receipt) { r.Display["width"] = maxDesktopWidth + 1 },
		"fractional":              func(r *Receipt) { r.Display["height"] = 1.5 },
		"unsupported pixel size":  func(r *Receipt) { r.Display["bits_per_pixel"] = 24 },
		"unknown display field":   func(r *Receipt) { r.Display["foo"] = 5 },
		"mixed method":            func(r *Receipt) { r.Method = terminalMethod },
		"terminal poll":           func(r *Receipt) { r.Samples[0].Polls = 1 },
		"insufficient settling":   func(r *Receipt) { r.FinishedAt = "2026-12-16T00:00:22Z" },
	} {
		t.Run(name, func(t *testing.T) {
			r := desktopFixture()
			change(&r)
			raw, e := json.Marshal(r)
			if e != nil {
				t.Fatal(e)
			}
			var dst bytes.Buffer
			if invoke([]string{"--check-desktop-receipt", "100"}, bytes.NewReader(raw), &dst) != 1 || dst.Len() != 0 {
				t.Fatal("bad receipt accepted")
			}
		})
	}
}

func TestReviewDesktopLifetime(t *testing.T) {
	// 180 intervals and 181 quiet periods. Completion times total 750 ms.
	// At 9845 ms per interval the minimum is exactly 30 minutes.
	r := desktopFixture()
	r.Requested = 179
	r.FinishedAt = "2026-12-16T01:00:00Z"
	r.Display["updates"] = 181
	r.Display["bytes_read"] = 1 << 20
	r.Samples = make([]Sample, 180)
	for i := range r.Samples {
		r.Samples[i] = Sample{Index: i, Warmup: i == 0, LatencyNS: 1000, CompleteNS: 4_000_000, Updates: 1}
	}
	r.Samples[0].CompleteNS += 30_000_000
	r.Summary = summarize(r.Samples)
	full := summarizeBy(r.Samples, func(s Sample) int64 { return s.CompleteNS })
	r.CompleteSummary = &full
	for _, ms := range []int{9844, 9845, 9846} {
		r.IntervalMS = ms
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := reviewDesktop(bytes.NewReader(raw), 179); ok != (ms < 9845) {
			t.Fatalf("interval %d accepted=%v", ms, ok)
		}
	}
}
