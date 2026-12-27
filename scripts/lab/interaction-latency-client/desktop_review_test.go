package main

import (
	"bytes"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReviewLoopbackDesktop(t *testing.T) {
	g, ca := newGateway(t)
	g.rfb.w, g.rfb.h = maxDesktopWidth, maxDesktopHeight
	g.rfb.noise = true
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
	// One far 2x2 rectangle and one 16x16 pointer update per move.
	// Exclude the full initial screen and the warmup move.
	const perMove = 2*(4+12) + (2*2+16*16)*4
	if got.Traffic == nil || got.Traffic.Updates != 8 || got.Traffic.Bytes != 4*perMove ||
		got.Traffic.ElapsedNS < int64(4*(desktopQuiet+20*time.Millisecond)) {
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
	if got, ok := reviewDesktop(bytes.NewReader(data), 100); !ok || got.Traffic != nil || got.Header != (latencyRanks{100, 50000, 95000, 99000}) || got.Complete != (latencyRanks{100, 150000, 195000, 199000}) {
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

func TestReviewDesktopTraffic(t *testing.T) {
	fixture := func() Receipt {
		r := desktopFixture()
		// 5.2 seconds warmup and 100 cycles totalling 18 seconds.
		// Include one extra empty update during the first settle.
		r.Samples[0].Cycle = &rfbCycle{5_200_000_000, 1, 18}
		for i := 1; i <= 100; i++ {
			r.Samples[i].Cycle = &rfbCycle{180_000_000, 1, 18}
		}
		r.Samples[1].Cycle.Updates++
		r.Samples[1].Cycle.Bytes += 4
		r.Display["updates"] = 103
		r.Display["bytes_read"] = r.Display["bytes_read"].(int) + 4
		return r
	}
	review := func(r Receipt) (desktopRanks, bool) {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return reviewDesktop(bytes.NewReader(data), 100)
	}
	// Increase the run-wide count too so only the per-update bound
	// distinguishes a full rectangle set from one extra aligned pixel.
	for _, extra := range []int64{0, 2} {
		r := fixture()
		c := r.Samples[2].Cycle
		maximum := int64(4) + 65535*(12+int64(640)*480*2)
		r.Display["bytes_read"] = int64(r.Display["bytes_read"].(int)) + maximum + extra - c.Bytes
		c.Bytes = maximum + extra
		if _, ok := review(r); ok != (extra == 0) {
			t.Fatalf("extra bytes %d accepted=%v", extra, ok)
		}
	}
	got, ok := review(fixture())
	if !ok || got.Traffic == nil || *got.Traffic != (rfbRates{rfbCycle{18e9, 101, 1804}, 101.0 / 18, 1804.0 / 18}) {
		t.Fatal(got.Traffic, ok)
	}
	for name, change := range map[string]func(*Receipt){
		"missing warmup cycle":   func(r *Receipt) { r.Samples[0].Cycle = nil },
		"missing measured cycle": func(r *Receipt) { r.Samples[1].Cycle = nil },
		"short quiet":            func(r *Receipt) { r.Samples[1].Cycle.ElapsedNS = 170e6 },
		"short receipt":          func(r *Receipt) { r.FinishedAt = "2026-12-16T00:00:23Z" },
		"oversized duration":     func(r *Receipt) { r.Samples[1].Cycle.ElapsedNS = 1<<63 - 1 },
		"extra update":           func(r *Receipt) { r.Samples[2].Cycle.Updates++ },
		"missing update":         func(r *Receipt) { r.Samples[1].Updates = 3 },
		"oversized updates":      func(r *Receipt) { r.Samples[1].Cycle.Updates = 1<<63 - 1 },
		"partial pixel": func(r *Receipt) {
			r.Display["bytes_read"] = r.Display["bytes_read"].(int) + 1
			r.Samples[1].Cycle.Bytes++
		},
		"short payload":       func(r *Receipt) { r.Samples[1].Cycle.Bytes-- },
		"missing setup bytes": func(r *Receipt) { r.Samples[1].Cycle.Bytes += 2 },
		"oversized bytes":     func(r *Receipt) { r.Samples[1].Cycle.Bytes = 1<<63 - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture()
			change(&r)
			if _, ok := review(r); ok {
				t.Fatal("invalid traffic accepted")
			}
		})
	}
}

// Exercise the live RFB parser, receipt writer and offline CLI with distinct
// WebSocket messages cutting through both headers and the last 16-bit pixel.
func TestReviewFragmentedDesktop(t *testing.T) {
	for _, name := range []string{"complete", "truncated"} {
		t.Run(name, func(t *testing.T) {
			g, ca := newGateway(t)
			g.rfb.bpp = 16
			g.rfb.noise, g.rfb.trailing = true, true
			const hit = 4 + 12 + 16*16*2
			const cycleBytes = (4 + 12 + 2*2*2) + hit + (4 + 12 + 3*3*2)
			hits := 0
			g.rfb.writeUpdate = func(c net.Conn, msg []byte) {
				c.Write([]byte{2}) // Bell contributes only to the whole stream.
				c.Write(msg[:2])
				c.Write(msg[2:9])
				c.Write(msg[9 : len(msg)-1])
				if len(msg) == hit {
					hits++
					// Setup, warmup, first measurement, then a short second hit.
					if name == "truncated" && hits == 4 {
						c.Close()
						return
					}
				}
				c.Write(msg[len(msg)-1:])
			}
			code, r, raw := runWith(t, g, ca, map[string]any{"mode": "desktop", "samples": 2, "warmup": 1})
			var out bytes.Buffer
			review := invoke([]string{"--check-desktop-receipt", "2"}, strings.NewReader(raw), &out)
			if r.Revoked == nil || !*r.Revoked {
				t.Fatal("missing session cleanup")
			}
			if name == "truncated" {
				if code != 1 || r.Completed || r.Stage != "measure" || len(r.Samples) != 2 || r.Summary.Count != 1 || review != 1 || out.Len() != 0 {
					t.Fatalf("truncated measurement: code=%d stage=%s measured=%d review=%d", code, r.Stage, r.Summary.Count, review)
				}
				return
			}
			var got desktopRanks
			if code != 0 || review != 0 || json.Unmarshal(out.Bytes(), &got) != nil || got.Traffic == nil || len(r.Samples) != 3 {
				t.Fatalf("fragmented measurement: code=%d stage=%s review=%d", code, r.Stage, review)
			}
			// Setup includes one pointer movement and a full screen. All 13
			// server updates have a Bell, excluded from every cycle.
			const streamBytes = 4*cycleBytes + 4 + 12 + 320*200*2 + 13
			if displayCount(r.Display, "bytes_read") != streamBytes || displayCount(r.Display, "updates") != 13 {
				t.Fatal(r.Display)
			}
			var elapsed int64
			for i, s := range r.Samples {
				if s.Warmup != (i == 0) || s.Updates != 2 || s.Cycle == nil || s.Cycle.Updates != 3 || s.Cycle.Bytes != cycleBytes || s.Cycle.ElapsedNS < s.CompleteNS+int64(desktopQuiet+20*time.Millisecond) {
					t.Fatalf("sample %d: %+v cycle=%+v", i, s, s.Cycle)
				}
				if i > 0 {
					elapsed += s.Cycle.ElapsedNS
				}
			}
			seconds := time.Duration(elapsed).Seconds()
			want := rfbRates{rfbCycle{elapsed, 6, 2 * cycleBytes}, 6 / seconds, 2 * cycleBytes / seconds}
			if *got.Traffic != want || got.Header.Count != 2 || got.Complete.Count != 2 {
				t.Fatal(out.String())
			}
			t.Logf("synthetic loopback review %s", out.Bytes())
		})
	}
}
