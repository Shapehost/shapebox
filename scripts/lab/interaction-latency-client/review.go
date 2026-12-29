package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// Supplying arguments must never fall back to a live measurement.
func invoke(args []string, src io.Reader, dst io.Writer) int {
	if len(args) == 0 {
		return run(src, dst)
	}
	if len(args) != 2 || (args[0] != "--check-terminal-receipt" && args[0] != "--check-desktop-receipt") {
		return 2
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 || n > maxSamples {
		return 2
	}
	var report any
	var ok bool
	if args[0] == "--check-desktop-receipt" {
		report, ok = reviewDesktop(src, n)
	} else {
		report, ok = reviewTerminal(src, n)
	}
	if !ok || json.NewEncoder(dst).Encode(report) != nil {
		return 1
	}
	return 0
}

type latencyRanks struct {
	Count int   `json:"count"`
	P50   int64 `json:"p50_ns"`
	P95   int64 `json:"p95_ns"`
	P99   int64 `json:"p99_ns"`
}

func readReceipt(src io.Reader, requested int, mode string) (*Receipt, time.Duration, bool) {
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	var r Receipt
	if err != nil || len(raw) > limit || jsonv2.Unmarshal(raw, &r, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, 0, false
	}
	// Preserve the writer's exact numeric and optional fields. Zero-valued
	// index and warmup fields must be present even on the first sample.
	encoded, err := json.Marshal(r)
	actual, expected := jsontext.Value(raw), jsontext.Value(encoded)
	order := jsontext.ReorderRawObjects(true)
	if err != nil || actual.Format(order) != nil || expected.Format(order) != nil || !bytes.Equal(actual, expected) {
		return nil, 0, false
	}
	origin, err := url.Parse(r.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || r.Origin != "https://"+origin.Host ||
		!safeID.MatchString(r.Project) || !safeID.MatchString(r.Machine) || !safeID.MatchString(r.Session) ||
		r.Schema != Schema || r.Mode != mode || !r.Completed || r.Stage != "done" || r.Error != "" ||
		r.Requested != requested || requested < 1 || requested > maxSamples || r.Warmup < 0 || r.Warmup > maxWarmup ||
		r.IntervalMS < 20 || r.IntervalMS > 10000 || len(r.Samples) != requested+r.Warmup {
		return nil, 0, false
	}
	if len(r.Client) != 4 || r.Client["clock"] != "monotonic" {
		return nil, 0, false
	}
	for _, k := range []string{"go", "os", "arch"} {
		if v, ok := r.Client[k].(string); !ok || v == "" {
			return nil, 0, false
		}
	}
	start, e1 := time.Parse(time.RFC3339Nano, r.StartedAt)
	finish, e2 := time.Parse(time.RFC3339Nano, r.FinishedAt)
	if e1 != nil || e2 != nil || start.IsZero() || finish.IsZero() {
		return nil, 0, false
	}
	if summarize(r.Samples) != r.Summary {
		return nil, 0, false
	}
	return &r, finish.Sub(start), true
}

func ranks(values []int64) latencyRanks {
	slices.Sort(values)
	return latencyRanks{Count: len(values), P50: percentile(values, 50), P95: percentile(values, 95), P99: percentile(values, 99)}
}

// Check consistency only. A receipt cannot authenticate a measurement or
// distinguish guest echo from unrelated output containing the same byte.
func reviewTerminal(src io.Reader, requested int) (latencyRanks, bool) {
	var none latencyRanks
	r, elapsed, ok := readReceipt(src, requested, "terminal")
	if !ok || r.Revoked != nil || r.Display != nil || r.CompleteSummary != nil || r.Method != terminalMethod ||
		!slices.Equal(r.Limitations, slices.Concat(commonLimits, terminalLimits)) {
		return none, false
	}
	// measure sleeps after every successful echo, including the last one.
	minimum := time.Duration(len(r.Samples)*r.IntervalMS) * time.Millisecond
	latencies := make([]int64, 0, requested)
	for i, s := range r.Samples {
		if s.Index != i || s.Warmup != (i < r.Warmup) || s.Polls < 1 || s.AckNS <= 0 || s.LastPollNS <= 0 ||
			s.LatencyNS <= 0 || s.LatencyNS > int64(5*time.Second) || s.AckNS > s.LatencyNS-s.LastPollNS ||
			s.CompleteNS != 0 || s.Updates != 0 || s.Cycle != nil {
			return none, false
		}
		minimum += time.Duration(s.LatencyNS)
		if !s.Warmup {
			latencies = append(latencies, s.LatencyNS)
		}
	}
	// Even the minimum must leave time for a final drain and close.
	// Only the wall window includes login before terminal creation.
	if minimum >= terminalLifetime || elapsed < minimum {
		return none, false
	}
	return ranks(latencies), true
}

type desktopRanks struct {
	Header   latencyRanks `json:"header"`
	Complete latencyRanks `json:"complete"`
	Traffic  *rfbRates    `json:"rfb_traffic,omitempty"`
}

type rfbRates struct {
	rfbCycle
	UpdatesPerSecond float64 `json:"updates_per_second"`
	BytesPerSecond   float64 `json:"update_bytes_per_second"`
}

// JSON numbers in Display decode as float64. Reject fractional counts and
// values outside the range where integers are represented exactly.
func displayCount(d map[string]any, key string) int64 {
	n, ok := d[key].(float64)
	if !ok || n < 1 || n > 1<<53-1 || n != float64(int64(n)) {
		return 0
	}
	return int64(n)
}

func reviewDesktop(src io.Reader, requested int) (desktopRanks, bool) {
	var none desktopRanks
	r, elapsed, ok := readReceipt(src, requested, "desktop")
	if !ok || r.Revoked == nil || !*r.Revoked || len(r.Display) != 5 || r.Method != desktopMethod ||
		!slices.Equal(r.Limitations, slices.Concat(commonLimits, desktopLimits)) || r.CompleteSummary == nil ||
		*r.CompleteSummary != summarizeBy(r.Samples, func(s Sample) int64 { return s.CompleteNS }) {
		return none, false
	}
	width, height := displayCount(r.Display, "width"), displayCount(r.Display, "height")
	bpp := displayCount(r.Display, "bits_per_pixel")
	updates := displayCount(r.Display, "updates")
	if width < minDesktopWidth || width > maxDesktopWidth || height < 1 || height > maxDesktopHeight || (bpp != 8 && bpp != 16 && bpp != 32) {
		return none, false
	}

	// One full initial frame plus a nonempty raw rectangle per pointer hit.
	// Extra updates can be empty, but each still carries a four-byte header.
	n := int64(len(r.Samples))
	// A Raw update has a four-byte header and a uint16 rectangle
	// count. Even overlapping rectangles cannot exceed the screen each.
	maxUpdate := 4 + 65535*(12+width*height*(bpp/8))
	minimumBytes := width*height*(bpp/8) + 12 + n*(12+bpp/8) + 4*updates
	if displayCount(r.Display, "bytes_read") < minimumBytes {
		return none, false
	}
	// Legacy receipts can support latency ranks alone. Never infer
	// rates from the run-wide counters or mix sample formats.
	var traffic *rfbRates
	if r.Samples[0].Cycle != nil {
		traffic = &rfbRates{}
	}
	remainingBytes := displayCount(r.Display, "bytes_read") - width*height*(bpp/8) - 12
	remaining := updates
	minimum := desktopQuiet // initial settle
	headers, complete := make([]int64, 0, requested), make([]int64, 0, requested)
	for i, s := range r.Samples {
		if s.Index != i || s.Warmup != (i < r.Warmup) || s.AckNS != 0 || s.Polls != 0 || s.LastPollNS != 0 ||
			s.Updates < 1 || int64(s.Updates) >= remaining || s.LatencyNS <= 0 || s.CompleteNS < s.LatencyNS || s.CompleteNS > int64(5*time.Second) {
			return none, false
		}
		cycleMinimum := time.Duration(s.CompleteNS) + time.Duration(r.IntervalMS)*time.Millisecond + desktopQuiet
		if (s.Cycle != nil) != (traffic != nil) {
			return none, false
		}
		if c := s.Cycle; c != nil {
			if c.Updates < int64(s.Updates) || c.Updates >= remaining ||
				c.Bytes < 4*c.Updates+12+bpp/8 || c.Bytes > remainingBytes || c.Bytes%(bpp/8) != 0 ||
				(c.Bytes-1)/maxUpdate >= c.Updates ||
				c.ElapsedNS < int64(cycleMinimum) || c.ElapsedNS >= int64(30*time.Minute) {
				return none, false
			}
			remaining -= c.Updates
			remainingBytes -= c.Bytes
			minimum += time.Duration(c.ElapsedNS)
			if !s.Warmup {
				traffic.ElapsedNS += c.ElapsedNS
				traffic.Updates += c.Updates
				traffic.Bytes += c.Bytes
			}
		} else {
			remaining -= int64(s.Updates)
			minimum += cycleMinimum
		}
		if !s.Warmup {
			headers = append(headers, s.LatencyNS)
			complete = append(complete, s.CompleteNS)
		}
	}
	// Desktop sessions expire no later than 30 minutes from creation.
	// Include the last quiet window, but not login or revocation.
	if minimum >= 30*time.Minute || elapsed < minimum {
		return none, false
	}
	if traffic != nil {
		if remainingBytes < 4*remaining {
			return none, false
		}
		seconds := time.Duration(traffic.ElapsedNS).Seconds()
		traffic.UpdatesPerSecond = float64(traffic.Updates) / seconds
		traffic.BytesPerSecond = float64(traffic.Bytes) / seconds
	}
	return desktopRanks{Header: ranks(headers), Complete: ranks(complete), Traffic: traffic}, true
}
