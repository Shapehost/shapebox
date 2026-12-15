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
	if len(args) != 2 || args[0] != "--check-terminal-receipt" {
		return 2
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 || n > maxSamples {
		return 2
	}
	report, ok := reviewTerminal(src, n)
	if !ok || json.NewEncoder(dst).Encode(report) != nil {
		return 1
	}
	return 0
}

type terminalRanks struct {
	Count int   `json:"count"`
	P50   int64 `json:"p50_ns"`
	P95   int64 `json:"p95_ns"`
	P99   int64 `json:"p99_ns"`
}

// Check consistency only. A receipt cannot authenticate a measurement or
// distinguish guest echo from unrelated output containing the same byte.
func reviewTerminal(src io.Reader, requested int) (terminalRanks, bool) {
	var none terminalRanks
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	var r Receipt
	if err != nil || len(raw) > limit || jsonv2.Unmarshal(raw, &r, jsonv2.RejectUnknownMembers(true)) != nil {
		return none, false
	}
	// Preserve the writer's exact numeric and optional fields. Zero-valued
	// index and warmup fields must be present even on the first sample.
	encoded, err := json.Marshal(r)
	actual, expected := jsontext.Value(raw), jsontext.Value(encoded)
	order := jsontext.ReorderRawObjects(true)
	if err != nil || actual.Format(order) != nil || expected.Format(order) != nil || !bytes.Equal(actual, expected) {
		return none, false
	}
	origin, err := url.Parse(r.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || r.Origin != "https://"+origin.Host ||
		!safeID.MatchString(r.Project) || !safeID.MatchString(r.Machine) || !safeID.MatchString(r.Session) ||
		r.Schema != Schema || r.Mode != "terminal" || !r.Completed || r.Stage != "done" || r.Error != "" ||
		r.Revoked != nil || r.Display != nil || r.CompleteSummary != nil || r.Method != terminalMethod ||
		!slices.Equal(r.Limitations, slices.Concat(commonLimits, terminalLimits)) ||
		r.Requested != requested || requested < 1 || requested > maxSamples || r.Warmup < 0 || r.Warmup > maxWarmup ||
		r.IntervalMS < 20 || r.IntervalMS > 10000 || len(r.Samples) != requested+r.Warmup {
		return none, false
	}
	if len(r.Client) != 4 || r.Client["clock"] != "monotonic" {
		return none, false
	}
	for _, k := range []string{"go", "os", "arch"} {
		if v, ok := r.Client[k].(string); !ok || v == "" {
			return none, false
		}
	}
	start, e1 := time.Parse(time.RFC3339Nano, r.StartedAt)
	finish, e2 := time.Parse(time.RFC3339Nano, r.FinishedAt)
	if e1 != nil || e2 != nil || start.IsZero() || finish.IsZero() {
		return none, false
	}
	// measure sleeps after every successful echo, including the last one.
	minimum := time.Duration(len(r.Samples)*r.IntervalMS) * time.Millisecond
	latencies := make([]int64, 0, requested)
	for i, s := range r.Samples {
		if s.Index != i || s.Warmup != (i < r.Warmup) || s.Polls < 1 || s.AckNS <= 0 || s.LastPollNS <= 0 ||
			s.LatencyNS <= 0 || s.LatencyNS > int64(5*time.Second) || s.AckNS > s.LatencyNS-s.LastPollNS ||
			s.CompleteNS != 0 || s.Updates != 0 {
			return none, false
		}
		minimum += time.Duration(s.LatencyNS)
		if !s.Warmup {
			latencies = append(latencies, s.LatencyNS)
		}
	}
	// Even the minimum must leave time for a final drain and close.
	// Only the wall window includes login before terminal creation.
	if minimum >= terminalLifetime || finish.Sub(start) < minimum || summarize(r.Samples) != r.Summary {
		return none, false
	}
	slices.Sort(latencies)
	return terminalRanks{Count: requested, P50: percentile(latencies, 50), P95: percentile(latencies, 95), P99: percentile(latencies, 99)}, true
}
