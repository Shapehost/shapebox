// Offline LW7 latency appendix for a single tenant. Never emit raw events,
// IDs, arbitrary labels or paths. The proposal still needs separate review.
package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/soak"
)

const family = "shapebox_http_request_duration_seconds"

// The control plane excludes the events and websocket streaming classes.
var routes = []string{"admin", "auth", "health", "node", "other", "project", "static"}
var actions = []string{"create", "suspend", "resume"}

type latency struct {
	Name  string   `json:"name"`
	Count int64    `json:"count"`
	P95   *float64 `json:"p95_seconds"`
	P99   *float64 `json:"p99_seconds"`
}

type appendix struct {
	Client     []latency `json:"successful_client_events"`
	Server     []latency `json:"http_bucket_upper_bounds"`
	LastBucket float64   `json:"last_finite_bucket_seconds"`
}

var invalid = errors.New("incomplete or inconsistent latency records")
var badHistogram = errors.New("missing, reset or inconsistent HTTP histogram")

func rank(n, p int64) int64 { return (n*p + 99) / 100 }

func clients(info soak.RunInfo, events []soak.Event) ([]latency, error) {
	var out []latency
	for _, action := range actions {
		var seconds []float64
		for _, e := range events {
			if e.Action != action {
				continue
			}
			if e.Phase != soak.PhaseSteady || e.Time.Before(info.SteadyStart) || e.Time.After(info.DrainStart) ||
				e.Seconds < 0 || e.Seconds > e.Time.Sub(info.SteadyStart).Seconds() ||
				(e.Outcome != "failure" && (e.Outcome != "success" || e.Error != "")) {
				return nil, invalid
			}
			if e.Outcome == "success" {
				seconds = append(seconds, e.Seconds)
			}
		}
		slices.Sort(seconds)
		n := int64(len(seconds))
		item := latency{Name: action, Count: n}
		if n > 0 {
			item.P95 = &seconds[rank(n, 95)-1]
			item.P99 = &seconds[rank(n, 99)-1]
		}
		out = append(out, item)
	}
	return out, nil
}

// Match the harness's first successful baseline to last successful scrape.
// Verify each adjacent delta before subtracting the endpoints. A series may
// first appear after baseline, but cannot disappear or reset mid-run.
func server(samples []soak.Sample, target string) ([]latency, error) {
	var window []soak.Sample
	for _, s := range samples {
		if s.OK && s.Target == target {
			window = append(window, s)
		}
	}
	if len(window) < 2 || window[0].Phase != soak.PhaseBaseline || window[len(window)-1].Phase != soak.PhaseFinal {
		return nil, badHistogram
	}
	allowed := make(map[string]bool)
	var out []latency
	for _, route := range routes {
		count, sum, buckets := routeKeys(route)
		allowed[count], allowed[sum] = true, true
		for _, k := range buckets {
			allowed[k] = true
		}
		item, err := routeLatency(window, route, count, sum, buckets)
		if err != nil {
			return nil, err
		}
		if item.Count > 0 {
			out = append(out, item)
		}
	}
	// Endpoint summaries omit series present only during an intermediate
	// scrape. Require the exact histogram schema throughout the window.
	for _, s := range window {
		for key := range s.Values {
			name, _, _ := strings.Cut(key, "{")
			switch name {
			case family, family + "_bucket", family + "_count", family + "_sum":
				if !allowed[key] {
					return nil, badHistogram
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, badHistogram
	}
	return out, nil
}

func routeKeys(route string) (string, string, []string) {
	labels := map[string]string{"route_class": route}
	countKey := metrics.SeriesKey(family+"_count", labels)
	sumKey := metrics.SeriesKey(family+"_sum", labels)
	keys := make([]string, 0, len(metrics.LatencyBuckets)+1)
	for _, bound := range metrics.LatencyBuckets {
		labels["le"] = strconv.FormatFloat(bound, 'g', -1, 64)
		keys = append(keys, metrics.SeriesKey(family+"_bucket", labels))
	}
	labels["le"] = "+Inf"
	keys = append(keys, metrics.SeriesKey(family+"_bucket", labels))
	return countKey, sumKey, keys
}

func routeLatency(window []soak.Sample, route, countKey, sumKey string, keys []string) (latency, error) {
	var empty latency
	var previousSum float64
	base, prev := make([]int64, len(keys)), make([]int64, len(keys))
	seen := false
	for i, s := range window {
		count, ok := s.Values[countKey]
		sum, hasSum := s.Values[sumKey]
		if !ok {
			if seen || hasSum {
				return empty, badHistogram
			}
			for _, k := range keys {
				if _, exists := s.Values[k]; exists {
					return empty, badHistogram
				}
			}
			continue
		}
		if !hasSum || math.IsNaN(sum) || math.IsInf(sum, 0) || sum < previousSum {
			return empty, badHistogram
		}
		seen = true
		var delta int64
		var lower, upper float64
		for j, k := range keys {
			v, ok := s.Values[k]
			if !ok || v < 0 || v >= 1<<53 || math.Trunc(v) != v || int64(v)-prev[j] < delta {
				return empty, badHistogram
			}
			// Successive cumulative deltas recover the observations
			// in this bucket alone, including the open-ended last one.
			next := int64(v) - prev[j]
			added := float64(next - delta)
			if j > 0 {
				lower += added * metrics.LatencyBuckets[j-1]
			}
			if j < len(metrics.LatencyBuckets) {
				upper += added * metrics.LatencyBuckets[j]
			} else if added > 0 {
				upper = math.Inf(1)
			}
			delta = next
			prev[j] = int64(v)
			if i == 0 {
				base[j] = prev[j]
			}
		}
		if float64(prev[len(prev)-1]) != count || !plausibleSum(previousSum, sum, delta, lower, upper) {
			return empty, badHistogram
		}
		previousSum = sum
	}
	last := len(prev) - 1
	n := prev[last] - base[last]
	if n == 0 {
		return empty, nil
	}
	bound := func(p int64) *float64 {
		for j, v := range metrics.LatencyBuckets {
			if prev[j]-base[j] >= rank(n, p) {
				return &v
			}
		}
		// The rank falls in +Inf. There is no finite upper bound.
		return nil
	}
	return latency{Name: route, Count: n, P95: bound(95), P99: bound(99)}, nil
}

// The histogram adds nonnegative durations to a float64 sum. Allow a
// rounding unit at the final sum per observation, plus rounding for the
// weighted bucket endpoints. An idle series cannot change its sum.
func plausibleSum(before, after float64, n int64, lower, upper float64) bool {
	if n == 0 {
		return before == after
	}
	ulp := after - math.Nextafter(after, 0)
	tolerance := ulp * (float64(n) + 2*float64(len(metrics.LatencyBuckets)) + 2)
	elapsed := after - before
	return elapsed+tolerance >= lower && elapsed-tolerance <= upper
}

// Compare the recorded fields before any omitted or null numeric field
// can become a Go zero. Ignore whitespace and object key order, retaining
// the writer's numeric representation without rounding through float64.
func sameJSON(actual any, recorded jsontext.Value) bool {
	b, err := json.Marshal(actual)
	expected := jsontext.Value(b)
	order := jsontext.ReorderRawObjects(true)
	return err == nil && expected.Format(order) == nil && recorded.Format(order) == nil && bytes.Equal(expected, recorded)
}

// Per-target scrapes are serialized. Different targets can finish in any
// order. Require a real steady observation for every configured target,
// as recorded_run does, and bracket the chosen HTTP window with the run.
func observed(info soak.RunInfo, samples []soak.Sample, target string) bool {
	type cursor struct {
		last   time.Time
		phase  int
		steady bool
	}
	byTarget := make(map[string]*cursor)
	for _, name := range info.Targets {
		if byTarget[name] != nil || name == "" {
			return false
		}
		byTarget[name] = &cursor{last: info.Started}
	}
	// A failed scrape still occupies a position in the target's sequence.
	phases := map[string]int{soak.PhaseBaseline: 1, soak.PhaseSteady: 2, soak.PhaseDrain: 3, soak.PhaseFinal: 4}
	for _, s := range samples {
		c := byTarget[s.Target]
		phase := phases[s.Phase]
		if c == nil || phase == 0 || phase < c.phase || s.Time.Before(c.last) || s.Time.After(info.Finished) ||
			(s.OK && s.Error != "") {
			return false
		}
		c.last, c.phase = s.Time, phase
		if s.Phase == soak.PhaseBaseline && s.Time.After(info.SteadyStart) ||
			s.Phase != soak.PhaseBaseline && s.Time.Before(info.SteadyStart) {
			return false
		}
		if !s.OK {
			continue
		}
		if s.Phase == soak.PhaseSteady && len(s.Values) > 0 && !s.Time.After(info.DrainStart) {
			c.steady = true
		}
		if s.Target == target && (len(s.Values) == 0 ||
			s.Phase == soak.PhaseSteady && s.Time.After(info.DrainStart) ||
			(s.Phase == soak.PhaseDrain || s.Phase == soak.PhaseFinal) && s.Time.Before(info.DrainStart)) {
			return false
		}
	}
	for _, c := range byTarget {
		if !c.steady {
			return false
		}
	}
	return byTarget[target] != nil
}

func measure(dir, target string) (appendix, error) {
	var empty appendix
	var info soak.RunInfo
	var report struct {
		soak.Report
		SteadySeconds jsontext.Value `json:"steady_seconds"`
		Samples       jsontext.Value `json:"samples_by_phase"`
		Actions       jsontext.Value `json:"actions"`
		Latencies     jsontext.Value `json:"latencies"`
	}
	read := func(name string, v any) bool {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		return err == nil && jsonv2.Unmarshal(raw, v, json.FormatDurationAsNano(true)) == nil
	}
	if !read(soak.RunFile, &info) || !read(soak.ReportJSON, &report) ||
		info.RecordVersion != 1 || len(info.Records) != 3 || info.RunID == "" || report.RunID != info.RunID ||
		!report.Started.Equal(info.Started) || !report.Finished.Equal(info.Finished) ||
		info.Started.IsZero() || info.SteadyStart.Before(info.Started) || info.DrainStart.Before(info.SteadyStart) ||
		info.Duration.Duration <= 0 || info.DrainStart.Sub(info.SteadyStart) < info.Duration.Duration ||
		info.Finished.Before(info.DrainStart) || info.Interrupted || !slices.Contains(info.Targets, target) {
		return empty, invalid
	}
	samples, err := soak.ReadSamples(dir, info.Records)
	if err != nil || !observed(info, samples, target) {
		return empty, invalid
	}
	events, err := soak.ReadEvents(dir, info.Records)
	if err != nil {
		return empty, invalid
	}
	if _, err = soak.ReadStreams(dir, info.Records); err != nil {
		return empty, invalid
	}
	actual := soak.Evaluate(info, samples, events)
	if !sameJSON(actual.SteadySeconds, report.SteadySeconds) || !sameJSON(actual.Samples, report.Samples) ||
		!sameJSON(actual.Actions, report.Actions) || !sameJSON(actual.Latencies, report.Latencies) {
		return empty, invalid
	}
	for _, l := range actual.Latencies {
		if l.Target == target && l.Family == family && (len(l.Labels) != 1 || !slices.Contains(routes, l.Labels["route_class"])) {
			return empty, badHistogram
		}
	}
	client, err := clients(info, events)
	if err != nil {
		return empty, err
	}
	http, err := server(samples, target)
	if err != nil {
		return empty, err
	}
	return appendix{Client: client, Server: http, LastBucket: metrics.LatencyBuckets[len(metrics.LatencyBuckets)-1]}, nil
}

func main() {
	dir := flag.String("run", "", "one private LW7 tenant output directory")
	target := flag.String("control-plane-target", "control-plane", "control-plane scrape target")
	flag.Parse()
	if *dir == "" || strings.TrimSpace(*target) == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	out, err := measure(*dir, *target)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil {
		os.Exit(2)
	}
}
