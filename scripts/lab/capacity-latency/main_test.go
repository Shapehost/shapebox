package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/soak"
)

// Exercise the actual exposition, parser, recorder and report format. The
// times, successful events and overflow requests are entirely synthetic.
func fixture(t *testing.T, change func(*soak.RunInfo, *soak.Report)) string {
	t.Helper()
	return recording(t, change, nil)
}

func recording(t *testing.T, change func(*soak.RunInfo, *soak.Report), edit func([]soak.Sample, []soak.Event)) string {
	t.Helper()
	dir := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	recorder, err := soak.OpenRecorder(dir)
	check(err)
	start := time.Unix(1000, 0).UTC()
	info := soak.RunInfo{RecordVersion: 1, RunID: "PRIVATE", Started: start, SteadyStart: start.Add(time.Second),
		DrainStart: start.Add(3 * time.Minute), Finished: start.Add(5 * time.Minute), Duration: soak.Duration{Duration: 2 * time.Minute},
		Targets: []string{"cp"}, Records: make(soak.RecordManifest)}
	registry := metrics.NewRegistry(100)
	h := registry.MustHistogram(metrics.Opts{Name: family, Help: "Synthetic HTTP observations.", Labels: []string{"route_class"}, MaxSeries: 3}, metrics.LatencyBuckets)
	var samples []soak.Sample
	record := func(phase string, offset time.Duration) {
		var b bytes.Buffer
		_, err := registry.WriteTo(&b)
		check(err)
		exp, err := metrics.ParseText(&b)
		check(err)
		sample := soak.Sample{Time: start.Add(offset), Target: "cp", OK: true, Phase: phase, Values: map[string]float64{}}
		for _, v := range exp.Samples {
			sample.Values[v.Key()] = v.Value
		}
		samples = append(samples, sample)
	}
	for range 500 {
		h.With("project").Observe(0.001)
	}
	record(soak.PhaseBaseline, 0)
	for range 95 {
		h.With("project").Observe(0.4)
	}
	record(soak.PhaseSteady, 2*time.Second)
	for range 3 {
		h.With("project").Observe(2)
	}
	for range 2 {
		h.With("project").Observe(31)
	}
	h.With("auth").Observe(29)
	record(soak.PhaseFinal, 4*time.Minute)
	events := []soak.Event{{Action: "create", Operation: "PRIVATE", Outcome: "failure", Seconds: 120},
		{Action: "resume", Operation: "PRIVATE", Outcome: "success", Seconds: 1.5}}
	for n := 100; n > 0; n-- {
		events = append(events, soak.Event{Action: "create", Outcome: "success", Seconds: float64(n)})
	}
	// Keep cleanup outside the latency sample. Each successful create
	// and the resumed machine have their own harness-local identity.
	for i := range events {
		events[i].Phase, events[i].Time = soak.PhaseSteady, start.Add(150*time.Second)
		if events[i].Outcome == "success" {
			label := fmt.Sprintf("m%05d", i)
			events[i].Machine = label
			events = append(events, soak.Event{Time: info.DrainStart.Add(time.Second), Phase: soak.PhaseDrain, Action: "drain_delete", Machine: label, Outcome: "success", Seconds: 1})
		}
	}
	if edit != nil {
		edit(samples, events)
	}
	for _, s := range samples {
		check(recorder.Sample(s))
	}
	for _, e := range events {
		check(recorder.Event(e))
	}
	check(recorder.Close())
	for _, name := range []string{soak.EventsFile, soak.SamplesFile, soak.StreamsFile} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if name != soak.StreamsFile {
			check(err)
		}
		digest := sha256.Sum256(raw)
		info.Records[name] = soak.RecordSummary{Rows: int64(bytes.Count(raw, []byte("\n"))), SHA256: hex.EncodeToString(digest[:])}
	}
	writeInfo := func() {
		raw, err := json.Marshal(info)
		check(err)
		check(os.WriteFile(filepath.Join(dir, soak.RunFile), raw, 0600))
	}
	writeInfo()
	report, err := soak.BuildReport(dir)
	check(err)
	if change != nil {
		change(&info, &report)
		writeInfo()
	}
	check(soak.WriteReport(dir, report))
	return dir
}

func TestLatencyAppendix(t *testing.T) {
	dir := fixture(t, nil)
	got, err := measure(dir, "cp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Client) != 3 || got.Client[0].Count != 100 || *got.Client[0].P95 != 95 || *got.Client[0].P99 != 99 ||
		got.Client[1].Count != 0 || got.Client[1].P95 != nil || got.Client[1].P99 != nil ||
		got.Client[2].Count != 1 || *got.Client[2].P95 != 1.5 || *got.Client[2].P99 != 1.5 {
		t.Fatal("wrong successful event ranks")
	}
	if len(got.Server) != 2 || got.LastBucket != 30 || got.Server[0].Name != "auth" || *got.Server[0].P99 != 30 ||
		got.Server[1].Name != "project" || got.Server[1].Count != 100 || *got.Server[1].P95 != 0.5 || got.Server[1].P99 != nil {
		t.Fatal("missing baseline subtraction or +Inf treated as bounded")
	}
	raw, err := json.Marshal(got)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE")) {
		t.Fatal("unsafe output")
	}
	if _, err = measure(dir, "other"); err == nil {
		t.Fatal("wrong target accepted")
	}
	for _, name := range []string{soak.EventsFile, soak.SamplesFile} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append([]byte(" "), data...), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = measure(dir, "cp"); err == nil {
			t.Fatal("changed records accepted", name)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLatencyRefusesMismatch(t *testing.T) {
	for name, change := range map[string]func(*soak.RunInfo, *soak.Report){
		"interrupted":           func(i *soak.RunInfo, r *soak.Report) { i.Interrupted = true },
		"truncated":             func(i *soak.RunInfo, r *soak.Report) { i.Duration.Duration = time.Hour },
		"legacy":                func(i *soak.RunInfo, r *soak.Report) { i.RecordVersion = 0; i.Records = nil },
		"other run":             func(i *soak.RunInfo, r *soak.Report) { r.RunID = "other" },
		"action count":          func(i *soak.RunInfo, r *soak.Report) { r.Actions[0].Count++ },
		"steady duration":       func(i *soak.RunInfo, r *soak.Report) { r.SteadySeconds++ },
		"sample counts":         func(i *soak.RunInfo, r *soak.Report) { r.Samples[soak.PhaseFinal]++ },
		"missing steady target": func(i *soak.RunInfo, r *soak.Report) { i.Targets = append(i.Targets, "node") },
		"duplicate target":      func(i *soak.RunInfo, r *soak.Report) { i.Targets = append(i.Targets, "cp") },
		"p99":                   func(i *soak.RunInfo, r *soak.Report) { r.Latencies[0].P99 = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			got, err := measure(fixture(t, change), "cp")
			if err == nil || got.Client != nil || got.Server != nil {
				t.Fatal("partial evidence")
			}
		})
	}
}

func TestInvalidHistogram(t *testing.T) {
	sample := func(phase string, n float64) soak.Sample {
		values := map[string]float64{family + `_sum{route_class="auth"}`: 0.001 * n, family + `_count{route_class="auth"}`: n, family + `_bucket{le="+Inf",route_class="auth"}`: n}
		for _, b := range []string{"0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30"} {
			values[family+`_bucket{le="`+b+`",route_class="auth"}`] = n
		}
		return soak.Sample{Target: "cp", OK: true, Phase: phase, Values: values}
	}
	for _, tc := range []string{"sum without request", "reset", "fractional", "missing", "disappeared", "bad count", "decreasing delta", "no final", "zero"} {
		t.Run(tc, func(t *testing.T) {
			first, mid, last := sample("baseline", 2), sample("steady", 3), sample("final", 5)
			key := family + `_bucket{le="1",route_class="auth"}`
			switch tc {
			case "sum without request":
				mid = sample("steady", 2)
				mid.Values[family+`_sum{route_class="auth"}`] = 0.003
			case "reset":
				mid = sample("steady", 1)
			case "fractional":
				mid = sample("steady", 3.5)
			case "missing":
				delete(mid.Values, key)
			case "disappeared":
				mid.Values = nil
			case "bad count":
				mid.Values[family+`_count{route_class="auth"}`] = 4
			case "decreasing delta":
				mid.Values[key] = 4
			case "no final":
				last.OK = false
			case "zero":
				first = sample("baseline", 5)
				mid = sample("steady", 5)
			}
			if rows, err := server([]soak.Sample{first, mid, last}, "cp"); err == nil || rows != nil {
				t.Fatal("accepted invalid histogram")
			}
		})
	}
}

// Keep the file digests, row counts and action and histogram aggregates
// consistent. These failures require checking the underlying observations.
func TestRefuseInvalidObservations(t *testing.T) {
	for name, edit := range map[string]func([]soak.Sample, []soak.Event){
		// Keep each sum finite and monotone, including the endpoints.
		"sum above finite buckets":     func(s []soak.Sample, _ []soak.Event) { s[1].Values[family+`_sum{route_class="project"}`] = 60 },
		"sum below finite buckets":     func(s []soak.Sample, _ []soak.Event) { s[1].Values[family+`_sum{route_class="project"}`] = 1 },
		"overflow too small":           func(s []soak.Sample, _ []soak.Event) { s[2].Values[family+`_sum{route_class="project"}`] = 45 },
		"first appearance above limit": func(s []soak.Sample, _ []soak.Event) { s[2].Values[family+`_sum{route_class="auth"}`] = 31 },
		"late baseline":                func(s []soak.Sample, _ []soak.Event) { s[0].Time = s[1].Time },
		"before drain":                 func(s []soak.Sample, _ []soak.Event) { s[2].Time = s[1].Time },
		"after finish":                 func(s []soak.Sample, _ []soak.Event) { s[2].Time = s[2].Time.Add(time.Hour) },
		"empty baseline":               func(s []soak.Sample, _ []soak.Event) { s[0].Values = nil },
		"missing sum":                  func(s []soak.Sample, _ []soak.Event) { delete(s[1].Values, family+`_sum{route_class="project"}`) },
		"sum reset":                    func(s []soak.Sample, _ []soak.Event) { s[2].Values[family+`_sum{route_class="project"}`] = 0 },
		"orphan stream event":          func(_ []soak.Sample, e []soak.Event) { e[1].Action = "stream_terminal" },
		"after workload":               func(s []soak.Sample, e []soak.Event) { e[1].Time = s[2].Time },
		"impossible elapsed":           func(_ []soak.Sample, e []soak.Event) { e[1].Seconds = 600 },
		"action before steady start":   func(_ []soak.Sample, e []soak.Event) { e[1].Seconds = 150 },
		"successful action with error": func(_ []soak.Sample, e []soak.Event) { e[1].Error = "timeout" },
		"successful scrape with error": func(s []soak.Sample, _ []soak.Event) { s[1].Error = "status" },
		"non-lifecycle success with error": func(_ []soak.Sample, e []soak.Event) {
			e[1].Action, e[1].Error = "exec", "timeout"
		},
		"cleanup outside drain": func(_ []soak.Sample, e []soak.Event) {
			e[1].Action, e[1].Phase = "drain_delete", soak.PhaseDrain
		},
		"wrong action phase": func(_ []soak.Sample, e []soak.Event) { e[1].Phase = soak.PhaseDrain },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := measure(recording(t, nil, edit), "cp"); err == nil {
				t.Fatal("accepted inconsistent evidence")
			}
		})
	}
}

// A transient series may disappear before the final scrape and never
// appear in the endpoint aggregates. Check the original recording too.
func TestTransientHTTPSeries(t *testing.T) {
	for name, extra := range map[string]string{
		"unknown route":   family + `_count{route_class="PRIVATE"}`,
		"streaming route": family + `_sum{route_class="events"}`,
		"extra label":     family + `_sum{route_class="project",tenant="PRIVATE"}`,
		"unknown bound":   family + `_bucket{le="3",route_class="project"}`,
		"unlabeled count": family + "_count",
	} {
		t.Run(name, func(t *testing.T) {
			dir := recording(t, nil, func(samples []soak.Sample, _ []soak.Event) {
				samples[1].Values[extra] = 1
			})
			if got, err := measure(dir, "cp"); err != badHistogram || got.Server != nil || got.Client != nil {
				t.Fatal("expected a bounded refusal with no appendix", err)
			}
		})
	}
	dir := recording(t, nil, func(samples []soak.Sample, _ []soak.Event) {
		samples[1].Values[family+"_other_count"] = 1
	})
	if _, err := measure(dir, "cp"); err != nil {
		t.Fatal("unrelated metric rejected", err)
	}
}

func TestSumRoundingAtBucketBoundary(t *testing.T) {
	// Repeated increments at a finite upper bound need not equal n*bound.
	before := 1e6
	after := before
	for range 10000 {
		after += 0.1
	}
	if after == before+1000 || !plausibleSum(before, after, 10000, 500, 1000) {
		t.Fatal("valid cumulative rounding refused")
	}
	if plausibleSum(before, after+1, 10000, 500, 1000) {
		t.Fatal("excess duration accepted")
	}
}

func TestScrapeOrderIncludesFailuresAndOtherTargets(t *testing.T) {
	start := time.Unix(1000, 0).UTC()
	info := soak.RunInfo{Started: start, Duration: soak.Duration{Duration: 50 * time.Second}, SteadyStart: start.Add(time.Second),
		DrainStart: start.Add(time.Minute), Finished: start.Add(2 * time.Minute), Targets: []string{"cp", "node"}}
	ok := soak.Sample{Target: "cp", Phase: soak.PhaseSteady, OK: true, Time: start.Add(3 * time.Second), Values: map[string]float64{"gauge": 1}}
	node := ok
	node.Target, node.Time = "node", start.Add(2*time.Second)
	events := []soak.Event{{Action: "exec", Outcome: "success", Phase: soak.PhaseSteady, Time: ok.Time}}
	if observed(info, []soak.Sample{ok, node}, nil, "cp") {
		t.Fatal("accepted a run without workload events")
	}
	late := ok
	late.Time = info.DrainStart.Add(time.Nanosecond)
	if !observed(info, []soak.Sample{ok, node, late}, events, "cp") {
		t.Fatal("late request from a steady batch invalidated a covered run")
	}
	if observed(info, []soak.Sample{node, late}, events, "cp") {
		t.Fatal("late request substituted for missing steady coverage")
	}
	for _, target := range info.Targets {
		failed := soak.Sample{Target: target, Phase: soak.PhaseSteady, Time: start.Add(4 * time.Second), Error: "status"}
		if !observed(info, []soak.Sample{ok, node, failed}, events, "cp") {
			t.Fatal("valid interleaving with a failed scrape rejected", target)
		}
		if observed(info, []soak.Sample{failed, ok, node}, events, "cp") {
			t.Fatal("ignored out-of-order failed scrape", target)
		}
		final := soak.Sample{Target: target, Phase: soak.PhaseFinal, Time: info.DrainStart, Error: "status"}
		early := final
		early.Time = info.DrainStart.Add(-time.Nanosecond)
		if observed(info, []soak.Sample{ok, node, early}, events, "cp") {
			t.Fatal("accepted failed final scrape before drain", target)
		}
		drain := final
		drain.Phase, drain.Time = soak.PhaseDrain, info.Finished
		if observed(info, []soak.Sample{ok, node, final, drain}, events, "cp") {
			t.Fatal("accepted a phase regression", target)
		}
	}
}
