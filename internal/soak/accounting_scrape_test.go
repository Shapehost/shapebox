package soak

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountingScrapeEvidence(t *testing.T) {
	valid := withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 1, "shapebox_observability_snapshot_timestamp_seconds": 100})
	addResourceGauges(valid)
	valid[`shapebox_machines{state="running"}`] = 0
	// A duplicate reporting an incident before the ordinary zero must
	// survive the round trip as invalid evidence, never as a clean zero.
	valid["shapebox_node_host_oom_kills_total"] = 0
	valid["shapebox_node_helper_cgroup_oom_kills_total"] = 0
	valid[helperPIDs] = 5
	valid["shapebox_metrics_series_refused_total"] = 0
	valid[fsFreeKey], valid[fsReadableKey], valid[fsInodesKey] = 100, 1, 7
	var body strings.Builder
	for k, v := range valid {
		fmt.Fprintf(&body, "%s %g\n", k, v)
	}
	for _, tc := range []struct{ name, extra, category, failed string }{
		{"duplicate inodes", fsInodesKey + " 3", invalidFilesystem, "filesystem_inode_evidence"},
		{"nonfinite inodes", fsInodesKey + " NaN", invalidFilesystem, "filesystem_inode_evidence"},
		{"duplicate health", fsReadableKey + " 0", invalidFilesystem, "filesystem_inode_evidence"},
		{"nonfinite bytes", fsFreeKey + " +Inf", invalidFilesystem, "filesystem_inode_evidence"},
		{"unrelated NaN", "unrelated NaN", "", ""},
		{"hidden host kill", "shapebox_node_host_oom_kills_total 1", "invalid_host_oom_kills", "host_oom_kills"},
		{"hidden helper kill", "shapebox_node_helper_cgroup_oom_kills_total 1", "invalid_helper_oom_kills", "helper_oom_kills"},
		{"hidden refusal", "shapebox_metrics_series_refused_total 1", "invalid_series_refused", "series_refused"},
		{"unreadable host counter", "shapebox_node_host_oom_kills_total NaN", "invalid_host_oom_kills", "host_oom_kills"},
		{"unreadable helper counter", "shapebox_node_helper_cgroup_oom_kills_total +Inf", "invalid_helper_oom_kills", "helper_oom_kills"},
		{"unreadable refusal counter", "shapebox_metrics_series_refused_total -Inf", "invalid_series_refused", "series_refused"},
		{"conflicting count", `shapebox_storage_holds{kind="snapshot"} 2`, invalidHolds, "hold_evidence"},
		{"zero overwrites disk", `shapebox_storage_holds_disk_mib{kind="snapshot"} 25`, invalidHolds, "hold_evidence"},
		{"unexpected nonfinite kind", `shapebox_storage_holds{kind="other"} NaN`, invalidHolds, "hold_evidence"},
		{"nonfinite disk", `shapebox_storage_holds_disk_mib{kind="checkpoint"} +Inf`, invalidHolds, "hold_evidence"},
		{"duplicate running", `shapebox_machines{state="running"} 500`, invalidCapacity, "capacity_evidence"},
		{"nonfinite state", `shapebox_machines{state="pending"} NaN`, invalidCapacity, "capacity_evidence"},
		{"duplicate machine count", "shapebox_capacity_reserved_machines 1", invalidCapacity, "capacity_evidence"},
		{"duplicate resource", `shapebox_capacity_reserved{resource="vcpu"} 1`, invalidCapacity, "capacity_evidence"},
		{"nonfinite resource", `shapebox_capacity_allocatable{resource="vcpu"} -Inf`, invalidCapacity, "capacity_evidence"},
		{"nonfinite timestamp", "shapebox_observability_snapshot_timestamp_seconds NaN", invalidCapacity, "capacity_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintln(w, tc.extra)
				fmt.Fprint(w, body.String())
			}))
			defer server.Close()
			sample := NewScraper(nil).Scrape(t.Context(), Target{Name: "cp", URL: server.URL}, PhaseSteady)
			if sample.OK != (tc.category == "") || sample.Error != tc.category || (!sample.OK && sample.Values != nil) || (sample.OK && len(sample.Values) != len(valid)) {
				t.Fatalf("unexpected sample %+v", sample)
			}
			sample.Time = at(1)
			dir := t.TempDir()
			rec, err := OpenRecorder(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []Sample{{Time: at(0), Target: "cp", Phase: PhaseBaseline, OK: true, Values: valid}, sample, {Time: at(2), Target: "cp", Phase: PhaseFinal, OK: true, Values: valid}} {
				if err := rec.Sample(s); err != nil {
					t.Fatal(err)
				}
			}
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			samples, err := ReadSamples(dir)
			if err != nil {
				t.Fatal(err)
			}
			rep := Evaluate(RunInfo{Tolerances: Tolerances{ScrapeFailure: 0.5}}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			if c := check(rep, "scrape_failure_ratio"); c == nil || c.Status != "pass" {
				t.Fatalf("scrape tolerance: %+v", c)
			}
			if tc.failed != "" {
				if c := check(rep, tc.failed); c == nil || c.Status != "fail" {
					t.Fatalf("expected %s failure: %+v", tc.failed, c)
				}
			}
			if rep.Pass != (tc.failed == "") {
				t.Fatal(rep.Checks)
			}
		})
	}
}

// A later tenant can supply a clean final observation for a shared target,
// but cannot resolve a malformed counter in the first tenant's last scrape.
func TestCombinedSoakInvalidIncidentScrape(t *testing.T) {
	a, b := overlapping()
	dir := writeRun(t, a)
	editSamples(t, dir, func(samples []Sample) []Sample {
		last := &samples[len(samples)-1]
		last.OK, last.Values, last.Error = false, nil, "invalid_host_oom_kills"
		return samples
	})
	peer := writeRun(t, b)
	for _, order := range [][]string{{dir, peer}, {peer, dir}} {
		rep, err := Combine(order)
		if err != nil {
			t.Fatal(err)
		}
		if c := check(rep, "host_oom_kills"); c == nil || c.Status != "fail" || rep.Pass {
			t.Fatalf("malformed counter hidden by peer: %+v", rep.Checks)
		}
		for _, c := range rep.Checks {
			if c.Status == "fail" && c.Name != "host_oom_kills" {
				t.Fatalf("unexpected failure: %+v", c)
			}
		}
	}
}

func TestIncidentScrapeWindow(t *testing.T) {
	values := map[string]float64{
		"shapebox_capacity_reserved_machines": 1,
		"shapebox_node_host_oom_kills_total":  0,
	}
	withProcessGauges(values)
	base := Sample{Time: at(1), Target: "cp", Phase: PhaseBaseline, OK: true, Values: values}
	steady := Sample{Time: at(2), Target: "cp", Phase: PhaseSteady, OK: true, Values: values}
	final := Sample{Time: at(3), Target: "cp", Phase: PhaseFinal, OK: true, Values: values}
	bad := func(n int, phase string) Sample {
		return Sample{Time: at(n), Target: "cp", Phase: phase, Error: "invalid_host_oom_kills"}
	}
	for _, tc := range []struct {
		name    string
		samples []Sample
		failed  string
	}{
		{"superseded baseline", []Sample{bad(0, PhaseBaseline), base, steady, final}, ""},
		{"tied baseline", []Sample{base, bad(1, PhaseBaseline), steady, final}, "host_oom_kills"},
		{"after successful final", []Sample{base, steady, final, bad(4, PhaseFinal)}, "host_oom_kills"},
		{"only final malformed", []Sample{base, steady, bad(3, PhaseFinal)}, "leak_checks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := Evaluate(RunInfo{Tolerances: Tolerances{ScrapeFailure: 0.5}}, tc.samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			if c := check(rep, "scrape_failure_ratio"); c == nil || c.Status != "pass" || c.Final == 0 {
				t.Fatalf("malformed scrape must still count toward tolerance: %+v", c)
			}
			if tc.failed == "" {
				if c := check(rep, "host_oom_kills"); c == nil || c.Status != "pass" || !rep.Pass {
					t.Fatalf("early failure tainted a clean window: %+v", rep.Checks)
				}
			} else if c := check(rep, tc.failed); c == nil || c.Status != "fail" || rep.Pass {
				t.Fatalf("expected %s to fail: %+v", tc.failed, rep.Checks)
			}
		})
	}
}

func TestFilesystemFaultBeforeIncidentWindow(t *testing.T) {
	const oom = "shapebox_node_host_oom_kills_total"
	for _, first := range []bool{false, true} {
		a, b := oom, fsInodesKey
		if first {
			a, b = b, a
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "%s 0\n%s 1\n%s 1\n%s 2\n", a, a, b, b)
		}))
		sample := NewScraper(nil).Scrape(t.Context(), Target{Name: "cp", URL: server.URL}, PhaseBaseline)
		server.Close()
		if sample.OK || sample.Error != "invalid_host_oom_kills" || !sample.InvalidFilesystem {
			t.Fatal(sample)
		}
		sample.Time = at(0)
		dir := t.TempDir()
		rec, err := OpenRecorder(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err = rec.Sample(sample); err != nil {
			t.Fatal(err)
		}
		if err = rec.Close(); err != nil {
			t.Fatal(err)
		}
		samples, err := ReadSamples(dir)
		if err != nil {
			t.Fatal(err)
		}
		values := withProcessGauges(map[string]float64{oom: 0, fsFreeKey: 100, fsReadableKey: 1, fsInodesKey: 7, "shapebox_capacity_reserved_machines": 1})
		for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
			samples = append(samples, Sample{Time: at(i + 1), Target: "cp", Phase: p, OK: true, Values: values})
		}
		rep := Evaluate(RunInfo{Tolerances: Tolerances{ScrapeFailure: 0.5}}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
		if c := check(rep, "filesystem_inode_evidence"); c == nil || c.Status != "fail" || rep.Pass || len(rep.Capacity.MinFilesystemInodes) != 0 {
			t.Fatal(rep.Checks)
		}
		if c := check(rep, "host_oom_kills"); c == nil || c.Status != "pass" {
			t.Fatal(rep.Checks)
		}
	}
}
