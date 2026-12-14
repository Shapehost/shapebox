package soak

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountingScrapeEvidence(t *testing.T) {
	valid := map[string]float64{"shapebox_capacity_reserved_machines": 1, "shapebox_observability_snapshot_timestamp_seconds": 100}
	addResourceGauges(valid)
	var body strings.Builder
	for k, v := range valid {
		fmt.Fprintf(&body, "%s %g\n", k, v)
	}
	for _, tc := range []struct{ name, extra, category, failed string }{
		{"unrelated NaN", "unrelated NaN", "", ""},
		{"conflicting count", `shapebox_storage_holds{kind="snapshot"} 2`, invalidHolds, "hold_evidence"},
		{"zero overwrites disk", `shapebox_storage_holds_disk_mib{kind="snapshot"} 25`, invalidHolds, "hold_evidence"},
		{"unexpected nonfinite kind", `shapebox_storage_holds{kind="other"} NaN`, invalidHolds, "hold_evidence"},
		{"nonfinite disk", `shapebox_storage_holds_disk_mib{kind="checkpoint"} +Inf`, invalidHolds, "hold_evidence"},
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
