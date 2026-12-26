package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/resiliencedrill"
)

func TestCatalogTemplateAndValidate(t *testing.T) {
	var out bytes.Buffer
	if e := run([]string{"catalog"}, nil, &out); e != nil {
		t.Fatal(e)
	}
	var drills []resiliencedrill.Drill
	if json.Unmarshal(out.Bytes(), &drills) != nil || len(drills) != len(resiliencedrill.Catalog()) {
		t.Fatal("catalog output")
	}
	out.Reset()
	if e := run([]string{"template", "m7-node-drain"}, nil, &out); e != nil {
		t.Fatal(e)
	}
	template := out.String()
	if e := run([]string{"validate", "-"}, strings.NewReader(template), &bytes.Buffer{}); e == nil {
		t.Fatal("unfilled template validated")
	}
	for _, args := range [][]string{{}, {"template", "nope"}, {"validate"}, {"inject"}} {
		if run(args, strings.NewReader(""), &bytes.Buffer{}) == nil {
			t.Fatal("accepted", args)
		}
	}
}

func TestValidateEveryDrillTemplate(t *testing.T) {
	for _, d := range resiliencedrill.Catalog() {
		t.Run(d.ID, func(t *testing.T) {
			var out bytes.Buffer
			if err := run([]string{"template", d.ID}, nil, &out); err != nil {
				t.Fatal(err)
			}
			var r resiliencedrill.Record
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if d.ID == "m7-network-partition" {
				if r.Partition == nil || r.Partition.Variant != "" || r.Partition.PartialStartedAt != nil {
					t.Fatal("expected an unselected partition")
				}
				r.Partition.Variant = "blackhole"
			} else if r.Partition != nil {
				t.Fatal("unexpected partition")
			}
			r.Revision = strings.Repeat("a", 40)
			r.Environment = "synthetic rehearsal"
			r.StartedAt = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
			r.FaultInjectedAt = r.StartedAt.Add(time.Minute)
			r.FaultClearedAt = r.FaultInjectedAt.Add(5 * time.Minute)
			r.FinishedAt = r.FaultClearedAt.Add(time.Minute)
			r.Verdict = resiliencedrill.VerdictPassed
			r.CleanupVerified = true
			for key := range r.Observations {
				r.Observations[key] = "synthetic observation"
			}

			check := func(label string, valid bool) {
				t.Helper()
				raw, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				out.Reset()
				err = run([]string{"validate", "-"}, bytes.NewReader(raw), &out)
				if !valid {
					if err == nil || out.Len() != 0 {
						t.Fatalf("%s: expected rejection, got %q, %v", label, out.String(), err)
					}
					return
				}
				if err != nil {
					t.Fatalf("%s: %v", label, err)
				}
				var result map[string]string
				if json.Unmarshal(out.Bytes(), &result) != nil || result["drill_id"] != d.ID || result["verdict"] != r.Verdict || result["status"] != "valid" {
					t.Fatalf("%s: unexpected result %q", label, out.String())
				}
			}
			if d.ID == "m7-object-store-outage" {
				o := r.ObjectStoreOutage
				if o == nil || o.Variant != "" || o.StoredChunks != nil || len(o.WorkerPasses) != 0 {
					t.Fatal("expected an unselected object store outage")
				}
				check("unselected outage", false)
				o.Variant = "before_first_put"
				o.WorkerPasses = []time.Time{r.FaultInjectedAt, r.FaultInjectedAt.Add(time.Minute), r.FaultInjectedAt.Add(2 * time.Minute)}
				check("missing explicit chunk count", false)
				chunks := 0
				o.StoredChunks = &chunks
				check("before first PUT", true)
				chunks = 1
				o.Variant = "mid_upload"
				check("mid upload", true)
				chunks = 3
				o.Variant = "at_manifest"
				check("at manifest", true)
				o.WorkerPasses = o.WorkerPasses[:2]
				check("short outage", false)
				o.WorkerPasses = append(o.WorkerPasses, r.FaultClearedAt.Add(-time.Nanosecond))
			} else if r.ObjectStoreOutage != nil {
				t.Fatal("unexpected object store outage")
			}
			check("complete", true)
			if d.ID == "m7-network-partition" {
				r.FaultClearedAt = r.FaultClearedAt.Add(-time.Nanosecond)
				check("short blackhole", false)
				r.Partition.Variant = "rst_then_partial"
				check("missing transition", false)
				at := r.FaultInjectedAt.Add(30 * time.Second)
				r.Partition.PartialStartedAt = &at
				r.FaultClearedAt = at
				check("missing partial interval", false)
				r.FaultClearedAt = at.Add(time.Second)
				check("RST followed by partial", true)
				at = at.Add(-time.Nanosecond)
				check("short RST", false)
				at = at.Add(time.Nanosecond)
			}
			for _, evidence := range d.RequiredEvidence() {
				value := r.Observations[evidence.Key]
				delete(r.Observations, evidence.Key)
				check("missing "+evidence.Key, false)
				r.Observations[evidence.Key] = value
			}
			r.CleanupVerified = false
			check("unverified cleanup", false)
			r.CleanupVerified = true
			r.Deviations = []string{"synthetic mismatch"}
			check("pass with deviation", false)
			r.Verdict = resiliencedrill.VerdictFailed
			check("failure with deviation", true)
			r.Verdict = resiliencedrill.VerdictAborted
			r.CleanupVerified = false
			r.Observations = nil
			check("incomplete abort", true)
		})
	}
}
