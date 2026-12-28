package soak

import (
	"encoding/json"
	"maps"
	"math"
	"strings"
	"testing"
)

const fsFreeKey = `shapebox_node_filesystem_free_bytes{volume="state"}`
const fsReadableKey = `shapebox_node_filesystem_readable{volume="state"}`

func TestFilesystemEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]Sample)
		pass   bool
	}{
		{"at tolerance", func(s []Sample) { s[2].Values[fsFreeKey] = 90 }, true},
		{"below tolerance", func(s []Sample) { s[2].Values[fsFreeKey] = 89 }, false},
		{"missing baseline", func(s []Sample) { delete(s[0].Values, fsFreeKey) }, false},
		{"missing final", func(s []Sample) { delete(s[2].Values, fsFreeKey) }, false},
		{"statfs failed", func(s []Sample) {
			for _, x := range s {
				delete(x.Values, fsFreeKey)
				x.Values[fsReadableKey] = 0
			}
		}, false},
		{"transient failure", func(s []Sample) { delete(s[1].Values, fsFreeKey); s[1].Values[fsReadableKey] = 0 }, false},
		{"contradictory final", func(s []Sample) { s[2].Values[fsReadableKey] = 0 }, false},
		{"missing health", func(s []Sample) { delete(s[0].Values, fsReadableKey) }, false},
		{"missing volume", func(s []Sample) { delete(s[2].Values, fsFreeKey); delete(s[2].Values, fsReadableKey) }, false},
		{"negative", func(s []Sample) { s[0].Values[fsFreeKey] = -1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []Sample
			for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				samples = append(samples, Sample{Time: at(i), Phase: p, Target: "node", OK: true, Values: withProcessGauges(map[string]float64{fsFreeKey: 100, fsReadableKey: 1})})
			}
			tc.mutate(samples)
			samples = append(samples,
				Sample{Time: at(0), Phase: PhaseBaseline, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})},
				Sample{Time: at(2), Phase: PhaseFinal, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})},
			)
			rep := Evaluate(RunInfo{Tolerances: Tolerances{DiskFreeBytes: 10}}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			name := "filesystem_evidence_state"
			if tc.pass || tc.name == "below tolerance" {
				name = "disk_free_state"
			}
			c := check(rep, name)
			if c == nil || c.Target != "node" || c.Status != statusOf(tc.pass) || rep.Pass != tc.pass {
				t.Fatalf("pass=%t check=%+v", rep.Pass, c)
			}
		})
	}
}

func TestCombinedFilesystemEvidence(t *testing.T) {
	a, b := overlapping()
	a.sampleValues = func(m map[string]float64) { m[fsFreeKey] = 100; m[fsReadableKey] = 1 }
	for _, readable := range []bool{false, true} {
		b.sampleValues = func(m map[string]float64) {
			if readable {
				a.sampleValues(m)
			} else {
				m[fsReadableKey] = 0
			}
		}
		rep, err := Combine([]string{writeRun(t, b), writeRun(t, a)})
		if err != nil {
			t.Fatal(err)
		}
		name := "filesystem_evidence_state"
		if readable {
			name = "disk_free_state"
		}
		c := check(rep, name)
		if c == nil || c.Status != statusOf(readable) || rep.Pass != readable {
			t.Fatalf("pass=%t check=%+v", rep.Pass, c)
		}
	}
}

const fsInodesKey = `shapebox_node_filesystem_free_inodes{volume="state"}`

func TestFilesystemInodeEvidence(t *testing.T) {
	const runtimeKey = `shapebox_node_filesystem_free_inodes{volume="runtime"}`
	for _, tc := range []struct {
		name   string
		status string
		mutate func([]Sample)
	}{
		{"complete", "pass", nil},
		{"historical", "skipped", func(s []Sample) {
			for _, x := range s {
				delete(x.Values, fsInodesKey)
				delete(x.Values, runtimeKey)
			}
		}},
		{"missing baseline", "fail", func(s []Sample) { delete(s[0].Values, fsInodesKey) }},
		{"missing steady", "fail", func(s []Sample) { delete(s[1].Values, fsInodesKey) }},
		{"missing final", "fail", func(s []Sample) { delete(s[2].Values, fsInodesKey) }},
		{"missing volume", "fail", func(s []Sample) {
			for _, x := range s {
				delete(x.Values, runtimeKey)
			}
		}},
		{"missing bytes", "fail", func(s []Sample) { delete(s[1].Values, fsFreeKey) }},
		{"unreadable", "fail", func(s []Sample) { s[1].Values[fsReadableKey] = 0 }},
		{"negative", "fail", func(s []Sample) { s[1].Values[fsInodesKey] = -1 }},
		{"fractional", "fail", func(s []Sample) { s[1].Values[fsInodesKey] = 1.5 }},
		{"NaN", "fail", func(s []Sample) { s[1].Values[fsInodesKey] = math.NaN() }},
		{"infinite", "fail", func(s []Sample) { s[1].Values[fsInodesKey] = math.Inf(1) }},
		{"missing label", "fail", func(s []Sample) {
			s[1].Values["shapebox_node_filesystem_free_inodes"] = 1
		}},
		{"extra label", "fail", func(s []Sample) {
			s[1].Values[`shapebox_node_filesystem_free_inodes{volume="state",extra="x"}`] = 1
		}},
		{"repeated label", "fail", func(s []Sample) {
			s[1].Values[`shapebox_node_filesystem_free_inodes{volume="state",volume="runtime"}`] = 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []Sample
			for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				values := withProcessGauges(map[string]float64{
					fsFreeKey: 100, fsReadableKey: 1, fsInodesKey: []float64{120, 17, 100}[i],
					`shapebox_node_filesystem_free_bytes{volume="runtime"}`: 100,
					`shapebox_node_filesystem_readable{volume="runtime"}`:   1,
					runtimeKey: []float64{0, 14, 9}[i],
				})
				samples = append(samples, Sample{Time: at(i), Phase: p, Target: "node", OK: true, Values: values})
			}
			if tc.mutate != nil {
				tc.mutate(samples)
			}
			samples = append(samples,
				Sample{Time: at(0), Phase: PhaseBaseline, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})},
				Sample{Time: at(2), Phase: PhaseFinal, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})},
			)
			rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			c := check(rep, "filesystem_inode_evidence")
			if c == nil || c.Target != "node" || c.Status != tc.status || rep.Pass != (tc.status != "fail") {
				t.Fatalf("pass=%t check=%+v", rep.Pass, c)
			}
			if tc.status == "skipped" && !strings.Contains(c.Detail, "unmeasured") {
				t.Fatalf("historical run needs explicit unmeasured detail: %+v", c)
			}
			got := rep.Capacity.MinFilesystemInodes
			if tc.status != "pass" {
				if len(got) != 0 {
					t.Fatalf("published incomplete minima: %v", got)
				}
				return
			}
			want := map[string]float64{"node/state": 17, "node/runtime": 0}
			if !maps.Equal(got, want) {
				t.Fatalf("minima=%v want %v", got, want)
			}
			data, err := json.Marshal(rep.Capacity)
			if err != nil {
				t.Fatal(err)
			}
			var capacity struct {
				Min map[string]float64 `json:"min_filesystem_free_inodes"`
			}
			if err := json.Unmarshal(data, &capacity); err != nil || !maps.Equal(capacity.Min, want) {
				t.Fatalf("serialized capacity=%s err=%v", data, err)
			}
			if !strings.Contains(Markdown(rep), "Minimum filesystem free inodes") {
				t.Fatal("missing inode minima in Markdown")
			}
		})
	}
}

func TestCombinedFilesystemInodeEvidence(t *testing.T) {
	for _, complete := range []bool{false, true} {
		a, b := overlapping()
		a.sampleValues = func(m map[string]float64) {
			m[fsFreeKey], m[fsReadableKey], m[fsInodesKey] = 100, 1, 23
		}
		b.sampleValues = func(m map[string]float64) {
			m[fsFreeKey], m[fsReadableKey] = 100, 1
			if complete {
				m[fsInodesKey] = 7
			}
		}
		rep, err := Combine([]string{writeRun(t, b), writeRun(t, a)})
		if err != nil {
			t.Fatal(err)
		}
		c := check(rep, "filesystem_inode_evidence")
		if c == nil || c.Target != "cp" || c.Status != statusOf(complete) || rep.Pass != complete {
			t.Fatalf("complete=%t pass=%t check=%+v", complete, rep.Pass, c)
		}
		want := map[string]float64{}
		if complete {
			want["cp/state"] = 7
		}
		if !maps.Equal(rep.Capacity.MinFilesystemInodes, want) {
			t.Fatalf("minima=%v want %v", rep.Capacity.MinFilesystemInodes, want)
		}
	}
}
