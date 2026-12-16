package soak

import "testing"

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
