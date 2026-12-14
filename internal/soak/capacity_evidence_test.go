package soak

import "testing"

func addResourceGauges(m map[string]float64) {
	for _, resource := range []string{"vcpu", "memory_mib", "disk_mib"} {
		m[`shapebox_capacity_reserved{resource="`+resource+`"}`] = m["shapebox_capacity_reserved_machines"]
		m[`shapebox_capacity_allocatable{resource="`+resource+`"}`] = 20
	}
}

func TestCapacityEvidence(t *testing.T) {
	const timestamp = "shapebox_observability_snapshot_timestamp_seconds"
	const disk = `shapebox_capacity_reserved{resource="disk_mib"}`
	const cpu = `shapebox_capacity_allocatable{resource="vcpu"}`
	for _, tc := range []struct {
		name   string
		mutate func([]Sample)
		pass   bool
	}{
		{"complete", func([]Sample) {}, true},
		{"complete with timestamp", func(s []Sample) {
			for _, sample := range s {
				sample.Values[timestamp] = 100
			}
		}, true},
		{"timestamp disappears", func(s []Sample) { s[0].Values[timestamp] = 100 }, false},
		{"invalid machine-only record", func(s []Sample) {
			for i := range s {
				s[i].Values = map[string]float64{"shapebox_capacity_reserved_machines": -1}
			}
		}, false},
		{"no database snapshot", func(s []Sample) {
			for i := range s {
				s[i].Values = map[string]float64{"shapebox_capacity_reserved_machines": 0, timestamp: 0}
			}
		}, false},
		{"zero timestamp with gauges", func(s []Sample) {
			for _, sample := range s {
				sample.Values[timestamp] = 0
			}
		}, false},
		{"extra labels", func(s []Sample) { s[1].Values[`shapebox_capacity_reserved{resource="vcpu",extra="x"}`] = 1 }, false},
		{"absent at peak", func(s []Sample) { delete(s[1].Values, disk); delete(s[1].Values, cpu) }, false},
		{"missing final", func(s []Sample) { delete(s[2].Values, disk) }, false},
		{"negative baseline", func(s []Sample) { s[0].Values[cpu] = -1 }, false},
		{"fractional", func(s []Sample) { s[1].Values[disk] = 0.5 }, false},
		{"missing machine count", func(s []Sample) { delete(s[1].Values, "shapebox_capacity_reserved_machines") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []Sample
			for i, phase := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				values := map[string]float64{"shapebox_capacity_reserved_machines": 1}
				if phase == PhaseSteady {
					values["shapebox_capacity_reserved_machines"] = 5
				}
				addResourceGauges(values)
				samples = append(samples, Sample{Time: at(i), Phase: phase, Target: "cp", OK: true, Values: values})
			}
			tc.mutate(samples)
			rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			if tc.name == "absent at peak" {
				_, staleDisk := rep.Capacity.PeakReserved["disk_mib"]
				_, staleCPU := rep.Capacity.AllocatableAtPeak["vcpu"]
				if staleDisk || staleCPU {
					t.Fatalf("carried older values into peak: %+v", rep.Capacity)
				}
			}
			c := check(rep, "capacity_evidence")
			if c == nil || c.Target != "cp" || c.Status != statusOf(tc.pass) || rep.Pass != tc.pass {
				t.Fatalf("pass=%t check=%+v", rep.Pass, c)
			}
		})
	}
}

func TestCombinedCapacityEvidence(t *testing.T) {
	a, b := overlapping()
	a.sampleValues = addResourceGauges
	b.sampleValues = func(m map[string]float64) {
		addResourceGauges(m)
		delete(m, `shapebox_capacity_allocatable{resource="memory_mib"}`)
	}
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	if c := check(rep, "capacity_evidence"); c == nil || c.Status != "fail" || rep.Pass {
		t.Fatalf("pass=%t check=%+v", rep.Pass, c)
	}
}
