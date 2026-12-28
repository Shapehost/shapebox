package soak

import (
	"math"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func addResourceGauges(m map[string]float64) {
	for _, kind := range machines.HoldKinds {
		m[`shapebox_storage_holds{kind="`+kind+`"}`] = 0
		m[`shapebox_storage_holds_disk_mib{kind="`+kind+`"}`] = 0
	}
	for _, resource := range []string{"vcpu", "memory_mib", "disk_mib"} {
		m[`shapebox_capacity_reserved{resource="`+resource+`"}`] = m["shapebox_capacity_reserved_machines"]
		m[`shapebox_capacity_allocatable{resource="`+resource+`"}`] = 20
	}
}

func TestCapacityEvidence(t *testing.T) {
	const running = `shapebox_machines{state="running"}`
	const timestamp = "shapebox_observability_snapshot_timestamp_seconds"
	const disk = `shapebox_capacity_reserved{resource="disk_mib"}`
	const cpu = `shapebox_capacity_allocatable{resource="vcpu"}`
	for _, tc := range []struct {
		name   string
		mutate func([]Sample)
		pass   bool
	}{
		{"complete", func([]Sample) {}, true},
		{"legacy without states", func(s []Sample) {
			for _, sample := range s {
				delete(sample.Values, running)
			}
		}, true},
		{"other state", func(s []Sample) { s[1].Values[`shapebox_machines{state="other"}`] = 1 }, true},
		{"extra running labels", func(s []Sample) { s[1].Values[`shapebox_machines{extra="x",state="running"}`] = 500 }, false},
		{"missing running", func(s []Sample) { delete(s[1].Values, running) }, false},
		{"fractional running", func(s []Sample) { s[1].Values[running] = 4.5 }, false},
		{"negative running", func(s []Sample) { s[1].Values[running] = -1 }, false},
		{"oversized running", func(s []Sample) { s[1].Values[running] = 1 << 63 }, false},
		{"complete with timestamp", func(s []Sample) {
			for _, sample := range s {
				sample.Values[timestamp] = 100
			}
		}, true},
		{"timestamp disappears", func(s []Sample) { s[0].Values[timestamp] = 100 }, false},
		{"invalid machine-only record", func(s []Sample) {
			for i := range s {
				s[i].Values = withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": -1})
			}
		}, false},
		{"no database snapshot", func(s []Sample) {
			for i := range s {
				s[i].Values = withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0, timestamp: 0})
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
				values := withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 1})
				values[running] = 0
				if phase == PhaseSteady {
					values[running] = 4
					values["shapebox_capacity_reserved_machines"] = 5
				}
				addResourceGauges(values)
				samples = append(samples, Sample{Time: at(i), Phase: phase, Target: "cp", OK: true, Values: values})
			}
			tc.mutate(samples)
			rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			if (tc.name == "extra running labels" || tc.name == "complete") && rep.Capacity.PeakRunningMachines != 4 {
				t.Fatalf("wrong running peak: %v", rep.Capacity.PeakRunningMachines)
			}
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

func TestHoldEvidence(t *testing.T) {
	const count = `shapebox_storage_holds{kind="snapshot"}`
	const disk = `shapebox_storage_holds_disk_mib{kind="snapshot"}`
	for _, tc := range []struct {
		name    string
		mutate  func([]Sample)
		failure string
	}{
		{"complete", func([]Sample) {}, ""},
		{"missing baseline disk", func(s []Sample) { delete(s[0].Values, disk) }, "hold_evidence"},
		{"missing final kind", func(s []Sample) { delete(s[2].Values, count); delete(s[2].Values, disk) }, "hold_evidence"},
		{"no holds", func(s []Sample) {
			for _, sample := range s {
				for key := range sample.Values {
					if strings.HasPrefix(key, "shapebox_storage_holds") {
						delete(sample.Values, key)
					}
				}
			}
		}, "hold_evidence"},
		{"negative", func(s []Sample) { s[1].Values[count] = -1 }, "hold_evidence"},
		{"fractional", func(s []Sample) { s[1].Values[disk] = 0.1 }, "hold_evidence"},
		{"nonfinite", func(s []Sample) { s[1].Values[count] = math.NaN() }, "hold_evidence"},
		{"extra labels", func(s []Sample) { s[1].Values[`shapebox_storage_holds{kind="snapshot",extra="x"}`] = 1 }, "hold_evidence"},
		{"unknown kind", func(s []Sample) { s[1].Values[`shapebox_storage_holds_disk_mib{kind="other"}`] = 0 }, "hold_evidence"},
		{"count growth", func(s []Sample) { s[2].Values[count]++ }, "holds_snapshot"},
		{"disk growth with stable count and total", func(s []Sample) {
			s[0].Values[`shapebox_storage_holds_disk_mib{kind="machine"}`] = 1
			s[2].Values[disk]++
		}, "holds_disk_mib_snapshot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []Sample
			for i, phase := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				values := withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 2})
				addResourceGauges(values)
				values[count], values[disk] = 1, 1
				samples = append(samples, Sample{Time: at(i), Phase: phase, Target: "cp", OK: true, Values: values})
			}
			tc.mutate(samples)
			rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			name := tc.failure
			if name == "" {
				name = "hold_evidence"
			}
			c := check(rep, name)
			if c == nil || c.Target != "cp" || c.Status != statusOf(tc.failure == "") || rep.Pass != (tc.failure == "") {
				t.Fatalf("pass=%t check=%+v", rep.Pass, c)
			}
		})
	}
}

func TestCombinedHoldEvidence(t *testing.T) {
	a, b := overlapping()
	a.sampleValues = func(m map[string]float64) {
		addResourceGauges(m)
		delete(m, `shapebox_storage_holds_disk_mib{kind="restore_staging"}`)
	}
	b.sampleValues = addResourceGauges
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	if c := check(rep, "hold_evidence"); c == nil || c.Status != "fail" || rep.Pass {
		t.Fatalf("pass=%t check=%+v", rep.Pass, c)
	}
}

func TestReservationMaximaDoNotReplacePeakScrape(t *testing.T) {
	var samples []Sample
	for i, phase := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
		v := withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 1})
		addResourceGauges(v)
		v[`shapebox_capacity_reserved{resource="disk_mib"}`] = []float64{2, 11, 0}[i]
		v[`shapebox_capacity_reserved{resource="memory_mib"}`] = []float64{15, 4, 0}[i]
		samples = append(samples, Sample{Time: at(i), Phase: phase, Target: "cp", OK: true, Values: v})
	}
	r := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
	c := r.Capacity
	if c.MaxReservedByResource["disk_mib"] != 11 || c.MaxReservedByResource["memory_mib"] != 15 || c.PeakReserved["disk_mib"] != 0 || c.PeakReserved["memory_mib"] != 0 || c.AllocatableAtPeak["disk_mib"] != 20 {
		t.Fatalf("mixed observations: %+v", c)
	}
}
