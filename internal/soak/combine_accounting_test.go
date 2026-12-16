package soak

import (
	"strings"
	"testing"
)

func TestCombinedAccountingTies(t *testing.T) {
	const disk = `shapebox_storage_holds_disk_mib{kind="machine"}`
	for _, tc := range []struct {
		name, key string
		index     int
		conflict  bool
	}{
		{"identical", "", -1, false},
		{"unrelated observations", "shapebox_go_heap_objects_bytes", 2, false},
		{"baseline reservation", "shapebox_capacity_reserved_machines", 0, true},
		{"steady compute", `shapebox_capacity_reserved{resource="vcpu"}`, 1, true},
		{"steady headroom", `shapebox_capacity_allocatable{resource="disk_mib"}`, 1, true},
		{"steady snapshot", "shapebox_observability_snapshot_timestamp_seconds", 1, true},
		{"final count", `shapebox_storage_holds{kind="machine"}`, 2, true},
		{"final disk", disk, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := func(id string) string {
				i := 0
				return writeRun(t, fakeRun{id: id, baseline: []int{1}, steady: 2, drain: 10, final: []int{11}, finished: 12,
					sampleValues: func(v map[string]float64) {
						addResourceGauges(v)
						v["shapebox_observability_snapshot_timestamp_seconds"] = 100
						if id == "A" && i == tc.index {
							v[tc.key]++
						}
						i++
					}})
			}
			a, b := record("A"), record("B")
			for _, dirs := range [][]string{{a, b}, {b, a}} {
				rep, err := Combine(dirs)
				if err != nil {
					t.Fatal(err)
				}
				c := check(rep, "combined_window")
				if c == nil || rep.Pass == tc.conflict || c.Status != statusOf(!tc.conflict) || strings.Contains(c.Detail, "conflicting accounting") != tc.conflict {
					t.Errorf("runs %v: pass=%t window=%+v", rep.Runs, rep.Pass, c)
				}
			}
		})
	}
}
