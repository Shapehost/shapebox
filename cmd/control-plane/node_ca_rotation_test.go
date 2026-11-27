package main

import (
	"strings"
	"testing"
)

// OPS-05 K2b: agents_cloud_node_ca_rotation_phase is one series per phase,
// 1 for the current phase, and no series before the phase is known.
func TestNodeCARotationPhaseGauge(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(scrape(t, m), "agents_cloud_node_ca_rotation_phase{") {
		t.Fatal("phase series before the phase is known")
	}
	for _, phase := range []string{"steady", "staged", "cut_over"} {
		m.authority.setRotationPhase(phase)
		values := exposition(t, m)
		for _, p := range []string{"steady", "staged", "cut_over"} {
			want := 0.0
			if p == phase {
				want = 1
			}
			if got := gaugeValue(t, values, `agents_cloud_node_ca_rotation_phase{phase="`+p+`"}`); got != want {
				t.Fatalf("phase %s: %s=%v", phase, p, got)
			}
		}
	}
	m.authority.setRotationPhase("unknown")
	for k, v := range exposition(t, m) {
		if strings.HasPrefix(k, "agents_cloud_node_ca_rotation_phase{") && v != 0 {
			t.Fatalf("unknown phase left %s=%v", k, v)
		}
	}
}
