package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// REL-05 A3: the CP floor and node epoch gauges (report only).
func TestSecurityFloorGauges(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if out := scrape(t, m); !strings.Contains(out, "agents_cloud_release_security_epoch 0\n") {
		t.Fatalf("compiled epoch gauge:\n%s", out)
	}
	nodes := []machines.StateCount{{State: "at_or_above_floor", Count: 3}, {State: "below_floor", Count: 2}, {State: "unknown", Count: 4}}
	for _, c := range []struct {
		floor int64
		below string
	}{
		// At floor 0 an unknown epoch (0) is not below it.
		{0, "agents_cloud_nodes_below_security_floor 2\n"},
		// From floor 1 an unknown epoch counts as 0, below the floor.
		{1, "agents_cloud_nodes_below_security_floor 6\n"},
	} {
		m.apply(machines.ObservabilityCounts{ReleaseSecurityFloor: c.floor, NodesSecurityEpoch: nodes}, time.Now())
		out := scrape(t, m)
		for _, want := range []string{
			c.below,
			`agents_cloud_nodes_security_epoch{state="below_floor"} 2`,
			`agents_cloud_nodes_security_epoch{state="unknown"} 4`,
			`agents_cloud_nodes_security_epoch{state="at_or_above_floor"} 3`,
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("floor %d: missing %q:\n%s", c.floor, want, out)
			}
		}
		if !strings.Contains(out, "agents_cloud_release_security_floor "+map[int64]string{0: "0", 1: "1"}[c.floor]+"\n") {
			t.Fatalf("floor gauge:\n%s", out)
		}
	}
}
