package machines

import "testing"

func TestNodesBelowSecurityFloor(t *testing.T) {
	c := ObservabilityCounts{NodesSecurityEpoch: []StateCount{{State: "at_or_above_floor", Count: 5}, {State: "below_floor", Count: 1}, {State: "unknown", Count: 2}}}
	if c.NodesBelowSecurityFloor() != 1 {
		t.Fatal("floor 0", c.NodesBelowSecurityFloor())
	}
	c.ReleaseSecurityFloor = 1
	if c.NodesBelowSecurityFloor() != 3 {
		t.Fatal("floor 1", c.NodesBelowSecurityFloor())
	}
	if (ObservabilityCounts{ReleaseSecurityFloor: 4}).NodesBelowSecurityFloor() != 0 {
		t.Fatal("no nodes")
	}
}
