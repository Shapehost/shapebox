package hostruntime

import "testing"

// TestRebootV3TransitionBindingRefusedOnEveryV1V2Node (#464 review): the
// node transition-binding rule alone refuses a binding on a v1 or v2 graph.
// The PR's v2 case replaced every node with the v3 fixture's, so other rules
// also refused it. Here only one node of an otherwise valid graph changes,
// for each node position, so the binding rule is the only refusal cause.
func TestRebootV3TransitionBindingRefusedOnEveryV1V2Node(t *testing.T) {
	v3 := rebootV3Fixture(t)
	var binding *RecoveryTransitionBinding
	for _, n := range v3.Graph.Nodes {
		if n.Transition != nil {
			binding = n.Transition
		}
	}
	if binding == nil {
		t.Fatal("v3 fixture carries no transition binding")
	}
	g1, _, _ := rebootFixture()
	g2, _ := capturedLaneGraph(t)
	for _, g := range []RecoveryGraph{g1, g2} {
		if !g.wellFormed() {
			t.Fatalf("version %d control graph invalid", g.Version)
		}
		for i := range g.Nodes {
			mutated := g
			mutated.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
			b := *binding
			mutated.Nodes[i].Transition = &b
			if mutated.wellFormed() {
				t.Fatalf("version %d graph node %d accepted a transition binding", g.Version, i)
			}
		}
	}
}
