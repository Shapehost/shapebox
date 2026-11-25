package hostruntime

// Graph validation and collection of retired routes
// (docs/fleet-route-retention.md §3.3 R14, R16). The control plane runs the
// same RecoveryGraph rules, so these pin what a release-N control plane
// accepts before any node retires a route.

import (
	"sort"
	"strings"
	"testing"
)

// retiredRouteGraph extends rebootFixture's owner with a restart route rr in
// state T0 (live), T1 (live plus route-copy) or T2 (retired Route node).
func retiredRouteGraph(t *testing.T, state string) (RecoveryGraph, RebootRetirementCommand, string) {
	t.Helper()
	g, c, _ := rebootFixture()
	owner := g.Owners[0].OwnerOperationID
	rr := strings.Repeat("9", 32)
	route := *g.Nodes[0].Route
	route.OperationID = rr
	route.CommandSHA256 = strings.Repeat("9", 64)
	live := RecoveryGraphNode{Kind: "fleet", OwnerOperationID: owner, Route: &route, Path: "fleet/" + rr + ".json", Identity: ObjectIdentity{1, 50}, Mode: 0600, Links: 1, Size: 21, ContentSHA256: strings.Repeat("9", 64)}
	retired := "fleet/" + owner + "/retired-routes/" + rr + ".json"
	switch state {
	case "T0":
		g.Nodes = append(g.Nodes, live)
	case "T1":
		g.Nodes = append(g.Nodes, live, RecoveryGraphNode{Kind: "route-copy", OwnerOperationID: owner, Path: retired, Identity: ObjectIdentity{1, 51}, Mode: 0600, Links: 1, Size: 21, ContentSHA256: live.ContentSHA256})
		g.Edges = append(g.Edges, RecoveryGraphEdge{Kind: "command_parent", From: retired, To: live.Path})
	case "T2":
		live.Path = retired
		g.Nodes = append(g.Nodes, live)
	}
	g.Edges = append(g.Edges, RecoveryGraphEdge{Kind: "command_parent", From: map[bool]string{true: retired, false: live.Path}[state == "T2"], To: "fleet/" + owner + ".json"})
	sortRecoveryGraph(&g)
	c.SelectedOperationIDs = []string{owner, rr}
	sort.Strings(c.SelectedOperationIDs)
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	return g, c, rr
}

func sortRecoveryGraph(g *RecoveryGraph) {
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	sort.Slice(g.Edges, func(i, j int) bool { return g.Edges[i].key() < g.Edges[j].key() })
}

func TestRecoveryGraphAcceptsEveryRetirementState(t *testing.T) {
	for _, state := range []string{"T0", "T1", "T2"} {
		t.Run(state, func(t *testing.T) {
			g, c, rr := retiredRouteGraph(t, state)
			if !g.Valid() {
				t.Fatal("graph refused")
			}
			if !c.ValidFor(g) {
				t.Fatal("retirement command refused")
			}
			routes := 0
			for _, n := range g.Nodes {
				if n.Route != nil && n.Route.OperationID == rr {
					routes++
				}
			}
			if routes != 1 {
				t.Fatalf("%d Route nodes for the operation", routes)
			}
			if h := RebootCollectionOwnerSubgraphSHA256(g, c.ProjectID, c.MachineID); h == "" {
				t.Fatal("collection subgraph refused")
			}
			_, _, ops := collectionSelected(g, c.ProjectID, c.MachineID)
			live := collectionLiveRouteOperations(g, ops)
			want := 2
			if state == "T2" {
				want = 1
			}
			if len(ops) != 2 || len(live) != want {
				t.Fatalf("selected %v, live tops %v", ops, live)
			}
		})
	}
}

func TestRecoveryGraphRefusesUnsafeRetiredRoutes(t *testing.T) {
	cases := map[string]func(*RecoveryGraph, string){
		// The owner route never moves: it binds RouteSHA256 and UIDs.
		"owner-route-retired": func(g *RecoveryGraph, rr string) {
			for i := range g.Nodes {
				if g.Nodes[i].Route != nil && g.Nodes[i].Route.OperationID == g.Owners[0].OwnerOperationID {
					g.Nodes[i].Path = "fleet/" + g.Owners[0].OwnerOperationID + "/retired-routes/" + g.Owners[0].OwnerOperationID + ".json"
				}
			}
			g.Edges = nil
		},
		// Two Route nodes for one operation (the T1 copy carrying Route).
		"two-route-nodes": func(g *RecoveryGraph, rr string) {
			route := *liveRouteOf(g, rr)
			for i := range g.Nodes {
				if g.Nodes[i].Kind == "route-copy" {
					g.Nodes[i].Kind = "fleet"
					g.Nodes[i].Route = &route
				}
			}
		},
		"copy-without-twin": func(g *RecoveryGraph, rr string) {
			var nodes []RecoveryGraphNode
			for _, n := range g.Nodes {
				if n.Path != "fleet/"+rr+".json" {
					nodes = append(nodes, n)
				}
			}
			g.Nodes = nodes
			g.Edges = nil
		},
		"copy-differs": func(g *RecoveryGraph, rr string) {
			for i := range g.Nodes {
				if g.Nodes[i].Kind == "route-copy" {
					g.Nodes[i].ContentSHA256 = strings.Repeat("8", 64)
				}
			}
		},
		"copy-foreign-path": func(g *RecoveryGraph, rr string) {
			for i := range g.Nodes {
				if g.Nodes[i].Kind == "route-copy" {
					g.Nodes[i].Path = "fleet/" + g.Owners[0].OwnerOperationID + "/persistent/" + rr + ".json"
				}
			}
			g.Edges = nil
		},
		"retired-under-wrong-name": func(g *RecoveryGraph, rr string) {
			for i := range g.Nodes {
				if g.Nodes[i].Kind == "route-copy" {
					g.Nodes[i].Path = "fleet/" + g.Owners[0].OwnerOperationID + "/retired-routes/" + strings.Repeat("7", 32) + ".json"
				}
			}
			g.Edges = nil
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			g, _, rr := retiredRouteGraph(t, "T1")
			mutate(&g, rr)
			sortRecoveryGraph(&g)
			if g.Valid() {
				t.Fatal("unsafe retired route graph accepted")
			}
		})
	}
}

// liveRouteOf returns the Route of operation rr's Route node.
func liveRouteOf(g *RecoveryGraph, rr string) *RecoveryFleetRoute {
	for _, m := range g.Nodes {
		if m.Route != nil && m.Route.OperationID == rr {
			return m.Route
		}
	}
	return nil
}

// TestRetiredRouteNodePaths pins the path rule itself.
func TestRetiredRouteNodePaths(t *testing.T) {
	o, x := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for path, want := range map[string]bool{
		"fleet/" + x + ".json":                            true,
		"fleet/" + o + "/retired-routes/" + x + ".json":   true,
		"fleet/" + o + "/retired-routes/" + o + ".json":   false,
		"fleet/" + x + "/retired-routes/" + x + ".json":   false,
		"fleet/" + o + "/retired-route/" + x + ".json":    false,
		"fleet/" + o + "/retired-routes/" + x + ".jsonx":  false,
		"fleet/" + o + "/retired-routes/a/" + x + ".json": false,
	} {
		if got := validRouteNodePath(path, o, x) || (path == "fleet/"+o+"/retired-routes/"+o+".json" && validRouteNodePath(path, o, o)); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}
