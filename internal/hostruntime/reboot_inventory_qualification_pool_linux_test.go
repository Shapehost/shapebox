//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func qualificationPoolFixture(t *testing.T, failed bool) (RecoveryInventoryRequest, poolClaim) {
	t.Helper()
	q, receipt := qualificationInventoryFixture(t, failed, true)
	owner := q.Owners[0].OwnerOperationID
	raw, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "persistent-ownership", owner+".prepared.json"))
	if e != nil {
		t.Fatal(e)
	}
	var prepared PersistentOwnership
	if json.Unmarshal(raw, &prepared) != nil {
		t.Fatal("prepared fixture")
	}
	claim := poolClaim{Version: 1, ID: testID, Namespace: "ac-qualification-" + testID, Slot: 1, Owner: recoveryOwner(prepared), Uplink: "eth0", CreatedAt: receipt.StartedAt.Add(receipt.CompletedAt.Sub(receipt.StartedAt) / 2), HostPolicySHA256: strings.Repeat("d", 64), NamespacePolicySHA256: strings.Repeat("e", 64), HostIfIndex: 12}
	qualificationPoolWrite(t, q, claim)
	return q, claim
}
func qualificationPoolWrite(t *testing.T, q RecoveryInventoryRequest, claim poolClaim) {
	t.Helper()
	for _, phase := range []string{"intent", "active", "released"} {
		value := claim
		if phase == "intent" {
			value = poolBase(claim)
		}
		inventoryJSON(t, q.FleetProfile.Workspace, "persistent-network/"+claim.ID+"."+phase+".json", value)
	}
}
func TestRebootInventoryQualificationReleasedPoolContext(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed_terminal"}[failed], func(t *testing.T) {
			q, _ := qualificationPoolFixture(t, failed)
			g, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil {
				t.Fatal(e)
			}
			count := 0
			for _, n := range g.Nodes {
				if n.Kind == "qualification-network" {
					count++
					if n.OwnerOperationID != "" {
						t.Fatal("selected tenant authority fabricated")
					}
				}
			}
			if count != 3 || g.NetworkDirectory == nil {
				t.Fatal("missing pool context")
			}
			again, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil || again.SHA256() != g.SHA256() {
				t.Fatal("read-only replay changed", e)
			}
			for _, phase := range []string{"intent", "active", "released"} {
				name := "persistent-network/" + testID + "." + phase + ".json"
				receiptEdge, helperEdge := false, false
				for _, edge := range g.Edges {
					if edge.From == name {
						receiptEdge = receiptEdge || strings.HasPrefix(edge.To, "qualification/operations/")
						helperEdge = helperEdge || strings.Contains(edge.To, "persistent-ownership/")
					}
				}
				if !receiptEdge || !helperEdge {
					t.Fatal("missing independent provenance", phase)
				}
			}
		})
	}
}
func TestRebootInventoryQualificationGraphMissingRelease(t *testing.T) {
	q, _ := qualificationPoolFixture(t, false)
	g, err := InspectRecoveryInventory(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	decodeGraph := func(g RecoveryGraph) error {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeRecoveryGraph(bytes.NewReader(raw))
		return err
	}
	if err := decodeGraph(g); err != nil {
		t.Fatal(err)
	}
	// Omit both the release and its edges. No dangling reference should
	// be needed for the portable decoder to spot an unfinished pool claim.
	release := "persistent-network/" + testID + ".released.json"
	g.Nodes = slices.DeleteFunc(g.Nodes, func(n RecoveryGraphNode) bool { return n.Path == release })
	g.Edges = slices.DeleteFunc(g.Edges, func(e RecoveryGraphEdge) bool { return e.From == release || e.To == release })
	if decodeGraph(g) == nil {
		t.Fatal("accepted graph without pool release")
	}
}

func TestRebootInventoryQualificationPoolRefusesUnboundHistory(t *testing.T) {
	for _, bad := range []string{"missing_all", "missing_release", "different_release", "foreign_helper", "foreign_namespace", "outside_interval", "unknown_phase", "orphan_qualification", "foreign_boot_helper", "tenant_collision", "mode", "noncanonical"} {
		t.Run(bad, func(t *testing.T) {
			q, claim := qualificationPoolFixture(t, false)
			root := q.FleetProfile.Workspace
			prefix := "persistent-network/" + testID
			switch bad {
			case "missing_all":
				for _, phase := range []string{"intent", "active", "released"} {
					if e := os.Remove(filepath.Join(root, prefix+"."+phase+".json")); e != nil {
						t.Fatal(e)
					}
				}
			case "missing_release":
				if e := os.Remove(filepath.Join(root, prefix+".released.json")); e != nil {
					t.Fatal(e)
				}
			case "different_release":
				claim.HostIfIndex++
				inventoryJSON(t, root, prefix+".released.json", claim)
			case "foreign_helper":
				claim.Owner = strings.Repeat("f", 64)
				qualificationPoolWrite(t, q, claim)
			case "foreign_namespace":
				claim.Namespace = "ac-persistent-" + testID
				qualificationPoolWrite(t, q, claim)
			case "outside_interval":
				claim.CreatedAt = claim.CreatedAt.Add(-time.Hour)
				qualificationPoolWrite(t, q, claim)
			case "unknown_phase":
				inventoryJSON(t, root, prefix+".staged.json", claim)
			case "orphan_qualification":
				if e := os.Remove(filepath.Join(root, "qualification/operations/"+testID+".receipt.json")); e != nil {
					t.Fatal(e)
				}
			case "foreign_boot_helper":
				name := "fleet/" + q.Owners[0].OwnerOperationID + "/persistent-ownership/" + q.Owners[0].OwnerOperationID + ".prepared.json"
				raw, _ := os.ReadFile(filepath.Join(root, name))
				var prepared PersistentOwnership
				json.Unmarshal(raw, &prepared)
				prepared.BootID = "11111111-1111-1111-1111-111111111111"
				claim.Owner = recoveryOwner(prepared)
				qualificationPoolWrite(t, q, claim)
			case "tenant_collision":
				raw, _ := os.ReadFile(filepath.Join(root, "fleet/"+q.Owners[0].OwnerOperationID+".json"))
				var route fleetEntry
				json.Unmarshal(raw, &route)
				route.OperationID = testID
				inventoryJSON(t, root, "fleet/"+testID+".json", route)
			case "mode":
				if e := os.Chmod(filepath.Join(root, prefix+".active.json"), 0644); e != nil {
					t.Fatal(e)
				}
			case "noncanonical":
				raw, _ := os.ReadFile(filepath.Join(root, prefix+".active.json"))
				if e := os.WriteFile(filepath.Join(root, prefix+".active.json"), append(raw, '\n'), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("unbound pool context accepted")
			}
		})
	}
}

// While a history prune removes a successful operation, its receipt is a
// lone receipt and its pool records go intent and active first, released
// last. Exactly those states are accepted; the pair still requires the
// complete history, and a lone receipt never accepts an unreleased-looking
// or altered set.
func TestRebootInventoryQualificationRetiringPoolHistory(t *testing.T) {
	cases := []struct {
		name   string
		lone   bool
		keep   []string
		change bool
		ok     bool
	}{
		{"lone-full", true, []string{"intent", "active", "released"}, false, true},
		{"lone-active-released", true, []string{"active", "released"}, false, true},
		{"lone-intent-released", true, []string{"intent", "released"}, false, true},
		{"lone-released", true, []string{"released"}, false, true},
		{"lone-none", true, nil, false, true},
		{"lone-intent-active", true, []string{"intent", "active"}, false, false},
		{"lone-intent", true, []string{"intent"}, false, false},
		{"lone-active", true, []string{"active"}, false, false},
		{"lone-changed-release", true, []string{"active", "released"}, true, false},
		{"pair-released", false, []string{"released"}, false, false},
		{"pair-active-released", false, []string{"active", "released"}, false, false},
		{"pair-none", false, nil, false, false},
		{"lone-intent-released-moved-intent", true, []string{"intent", "released"}, false, false},
		{"lone-released-tap", true, []string{"released"}, false, false},
		{"lone-released-no-host-interface", true, []string{"released"}, false, false},
	}
	// Each alteration rewrites one kept record: a left-over record must be
	// exactly what the full released set holds, and a lone released record
	// must have the released shape.
	alters := map[string]func(c *poolClaim) (phase string){
		"lone-intent-released-moved-intent": func(c *poolClaim) string { *c = poolBase(*c); c.Slot++; return "intent" },
		"lone-released-tap":                 func(c *poolClaim) string { c.TapMAC = "02:00:00:00:00:01"; return "released" },
		"lone-released-no-host-interface":   func(c *poolClaim) string { c.HostIfIndex = 0; return "released" },
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q, claim := qualificationPoolFixture(t, false)
			root := q.FleetProfile.Workspace
			if c.lone {
				if e := os.Remove(filepath.Join(root, "qualification/operations/"+testID+".intent.json")); e != nil {
					t.Fatal(e)
				}
			}
			if c.change {
				claim.HostIfIndex++
				inventoryJSON(t, root, "persistent-network/"+testID+".released.json", claim)
			}
			if alter := alters[c.name]; alter != nil {
				v := claim
				phase := alter(&v)
				inventoryJSON(t, root, "persistent-network/"+testID+"."+phase+".json", v)
			}
			for _, phase := range []string{"intent", "active", "released"} {
				kept := false
				for _, k := range c.keep {
					kept = kept || k == phase
				}
				if !kept {
					if e := os.Remove(filepath.Join(root, "persistent-network/"+testID+"."+phase+".json")); e != nil {
						t.Fatal(e)
					}
				}
			}
			g, e := InspectRecoveryInventory(context.Background(), q)
			if !c.ok {
				if e == nil {
					t.Fatal("unsafe retiring history accepted")
				}
				return
			}
			if e != nil || !g.Valid() {
				t.Fatal("retiring history refused", e)
			}
			count := 0
			for _, n := range g.Nodes {
				if n.Kind == "qualification-network" {
					count++
				}
			}
			if count != len(c.keep) {
				t.Fatal("pool nodes", count)
			}
		})
	}
}
